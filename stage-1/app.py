import copy
import hashlib
import json
import os
import re
import sqlite3
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VER_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

DB_LOCK = threading.Lock()


def is_strict_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def is_non_neg_int(v):
    return is_strict_int(v) and v >= 0


def parse_semver(v):
    if not isinstance(v, str) or not VER_RE.fullmatch(v):
        return None
    return tuple(int(x) for x in v.split("."))


def ver_cmp(a, b):
    ta, tb = parse_semver(a), parse_semver(b)
    if ta is None or tb is None:
        return 0
    return (ta > tb) - (ta < tb)


def in_range(ver, rng):
    intro = rng.get("introduced")
    fixed = rng.get("fixed")
    if intro is not None and ver_cmp(ver, intro) < 0:
        return False
    if fixed is not None and ver_cmp(ver, fixed) >= 0:
        return False
    return True


def is_exposed(ver, ranges):
    return any(in_range(ver, r) for r in ranges)


def fix_by_for(severity, opened_day):
    if severity >= 90:
        delta = 7
    elif severity >= 70:
        delta = 30
    elif severity >= 40:
        delta = 90
    else:
        delta = 180
    return opened_day + delta


def default_db_path():
    env_db = os.environ.get("EXPOSURE_DB_PATH")
    if env_db:
        return env_db
    data_dir = os.environ.get("DATA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    return os.path.join(data_dir, "exposure.db")


def empty_state():
    return {
        "highest_day": 0,
        "tokens": {},          # token -> {"role": ..., "team_id": ...}
        "used_tokens": [],     # all tokens ever seen/issued
        "teams": {},           # team_id -> {"team_id": ...}
        "deployments": {},     # deployment_id -> dict
        "releases": {},        # pkg -> {ver: {"package": pkg, "version": ver, "day": day}}
        "advisories": {},      # adv_id -> dict
        "exposures": {},       # "dep_id\0adv_id" -> dict
        "plans": {},           # str(day) -> dict
        "idempotency": {},     # "caller\0key" -> {"path": ..., "body_hash": ..., "status": ..., "body": ...}
    }


def validate_reset_payload(body):
    if not isinstance(body, dict):
        return False
    allowed = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    required = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != required and not (required.issubset(body.keys()) and set(body.keys()).issubset(allowed)):
        return False
    for k in ("feed_token", "scanner_token", "ops_token"):
        t = body.get(k)
        if not isinstance(t, str) or not t:
            return False
    teams = body.get("teams")
    deps = body.get("deployments")
    if not isinstance(teams, list) or not isinstance(deps, list):
        return False
    seen_tokens = {body["feed_token"], body["scanner_token"], body["ops_token"]}
    if len(seen_tokens) != 3:
        return False
    team_ids = set()
    for tm in teams:
        if not isinstance(tm, dict) or set(tm.keys()) != {"team_id", "token"}:
            return False
        tid, tok = tm["team_id"], tm["token"]
        if not isinstance(tid, str) or not ID_RE.fullmatch(tid):
            return False
        if not isinstance(tok, str) or not tok or tid in team_ids or tok in seen_tokens:
            return False
        team_ids.add(tid)
        seen_tokens.add(tok)
    dep_ids = set()
    for dp in deps:
        if not isinstance(dp, dict) or set(dp.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
            return False
        did, tid, crit, wins = dp["deployment_id"], dp["team_id"], dp["criticality"], dp["windows"]
        if not isinstance(did, str) or not ID_RE.fullmatch(did) or did in dep_ids:
            return False
        if tid not in team_ids:
            return False
        if not is_strict_int(crit) or not (1 <= crit <= 5):
            return False
        if not isinstance(wins, list) or not wins or len(set(wins)) != len(wins):
            return False
        if any((not is_strict_int(w) or not (0 <= w <= 6)) for w in wins):
            return False
        dep_ids.add(did)
    return True


def build_state_from_reset(body):
    st = empty_state()
    st["tokens"][body["feed_token"]] = {"role": "feed", "team_id": None}
    st["tokens"][body["scanner_token"]] = {"role": "scanner", "team_id": None}
    st["tokens"][body["ops_token"]] = {"role": "ops", "team_id": None}
    st["used_tokens"] = sorted(st["tokens"].keys())
    for tm in body["teams"]:
        tid, tok = tm["team_id"], tm["token"]
        st["teams"][tid] = {"team_id": tid}
        st["tokens"][tok] = {"role": "team", "team_id": tid}
        st["used_tokens"].append(tok)
    for dp in body["deployments"]:
        did = dp["deployment_id"]
        st["deployments"][did] = {
            "deployment_id": did,
            "team_id": dp["team_id"],
            "criticality": dp["criticality"],
            "windows": list(dp["windows"]),
            "packages": {},        # pkg -> ver
            "last_scan_day": None,
            "history": [],         # [{"day": d, "criticality": c, "windows": [...]}]
        }
    return st


class Store:
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_db(self):
        with DB_LOCK:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute("CREATE TABLE IF NOT EXISTS state_blob (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL);")
                row = conn.execute("SELECT payload FROM state_blob WHERE id = 1").fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO state_blob (id, payload) VALUES (1, ?);",
                        (json.dumps(empty_state(), separators=(",", ":")),),
                    )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def load(self):
        conn = self._connect()
        try:
            row = conn.execute("SELECT payload FROM state_blob WHERE id = 1").fetchone()
            if not row:
                return empty_state()
            data = json.loads(row[0])
            base = empty_state()
            base.update(data)
            return base
        finally:
            conn.close()

    def save(self, conn, state):
        payload = json.dumps(state, separators=(",", ":"), sort_keys=True)
        conn.execute("UPDATE state_blob SET payload = ? WHERE id = 1;", (payload,))


def err_payload(code, message):
    return {"error": {"code": code, "message": message}}


def caller_key_of(auth):
    if auth["role"] == "team":
        return f"team:{auth['team_id']}"
    return auth["role"]


def deployment_view(dep):
    pkgs = [
        {"package": pkg, "version": dep["packages"][pkg]}
        for pkg in sorted(dep["packages"].keys())
    ]
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": pkgs,
        "last_scan_day": dep["last_scan_day"],
    }


def criticality_on_day(dep, day):
    crit = dep["criticality"]
    for ch in dep.get("history", []):
        if ch["day"] <= day and "criticality" in ch:
            crit = ch["criticality"]
    return crit


def exposure_weight(dep, adv, exp, day):
    crit = criticality_on_day(dep, day)
    sev = adv["severity"]
    exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
    od_mult = 5 if day > exp["fix_by"] else 1
    return crit * sev * exp_mult * od_mult


def recompute_exposures(state, day):
    # Close or open exposures based on current deployments & advisories.
    active_keys = set()
    for did, dep in state["deployments"].items():
        pkgs = dep["packages"]
        for aid, adv in state["advisories"].items():
            pkg = adv["package"]
            if pkg not in pkgs:
                continue
            ver = pkgs[pkg]
            if not is_exposed(ver, adv["ranges"]):
                continue
            key = f"{did}\0{aid}"
            active_keys.add(key)
            existing = state["exposures"].get(key)
            if existing is None or existing.get("closed_day") is not None:
                opened = day
                state["exposures"][key] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened,
                    "fix_by": fix_by_for(adv["severity"], opened),
                    "closed_day": None,
                }
            else:
                existing["version"] = ver
    for key, exp in state["exposures"].items():
        if key not in active_keys and exp.get("closed_day") is None:
            exp["closed_day"] = day


def exposure_view(state, exp, highest_day):
    adv = state["advisories"][exp["advisory_id"]]
    return {
        "deployment_id": exp["deployment_id"],
        "advisory_id": exp["advisory_id"],
        "package": exp["package"],
        "version": exp["version"],
        "opened_day": exp["opened_day"],
        "fix_by": exp["fix_by"],
        "exploited": adv["exploited_day"] is not None,
        "overdue": highest_day > exp["fix_by"],
    }


def validate_ranges(ranges):
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        return False
    for r in ranges:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            return False
        intro, fixed = r["introduced"], r["fixed"]
        if intro is not None and parse_semver(intro) is None:
            return False
        if fixed is not None and parse_semver(fixed) is None:
            return False
        if intro is not None and fixed is not None and ver_cmp(intro, fixed) >= 0:
            return False
    return True


class ExposureServer(ThreadingHTTPServer):
    allow_reuse_address = True
    def __init__(self, addr, handler_cls, store):
        self.store = store
        super().__init__(addr, handler_cls)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send_json(self, status, payload):
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _send_empty(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def _read_body_bytes(self):
        cl = self.headers.get("Content-Length")
        if cl is None:
            return b""
        try:
            n = int(cl)
        except ValueError:
            return None
        if n < 0:
            return None
        return self.rfile.read(n)

    def _parse_json_strict(self, raw):
        if not raw:
            return None, False
        try:
            val = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, False
        if not isinstance(val, dict):
            return None, False
        return val, True

    def _auth(self, state, allowed_roles):
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Bearer "):
            return None, (401, err_payload("unauthenticated", "Missing or invalid bearer token."))
        tok = hdr[7:]
        if not tok:
            return None, (401, err_payload("unauthenticated", "Missing bearer token."))
        rec = state["tokens"].get(tok)
        if rec is None:
            return None, (401, err_payload("unauthenticated", "Unknown token."))
        if rec["role"] not in allowed_roles:
            return None, (403, err_payload("forbidden", "Caller is not permitted."))
        return rec, None

    def _check_idempotency_key(self):
        key = self.headers.get("Idempotency-Key")
        if not isinstance(key, str) or not (1 <= len(key) <= 200):
            return None, (422, err_payload("validation_failed", "Invalid Idempotency-Key."))
        return key, None

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        with DB_LOCK:
            conn = self.server.store._connect()
            try:
                state = self.server.store.load()
                if path == "/_test/export":
                    _, err = self._auth(state, {"ops"})
                    if err:
                        self._send_json(*err)
                        return
                    self._send_json(200, copy.deepcopy(state))
                    return

                if path == "/summary":
                    _, err = self._auth(state, {"ops"})
                    if err:
                        self._send_json(*err)
                        return
                    hday = state["highest_day"]
                    open_exps = [e for e in state["exposures"].values() if e.get("closed_day") is None]
                    overdue_cnt = sum(1 for e in open_exps if hday > e["fix_by"])
                    exploited_cnt = sum(
                        1 for e in open_exps
                        if state["advisories"][e["advisory_id"]]["exploited_day"] is not None
                    )
                    risk_sum = sum(
                        exposure_weight(
                            state["deployments"][e["deployment_id"]],
                            state["advisories"][e["advisory_id"]],
                            e,
                            hday,
                        )
                        for e in open_exps
                    )
                    self._send_json(200, {
                        "day": hday,
                        "open_exposures": len(open_exps),
                        "overdue": overdue_cnt,
                        "exploited_open": exploited_cnt,
                        "risk": risk_sum,
                    })
                    return

                if path.startswith("/advisories/"):
                    _, err = self._auth(state, {"ops"})
                    if err:
                        self._send_json(*err)
                        return
                    aid = urllib.parse.unquote(path[len("/advisories/"):])
                    if not ID_RE.fullmatch(aid) or aid not in state["advisories"]:
                        self._send_json(404, err_payload("not_found", "Advisory not found."))
                        return
                    self._send_json(200, {"advisory": copy.deepcopy(state["advisories"][aid])})
                    return

                if path.startswith("/deployments/"):
                    auth, err = self._auth(state, {"team", "ops"})
                    if err:
                        self._send_json(*err)
                        return
                    did = urllib.parse.unquote(path[len("/deployments/"):])
                    dep = state["deployments"].get(did)
                    if dep is None:
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return
                    if auth["role"] == "team" and dep["team_id"] != auth["team_id"]:
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return
                    self._send_json(200, {"deployment": deployment_view(dep)})
                    return

                if path == "/exposures":
                    auth, err = self._auth(state, {"team", "ops"})
                    if err:
                        self._send_json(*err)
                        return
                    dep_filter = qs.get("deployment_id", [None])[0] if "deployment_id" in qs else None
                    if dep_filter is not None:
                        dep = state["deployments"].get(dep_filter)
                        if dep is None:
                            self._send_json(404, err_payload("not_found", "Deployment not found."))
                            return
                        if auth["role"] == "team" and dep["team_id"] != auth["team_id"]:
                            self._send_json(404, err_payload("not_found", "Deployment not found."))
                            return
                    raw_limit = qs.get("limit", ["100"])[0] if "limit" in qs else "100"
                    if not re.fullmatch(r"[0-9]+", raw_limit):
                        self._send_json(422, err_payload("validation_failed", "Invalid limit."))
                        return
                    limit = int(raw_limit)
                    if not (1 <= limit <= 500):
                        self._send_json(422, err_payload("validation_failed", "limit out of range."))
                        return
                    after = qs.get("after", [None])[0] if "after" in qs else None
                    after_key = None
                    if after is not None:
                        parts = after.split("/")
                        if len(parts) != 2 or not parts[0] or not parts[1]:
                            self._send_json(422, err_payload("validation_failed", "Invalid after cursor."))
                            return
                        after_key = (parts[0], parts[1])

                    hday = state["highest_day"]
                    rows = []
                    for e in state["exposures"].values():
                        if e.get("closed_day") is not None:
                            continue
                        if dep_filter is not None and e["deployment_id"] != dep_filter:
                            continue
                        if auth["role"] == "team":
                            dep = state["deployments"][e["deployment_id"]]
                            if dep["team_id"] != auth["team_id"]:
                                continue
                        key = (e["deployment_id"], e["advisory_id"])
                        if after_key is not None and key <= after_key:
                            continue
                        rows.append((key, exposure_view(state, e, hday)))
                    rows.sort(key=lambda x: x[0])
                    has_more = len(rows) > limit
                    page = [item for _, item in rows[:limit]]
                    self._send_json(200, {"exposures": page, "has_more": has_more})
                    return

                self._send_json(404, err_payload("not_found", "Endpoint not found."))
            finally:
                conn.close()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        raw_body = self._read_body_bytes()
        if raw_body is None:
            self._send_json(422, err_payload("validation_failed", "Invalid Content-Length."))
            return

        with DB_LOCK:
            conn = self.server.store._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                state = self.server.store.load()

                if path == "/_test/reset":
                    body, ok = self._parse_json_strict(raw_body)
                    if not ok or not validate_reset_payload(body):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid reset payload."))
                        return
                    fresh = build_state_from_reset(body)
                    self.server.store.save(conn, fresh)
                    conn.execute("COMMIT;")
                    self._send_empty(204)
                    return

                if path == "/_test/import":
                    _, err = self._auth(state, {"ops"})
                    if err:
                        conn.execute("ROLLBACK;")
                        self._send_json(*err)
                        return
                    body, ok = self._parse_json_strict(raw_body)
                    if not ok:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid import JSON."))
                        return
                    req_keys = {"highest_day", "tokens", "used_tokens", "teams", "deployments", "releases", "advisories", "exposures", "plans", "idempotency"}
                    if not req_keys.issubset(body.keys()) or not is_non_neg_int(body.get("highest_day")):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid import schema."))
                        return
                    imported = copy.deepcopy(empty_state())
                    imported.update(body)
                    self.server.store.save(conn, imported)
                    conn.execute("COMMIT;")
                    self._send_empty(204)
                    return

                # Route role matrix for mutating endpoints
                role_map = {
                    "/tokens": {"ops"},
                    "/releases": {"feed"},
                    "/advisories": {"feed"},
                    "/plans": {"ops"},
                }
                allowed_roles = None
                kind = None
                target_id = None
                if path in role_map:
                    allowed_roles = role_map[path]
                    kind = path
                elif path.startswith("/advisories/") and path.endswith("/exploited"):
                    allowed_roles = {"feed"}
                    kind = "exploited"
                    target_id = urllib.parse.unquote(path[len("/advisories/"):-len("/exploited")])
                elif path.startswith("/deployments/") and path.endswith("/scans"):
                    allowed_roles = {"scanner"}
                    kind = "scans"
                    target_id = urllib.parse.unquote(path[len("/deployments/"):-len("/scans")])
                elif path.startswith("/deployments/") and path.endswith("/changes"):
                    allowed_roles = {"ops"}
                    kind = "changes"
                    target_id = urllib.parse.unquote(path[len("/deployments/"):-len("/changes")])
                else:
                    conn.execute("ROLLBACK;")
                    self._send_json(404, err_payload("not_found", "Endpoint not found."))
                    return

                # 1. Token auth
                auth, err = self._auth(state, allowed_roles)
                if err:
                    conn.execute("ROLLBACK;")
                    self._send_json(*err)
                    return

                # 2. Path ID check
                if kind == "exploited":
                    if not ID_RE.fullmatch(target_id) or target_id not in state["advisories"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Advisory not found."))
                        return
                elif kind in ("scans", "changes"):
                    if not ID_RE.fullmatch(target_id) or target_id not in state["deployments"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return

                # 3. Idempotency-Key format check
                idem_key, err = self._check_idempotency_key()
                if err:
                    conn.execute("ROLLBACK;")
                    self._send_json(*err)
                    return

                # 4. Body parse
                body, ok = self._parse_json_strict(raw_body)
                if not ok:
                    conn.execute("ROLLBACK;")
                    self._send_json(422, err_payload("validation_failed", "Invalid JSON body."))
                    return

                # 5. Idempotency replay (before stale_time)
                body_hash = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                ck = f"{caller_key_of(auth)}\0{idem_key}"
                prev = state["idempotency"].get(ck)
                if prev is not None:
                    if prev["path"] != path or prev["body_hash"] != body_hash:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("idempotency_key_reuse", "Idempotency key reused with different request."))
                        return
                    conn.execute("COMMIT;")
                    self._send_json(prev["status"], prev["body"])
                    return

                def finish(status, resp_body, mutate=True):
                    if mutate:
                        state["idempotency"][ck] = {
                            "path": path,
                            "body_hash": body_hash,
                            "status": status,
                            "body": resp_body,
                        }
                        self.server.store.save(conn, state)
                    conn.execute("COMMIT;")
                    self._send_json(status, resp_body)

                # 6. Endpoint validation + stale_time + business state
                if kind == "/tokens":
                    keys = set(body.keys())
                    if keys == {"role", "token", "day"}:
                        role, tid = body["role"], None
                        if role not in {"feed", "scanner"}:
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Invalid role."))
                            return
                    elif keys == {"team_id", "token", "day"}:
                        role, tid = "team", body["team_id"]
                        if not isinstance(tid, str) or not ID_RE.fullmatch(tid):
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Invalid team_id."))
                            return
                    else:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid token payload."))
                        return
                    tok, day = body["token"], body["day"]
                    if not isinstance(tok, str) or not tok or not is_non_neg_int(day):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid token fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    if role == "team" and tid not in state["teams"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Unknown team."))
                        return
                    if tok in state["tokens"] or tok in state["used_tokens"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("token_taken", "Token already used."))
                        return
                    for old_tok, rec in list(state["tokens"].items()):
                        if rec["role"] == role and (role != "team" or rec["team_id"] == tid):
                            del state["tokens"][old_tok]
                    state["tokens"][tok] = {"role": role, "team_id": tid}
                    state["used_tokens"].append(tok)
                    state["highest_day"] = day
                    resp_tok = {"team_id": tid, "day": day} if role == "team" else {"role": role, "day": day}
                    finish(200, {"token": resp_tok})
                    return

                if kind == "/releases":
                    if set(body.keys()) != {"package", "version", "day"}:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid release payload."))
                        return
                    pkg, ver, day = body["package"], body["version"], body["day"]
                    if not isinstance(pkg, str) or not PKG_RE.fullmatch(pkg) or parse_semver(ver) is None or not is_non_neg_int(day):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid release fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    pkg_rels = state["releases"].setdefault(pkg, {})
                    if ver in pkg_rels:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_released", "Version already released."))
                        return
                    rec = {"package": pkg, "version": ver, "day": day}
                    pkg_rels[ver] = rec
                    state["highest_day"] = day
                    finish(201, {"release": rec})
                    return

                if kind == "/advisories":
                    req_k = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
                    if set(body.keys()) != req_k:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid advisory payload."))
                        return
                    aid, pkg, rngs, sev, lik, day = (
                        body["advisory_id"], body["package"], body["ranges"],
                        body["severity"], body["likelihood"], body["day"],
                    )
                    if (
                        not isinstance(aid, str) or not ID_RE.fullmatch(aid)
                        or not isinstance(pkg, str) or not PKG_RE.fullmatch(pkg)
                        or not validate_ranges(rngs)
                        or not is_strict_int(sev) or not (0 <= sev <= 100)
                        or not is_strict_int(lik) or not (0 <= lik <= 1000)
                        or not is_non_neg_int(day)
                    ):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid advisory fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    if aid in state["advisories"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_exists", "Advisory already exists."))
                        return
                    adv = {
                        "advisory_id": aid,
                        "package": pkg,
                        "ranges": copy.deepcopy(rngs),
                        "severity": sev,
                        "likelihood": lik,
                        "published_day": day,
                        "exploited_day": None,
                    }
                    state["advisories"][aid] = adv
                    state["highest_day"] = day
                    recompute_exposures(state, day)
                    finish(201, {"advisory": copy.deepcopy(adv)})
                    return

                if kind == "exploited":
                    if set(body.keys()) != {"day"} or not is_non_neg_int(body["day"]):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid exploited payload."))
                        return
                    day = body["day"]
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    adv = state["advisories"][target_id]
                    if adv["exploited_day"] is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_exploited", "Advisory already exploited."))
                        return
                    adv["exploited_day"] = day
                    state["highest_day"] = day
                    finish(200, {"advisory": copy.deepcopy(adv)})
                    return

                if kind == "scans":
                    if set(body.keys()) != {"day", "packages"}:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid scan payload."))
                        return
                    day, pkgs = body["day"], body["packages"]
                    if not is_non_neg_int(day) or not isinstance(pkgs, list):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid scan fields."))
                        return
                    seen_pkgs = set()
                    pkg_map = {}
                    for item in pkgs:
                        if not isinstance(item, dict) or set(item.keys()) != {"package", "version"}:
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Invalid scan package entry."))
                            return
                        p, v = item["package"], item["version"]
                        if not isinstance(p, str) or not PKG_RE.fullmatch(p) or parse_semver(v) is None or p in seen_pkgs:
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Duplicate or invalid scan package."))
                            return
                        seen_pkgs.add(p)
                        pkg_map[p] = v
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    for p, v in pkg_map.items():
                        if v not in state["releases"].get(p, {}):
                            conn.execute("ROLLBACK;")
                            self._send_json(409, err_payload("unknown_release", "Unreleased package version."))
                            return
                    dep = state["deployments"][target_id]
                    dep["packages"] = pkg_map
                    dep["last_scan_day"] = day
                    state["highest_day"] = day
                    recompute_exposures(state, day)
                    finish(200, {"deployment": deployment_view(dep)})
                    return

                if kind == "changes":
                    allowed_c = {"day", "criticality", "windows"}
                    if "day" not in body or not set(body.keys()).issubset(allowed_c):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid change payload."))
                        return
                    if "criticality" not in body and "windows" not in body:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Missing criticality or windows."))
                        return
                    day = body["day"]
                    if not is_non_neg_int(day):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid day."))
                        return
                    if "criticality" in body and (not is_strict_int(body["criticality"]) or not (1 <= body["criticality"] <= 5)):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid criticality."))
                        return
                    if "windows" in body:
                        wins = body["windows"]
                        if not isinstance(wins, list) or not wins or len(set(wins)) != len(wins) or any((not is_strict_int(w) or not (0 <= w <= 6)) for w in wins):
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Invalid windows."))
                            return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    dep = state["deployments"][target_id]
                    hist = {"day": day}
                    if "criticality" in body:
                        dep["criticality"] = body["criticality"]
                        hist["criticality"] = body["criticality"]
                    if "windows" in body:
                        dep["windows"] = list(body["windows"])
                        hist["windows"] = list(body["windows"])
                    dep["history"].append(hist)
                    state["highest_day"] = day
                    finish(200, {"deployment": deployment_view(dep)})
                    return

                if kind == "/plans":
                    if set(body.keys()) != {"day", "slots"}:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid plan payload."))
                        return
                    day, slots = body["day"], body["slots"]
                    if not is_non_neg_int(day) or not is_strict_int(slots) or not (0 <= slots <= 1000):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid plan fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    if str(day) in state["plans"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_planned", "Plan already exists for day."))
                        return

                    # §14 starting policy
                    candidates = []
                    for e in state["exposures"].values():
                        if e.get("closed_day") is not None:
                            continue
                        did, aid, pkg, cur_ver = e["deployment_id"], e["advisory_id"], e["package"], e["version"]
                        dep = state["deployments"][did]
                        if (day % 7) not in dep["windows"]:
                            continue
                        adv = state["advisories"][aid]
                        rel_map = state["releases"].get(pkg, {})
                        newer_safe = [
                            v for v in rel_map.keys()
                            if ver_cmp(v, cur_ver) > 0 and not is_exposed(v, adv["ranges"])
                        ]
                        if not newer_safe:
                            continue
                        newer_safe.sort(key=parse_semver)
                        w = exposure_weight(dep, adv, e, day)
                        candidates.append((-w, did, aid, pkg, newer_safe[0]))

                    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
                    used_pairs = set()
                    upgrades = []
                    for _, did, _aid, pkg, target_ver in candidates:
                        if len(upgrades) >= slots:
                            break
                        pair = (did, pkg)
                        if pair in used_pairs:
                            continue
                        used_pairs.add(pair)
                        upgrades.append({"deployment_id": did, "package": pkg, "version": target_ver})

                    plan = {"day": day, "slots": slots, "upgrades": upgrades}
                    state["plans"][str(day)] = plan
                    state["highest_day"] = day
                    finish(201, {"plan": plan})
                    return

            except Exception as exc:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                self._send_json(500, err_payload("internal_error", str(exc)))
            finally:
                conn.close()

def main():
    port = int(os.environ.get("PORT", "8000"))
    store = Store(default_db_path())
    server = ExposureServer(("0.0.0.0", port), Handler, store)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
