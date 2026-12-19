import copy
import functools
import hashlib
import json
import os
import re
import sqlite3
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = set(ECOSYSTEMS)

NUM_PAT = r"(?:0|[1-9][0-9]{0,8})"
NUM_RE = re.compile(rf"^{NUM_PAT}$")
PLAIN_RE = re.compile(rf"^({NUM_PAT})\.({NUM_PAT})\.({NUM_PAT})$")
WREN_RE = re.compile(
    rf"^({NUM_PAT})\.({NUM_PAT})\.({NUM_PAT})"
    rf"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    rf"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
HERON_RE = re.compile(
    rf"^(?:({NUM_PAT})!)?({NUM_PAT}(?:\.{NUM_PAT}){{0,4}})"
    rf"(?:(a|b|rc|\.post|\.dev)({NUM_PAT}))?$"
)
CRANE_PART_RE = re.compile(r"^[0-9A-Za-z.+~]+$")
CRANE_SPLIT_RE = re.compile(r"([^0-9]*)([0-9]*)")

PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

DB_LOCK = threading.Lock()


def is_strict_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def is_non_neg_int(v):
    return is_strict_int(v) and v >= 0


@functools.lru_cache(maxsize=65536)
def parse_version(eco, v):
    if not isinstance(v, str) or not v or len(v) > 64 or eco not in ECOSYSTEM_SET:
        return None
    if eco == "plain":
        m = PLAIN_RE.fullmatch(v)
        if not m:
            return None
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if eco == "wren":
        m = WREN_RE.fullmatch(v)
        if not m:
            return None
        core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        pre_str = m.group(4)
        if pre_str is None:
            return (core, None)
        ids = []
        for part in pre_str.split("."):
            if part.isdigit():
                if not NUM_RE.fullmatch(part):
                    return None
                ids.append((1, int(part)))
            else:
                ids.append((0, part))
        return (core, tuple(ids))
    if eco == "heron":
        m = HERON_RE.fullmatch(v)
        if not m:
            return None
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel = [int(x) for x in m.group(2).split(".")]
        while len(rel) < 5:
            rel.append(0)
        suf_kind = m.group(3)
        suf_num = int(m.group(4)) if m.group(4) is not None else 0
        order_map = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
        return (epoch, tuple(rel), order_map[suf_kind], suf_num)
    if eco == "crane":
        rest = v
        epoch = 0
        if ":" in rest:
            ep_str, rest = rest.split(":", 1)
            if not NUM_RE.fullmatch(ep_str):
                return None
            epoch = int(ep_str)
        if "-" in rest:
            upstream, rev = rest.rsplit("-", 1)
        else:
            upstream, rev = rest, "0"
        if not upstream or not upstream[0].isdigit():
            return None
        if not CRANE_PART_RE.fullmatch(upstream) or not CRANE_PART_RE.fullmatch(rev):
            return None
        for part in (upstream, rev):
            for m_dig in re.finditer(r"[0-9]+", part):
                if len(m_dig.group(0)) > 9:
                    return None
        return (epoch, upstream, rev)
    return None


def _crane_char_key(ch):
    if ch == "~":
        return (0, 0)
    if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
        return (2, ord(ch))
    if ch == ".":
        return (3, 0)
    if ch == "+":
        return (4, 0)
    return (5, ord(ch))


def _crane_cmp_nondigit(a, b):
    n = max(len(a), len(b))
    for i in range(n):
        ka = _crane_char_key(a[i]) if i < len(a) else (1, 0)
        kb = _crane_char_key(b[i]) if i < len(b) else (1, 0)
        if ka != kb:
            return -1 if ka < kb else 1
    return 0


def _crane_split(part):
    runs = []
    pos = 0
    ln = len(part)
    while pos < ln:
        m = CRANE_SPLIT_RE.match(part, pos)
        nd, dg = m.group(1), m.group(2)
        if not nd and not dg:
            break
        runs.append((nd, int(dg) if dg else 0))
        pos = m.end()
    return runs


def _crane_cmp_part(a, b):
    ra, rb = _crane_split(a), _crane_split(b)
    n = max(len(ra), len(rb))
    for i in range(n):
        nda, dga = ra[i] if i < len(ra) else ("", 0)
        ndb, dgb = rb[i] if i < len(rb) else ("", 0)
        c = _crane_cmp_nondigit(nda, ndb)
        if c != 0:
            return c
        if dga != dgb:
            return -1 if dga < dgb else 1
    return 0


@functools.lru_cache(maxsize=65536)
def ver_cmp(eco, a, b):
    pa, pb = parse_version(eco, a), parse_version(eco, b)
    if pa is None or pb is None:
        return 0
    if eco in ("plain", "heron"):
        return (pa > pb) - (pa < pb)
    if eco == "wren":
        ca, prea = pa
        cb, preb = pb
        if ca != cb:
            return -1 if ca < cb else 1
        if prea is None and preb is None:
            return 0
        if prea is None:
            return 1
        if preb is None:
            return -1
        for ia, ib in zip(prea, preb):
            if ia != ib:
                return -1 if ia < ib else 1
        return (len(prea) > len(preb)) - (len(prea) < len(preb))
    if eco == "crane":
        ea, ua, ra = pa
        eb, ub, rb = pb
        if ea != eb:
            return -1 if ea < eb else 1
        c = _crane_cmp_part(ua, ub)
        if c != 0:
            return c
        return _crane_cmp_part(ra, rb)
    return 0


def in_range(eco, ver, rng):
    intro = rng.get("introduced")
    fixed = rng.get("fixed")
    if intro is not None and ver_cmp(eco, ver, intro) < 0:
        return False
    if fixed is not None and ver_cmp(eco, ver, fixed) >= 0:
        return False
    return True


def is_exposed(eco, ver, ranges):
    return any(in_range(eco, ver, r) for r in ranges)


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


def pkg_key(eco, pkg):
    return f"{eco}\0{pkg}"


def split_pkg_key(k):
    if "\0" in k:
        return k.split("\0", 1)
    return ("plain", k)


def default_db_path():
    env_db = os.environ.get("EXPOSURE_DB_PATH")
    if env_db:
        return env_db
    data_dir = os.environ.get("DATA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    return os.path.join(data_dir, "exposure.db")


def empty_state():
    return {
        "schema_version": 4,
        "highest_day": 0,
        "min_as_of": 0,
        "tokens": {},
        "used_tokens": [],
        "teams": {},
        "base_deployments": {},
        "base_advisories": {},
        "base_exposures": {},
        "releases": {},
        "plans": {},
        "freezes": [],
        "idempotency": {},
        "events": [],
        "next_seq": 1,
    }


def migrate_state(raw, from_import=False):
    src_ver = raw.get("schema_version", 1)
    st = empty_state()
    if src_ver >= 4:
        st.update(raw)
        return st

    st["highest_day"] = raw.get("highest_day", 0)
    st["min_as_of"] = st["highest_day"] if from_import else 0
    st["tokens"] = copy.deepcopy(raw.get("tokens", {}))
    st["used_tokens"] = list(raw.get("used_tokens", []))
    st["teams"] = copy.deepcopy(raw.get("teams", {}))
    st["idempotency"] = copy.deepcopy(raw.get("idempotency", {}))
    st["freezes"] = copy.deepcopy(raw.get("freezes", []))

    for did, dep in raw.get("deployments", {}).items():
        nd = copy.deepcopy(dep)
        new_pkgs = {}
        for k, v in dep.get("packages", {}).items():
            eco, p = split_pkg_key(k)
            new_pkgs[pkg_key(eco, p)] = v
        nd["packages"] = new_pkgs
        nd.pop("history", None)
        st["base_deployments"][did] = nd

    for k, val in raw.get("releases", {}).items():
        eco, p = split_pkg_key(k)
        pk = pkg_key(eco, p)
        bucket = st["releases"].setdefault(pk, [])
        if isinstance(val, dict):
            for ver, rec in val.items():
                bucket.append({
                    "ecosystem": rec.get("ecosystem", eco),
                    "package": rec.get("package", p),
                    "version": rec.get("version", ver),
                    "day": rec["day"],
                    "yanked_day": rec.get("yanked_day"),
                    "requires": copy.deepcopy(rec.get("requires", [])),
                })
        elif isinstance(val, list):
            for rec in val:
                r = copy.deepcopy(rec)
                r.setdefault("ecosystem", eco)
                r.setdefault("yanked_day", None)
                r.setdefault("requires", [])
                bucket.append(r)

    for aid, adv in raw.get("advisories", {}).items():
        na = copy.deepcopy(adv)
        na.setdefault("ecosystem", "plain")
        na.setdefault("amended_day", None)
        na.setdefault("withdrawn_day", None)
        st["base_advisories"][aid] = na

    for ek, exp in raw.get("exposures", {}).items():
        ne = copy.deepcopy(exp)
        ne.setdefault("ecosystem", "plain")
        st["base_exposures"][ek] = ne

    for dk, pl in raw.get("plans", {}).items():
        np = copy.deepcopy(pl)
        for u in np.get("upgrades", []):
            u.setdefault("ecosystem", "plain")
        st["plans"][dk] = np

    return st


def validate_reset_payload(body):
    if not isinstance(body, dict):
        return False
    required = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != required:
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
        st["base_deployments"][did] = {
            "deployment_id": did,
            "team_id": dp["team_id"],
            "criticality": dp["criticality"],
            "windows": list(dp["windows"]),
            "packages": {},
            "last_scan_day": None,
        }
    return st


class Store:
    def __init__(self, db_path):
        self.db_path = db_path
        self._cache = None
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
        if self._cache is not None:
            return self._cache
        conn = self._connect()
        try:
            row = conn.execute("SELECT payload FROM state_blob WHERE id = 1").fetchone()
            if not row:
                self._cache = empty_state()
                return self._cache
            self._cache = migrate_state(json.loads(row[0]), from_import=False)
            return self._cache
        finally:
            conn.close()

    def save(self, conn, state):
        self._cache = state
        payload = json.dumps(state, separators=(",", ":"), sort_keys=True)
        conn.execute("UPDATE state_blob SET payload = ? WHERE id = 1;", (payload,))


def err_payload(code, message):
    return {"error": {"code": code, "message": message}}


def caller_key_of(auth):
    if auth["role"] == "team":
        return f"team:{auth['team_id']}"
    return auth["role"]


def find_release(state, eco, pkg, ver):
    for rec in state["releases"].get(pkg_key(eco, pkg), []):
        if ver_cmp(eco, rec["version"], ver) == 0:
            return rec
    return None


def append_event(state, ev_type, day, payload):
    seq = state["next_seq"]
    state["next_seq"] = seq + 1
    known_day = max(state["highest_day"], day)
    ev = {"seq": seq, "type": ev_type, "day": day, "known_day": known_day}
    ev.update(payload)
    state["events"].append(ev)


def _sync_exposures_for_dep(did, dep, advisories, exposures, moment_day):
    pkgs = dep["packages"]
    for aid, adv in advisories.items():
        key = f"{did}\0{aid}"
        exposed = False
        ver = None
        if adv.get("withdrawn_day") is None:
            eco = adv.get("ecosystem", "plain")
            pk = pkg_key(eco, adv["package"])
            if pk in pkgs:
                ver = pkgs[pk]
                if is_exposed(eco, ver, adv["ranges"]):
                    exposed = True
        existing = exposures.get(key)
        if exposed:
            if existing is None or existing.get("closed_day") is not None:
                exposures[key] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": adv.get("ecosystem", "plain"),
                    "package": adv["package"],
                    "version": ver,
                    "opened_day": moment_day,
                    "closed_day": None,
                }
            else:
                existing["version"] = ver
        elif existing is not None and existing.get("closed_day") is None:
            existing["closed_day"] = moment_day


def _sync_exposures_for_adv(aid, adv, deployments, exposures, moment_day):
    eco = adv.get("ecosystem", "plain")
    pkg = adv["package"]
    pk = pkg_key(eco, pkg)
    withdrawn = adv.get("withdrawn_day") is not None
    ranges = adv["ranges"]
    for did, dep in deployments.items():
        key = f"{did}\0{aid}"
        exposed = False
        ver = None
        if not withdrawn and pk in dep["packages"]:
            ver = dep["packages"][pk]
            if is_exposed(eco, ver, ranges):
                exposed = True
        existing = exposures.get(key)
        if exposed:
            if existing is None or existing.get("closed_day") is not None:
                exposures[key] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": moment_day,
                    "closed_day": None,
                }
            else:
                existing["version"] = ver
        elif existing is not None and existing.get("closed_day") is None:
            existing["closed_day"] = moment_day


def replay(state, as_of_day, known_day):
    deployments = copy.deepcopy(state["base_deployments"])
    advisories = copy.deepcopy(state["base_advisories"])
    exposures = copy.deepcopy(state["base_exposures"])
    acceptances = []

    known_events = [ev for ev in state["events"] if ev["known_day"] <= known_day]
    timeline = [ev for ev in known_events if ev["type"] != "advisory_exploit" and ev["day"] <= as_of_day]
    timeline.sort(key=lambda e: (e["day"], e["seq"]))

    for ev in timeline:
        t = ev["type"]
        d = ev["day"]
        if t == "advisory_publish":
            aid = ev["advisory"]["advisory_id"]
            advisories[aid] = copy.deepcopy(ev["advisory"])
            _sync_exposures_for_adv(aid, advisories[aid], deployments, exposures, d)
        elif t == "advisory_amend":
            adv = advisories[ev["advisory_id"]]
            if "ranges" in ev:
                adv["ranges"] = copy.deepcopy(ev["ranges"])
            if "severity" in ev:
                adv["severity"] = ev["severity"]
            adv["amended_day"] = d
            _sync_exposures_for_adv(ev["advisory_id"], adv, deployments, exposures, d)
        elif t == "advisory_withdraw":
            adv = advisories[ev["advisory_id"]]
            adv["withdrawn_day"] = d
            _sync_exposures_for_adv(ev["advisory_id"], adv, deployments, exposures, d)
        elif t == "scan":
            dep = deployments[ev["deployment_id"]]
            dep["packages"] = copy.deepcopy(ev["packages"])
            if dep["last_scan_day"] is None or d > dep["last_scan_day"]:
                dep["last_scan_day"] = d
            _sync_exposures_for_dep(ev["deployment_id"], dep, advisories, exposures, d)
        elif t == "change":
            dep = deployments[ev["deployment_id"]]
            if "criticality" in ev:
                dep["criticality"] = ev["criticality"]
            if "windows" in ev:
                dep["windows"] = list(ev["windows"])
        elif t == "acceptance":
            acceptances.append({
                "deployment_id": ev["deployment_id"],
                "advisory_id": ev["advisory_id"],
                "from": d,
                "until": ev["until"],
            })

    # Apply exploit flags known by known_day
    for ev in known_events:
        if ev["type"] == "advisory_exploit":
            aid = ev["advisory_id"]
            if aid in advisories:
                advisories[aid]["exploited_day"] = ev["since"]

    return {
        "deployments": deployments,
        "advisories": advisories,
        "exposures": exposures,
        "acceptances": acceptances,
    }


def accepted_until_on(acceptances, did, aid, day):
    best = None
    for a in acceptances:
        if a["deployment_id"] == did and a["advisory_id"] == aid and a["from"] <= day <= a["until"]:
            if best is None or a["until"] > best:
                best = a["until"]
    return best


def compute_via(state, dep, target_eco, target_pkg):
    running = {}
    for k, v in dep["packages"].items():
        eco, p = split_pkg_key(k)
        if eco == target_eco:
            running[p] = v
    if target_pkg not in running:
        return []
    rev = {p: [] for p in running}
    in_deg = {p: 0 for p in running}
    for p, v in running.items():
        rel = find_release(state, target_eco, p, v)
        if not rel:
            continue
        for req in rel.get("requires", []):
            rp = req["package"]
            if rp in running:
                rev[rp].append(p)
                in_deg[rp] += 1
    top_level = {p for p, deg in in_deg.items() if deg == 0}
    visited = {target_pkg}
    stack = [target_pkg]
    while stack:
        cur = stack.pop()
        for prev_p in rev[cur]:
            if prev_p not in visited:
                visited.add(prev_p)
                stack.append(prev_p)
    return sorted(p for p in visited if p in top_level)


def deployment_view(dep):
    items = []
    for k, ver in dep["packages"].items():
        eco, pkg = split_pkg_key(k)
        items.append((eco, pkg, ver))
    items.sort(key=lambda x: (x[0], x[1]))
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in items],
        "last_scan_day": dep["last_scan_day"],
    }


def is_frozen(state, did, day):
    for f in state.get("freezes", []):
        if f["deployment_id"] == did and f["from"] <= day <= f["until"]:
            return True
    return False


def exposure_metrics(snap, exp, as_of_day):
    did, aid = exp["deployment_id"], exp["advisory_id"]
    dep = snap["deployments"][did]
    adv = snap["advisories"][aid]
    fix_by = fix_by_for(adv["severity"], exp["opened_day"])
    acc_until = accepted_until_on(snap["acceptances"], did, aid, as_of_day)
    exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of_day
    overdue = False if acc_until is not None else (as_of_day > fix_by)
    if acc_until is not None:
        weight = 0
    else:
        weight = dep["criticality"] * adv["severity"] * (10 if exploited else 1) * (5 if overdue else 1)
    return fix_by, acc_until, exploited, overdue, weight


def exposure_view(state, snap, exp, as_of_day):
    dep = snap["deployments"][exp["deployment_id"]]
    adv = snap["advisories"][exp["advisory_id"]]
    eco = exp.get("ecosystem", adv.get("ecosystem", "plain"))
    fix_by, acc_until, exploited, overdue, _ = exposure_metrics(snap, exp, as_of_day)
    return {
        "deployment_id": exp["deployment_id"],
        "advisory_id": exp["advisory_id"],
        "ecosystem": eco,
        "package": exp["package"],
        "version": exp["version"],
        "via": compute_via(state, dep, eco, exp["package"]),
        "opened_day": exp["opened_day"],
        "fix_by": fix_by,
        "exploited": exploited,
        "overdue": overdue,
        "accepted_until": acc_until,
    }


def validate_single_range(eco, r):
    if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
        return False
    intro, fixed = r["introduced"], r["fixed"]
    if intro is not None and parse_version(eco, intro) is None:
        return False
    if fixed is not None and parse_version(eco, fixed) is None:
        return False
    if intro is not None and fixed is not None and ver_cmp(eco, intro, fixed) >= 0:
        return False
    return True


def validate_ranges(eco, ranges):
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        return False
    return all(validate_single_range(eco, r) for r in ranges)


def validate_requires(eco, own_pkg, reqs):
    if not isinstance(reqs, list) or len(reqs) > 10:
        return False
    seen = set()
    for item in reqs:
        if not isinstance(item, dict) or set(item.keys()) != {"package", "range"}:
            return False
        rp, rng = item["package"], item["range"]
        if not isinstance(rp, str) or not PKG_RE.fullmatch(rp) or rp == own_pkg or rp in seen:
            return False
        if not validate_single_range(eco, rng):
            return False
        seen.add(rp)
    return True


def check_dep_rule3(state, dep, upgrades_map):
    versions = dict(dep["packages"])
    versions.update(upgrades_map)
    for pk, ver in upgrades_map.items():
        eco, pkg = split_pkg_key(pk)
        rel = find_release(state, eco, pkg, ver)
        if rel is None:
            return ("missing_rel", pk)
        for req in rel.get("requires", []):
            rpk = pkg_key(eco, req["package"])
            if rpk not in versions:
                return ("uninstalled", rpk)
            if not in_range(eco, versions[rpk], req["range"]):
                return ("need_target", rpk, req["range"])
    for other_pk, other_ver in versions.items():
        oeco, opkg = split_pkg_key(other_pk)
        orel = find_release(state, oeco, opkg, other_ver)
        if orel is None:
            continue
        for req in orel.get("requires", []):
            rpk = pkg_key(oeco, req["package"])
            if rpk in upgrades_map:
                if not in_range(oeco, versions[rpk], req["range"]):
                    return ("need_holder", other_pk, rpk, versions[rpk])
    return None


def find_minimal_upgrade_set(state, dep, existing_dep_upgs, target_pk, adv_ranges, remaining_slots, shared_slots):
    eco, pkg = split_pkg_key(target_pk)
    if target_pk in existing_dep_upgs:
        return None
    cur_ver = dep["packages"][target_pk]
    rels = state["releases"].get(target_pk, [])
    target_cands = [
        r["version"] for r in rels
        if r.get("yanked_day") is None
        and ver_cmp(eco, r["version"], cur_ver) > 0
        and not is_exposed(eco, r["version"], adv_ranges)
    ]
    if not target_cands:
        return None
    target_cands.sort(key=functools.cmp_to_key(lambda a, b: ver_cmp(eco, a, b)))

    def slot_cost_of(add_map):
        extra_shared = list(shared_slots)
        cost = 0
        for pk, v in add_map.items():
            e, p = split_pkg_key(pk)
            if e == "plain":
                cost += 1
            else:
                found = any(se == e and sp == p and ver_cmp(e, sv, v) == 0 for se, sp, sv in extra_shared)
                if not found:
                    cost += 1
                    extra_shared.append((e, p, v))
        return cost

    def search(add_map, max_size):
        if slot_cost_of(add_map) > remaining_slots:
            return None
        combined = dict(existing_dep_upgs)
        combined.update(add_map)
        viol = check_dep_rule3(state, dep, combined)
        if viol is None:
            return dict(add_map)
        if len(add_map) >= max_size:
            return None
        kind = viol[0]
        if kind in ("missing_rel", "uninstalled"):
            return None
        if kind == "need_target":
            rpk, rng = viol[1], viol[2]
            if rpk in combined or rpk not in dep["packages"]:
                return None
            re_eco, _ = split_pkg_key(rpk)
            rcur = dep["packages"][rpk]
            cands = [
                r["version"] for r in state["releases"].get(rpk, [])
                if r.get("yanked_day") is None
                and ver_cmp(re_eco, r["version"], rcur) > 0
                and in_range(re_eco, r["version"], rng)
            ]
            cands.sort(key=functools.cmp_to_key(lambda a, b: ver_cmp(re_eco, a, b)))
            for cv in cands:
                add_map[rpk] = cv
                res = search(add_map, max_size)
                if res is not None:
                    return res
                del add_map[rpk]
            return None
        if kind == "need_holder":
            holder_pk, req_pk, req_ver = viol[1], viol[2], viol[3]
            if holder_pk in combined or holder_pk not in dep["packages"]:
                return None
            heco, _ = split_pkg_key(holder_pk)
            _, rpkg_name = split_pkg_key(req_pk)
            hcur = dep["packages"][holder_pk]
            cands = []
            for r in state["releases"].get(holder_pk, []):
                if r.get("yanked_day") is not None or ver_cmp(heco, r["version"], hcur) <= 0:
                    continue
                ok = True
                for rq in r.get("requires", []):
                    if rq["package"] == rpkg_name and not in_range(heco, req_ver, rq["range"]):
                        ok = False
                        break
                if ok:
                    cands.append(r["version"])
            cands.sort(key=functools.cmp_to_key(lambda a, b: ver_cmp(heco, a, b)))
            for cv in cands:
                add_map[holder_pk] = cv
                res = search(add_map, max_size)
                if res is not None:
                    return res
                del add_map[holder_pk]
            return None
        return None

    max_possible = min(len(dep["packages"]) - len(existing_dep_upgs), 8)
    for limit in range(2, max_possible + 1):
        for tv in target_cands:
            res = search({target_pk: tv}, limit)
            if res is not None:
                return res
    return None


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Exposure Dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 24px; color: #1f2937; }
  .row { display: flex; gap: 8px; align-items: center; margin-bottom: 16px; }
  .summary { display: flex; gap: 16px; margin-bottom: 16px; }
  .card { border: 1px solid #d1d5db; padding: 8px 12px; border-radius: 6px; }
  .err { color: #b91c1c; margin-bottom: 12px; font-weight: 600; }
  .exp-row { display: flex; gap: 12px; padding: 6px 0; border-bottom: 1px solid #e5e7eb; }
  [hidden] { display: none !important; }
</style>
</head>
<body>
  <h1>Exposure Operations Dashboard</h1>
  <div class="row">
    <input data-testid="dashboard-token" id="token" type="text" placeholder="Ops token" />
    <button data-testid="dashboard-open" id="openBtn" type="button">Open</button>
    <button data-testid="dashboard-refresh" id="refreshBtn" type="button">Refresh</button>
  </div>
  <div data-testid="dashboard-error" id="errBox" class="err" hidden></div>
  <div id="fleet" hidden>
    <div class="summary">
      <div class="card">Day: <span data-testid="summary-day" id="s-day"></span></div>
      <div class="card">Open: <span data-testid="summary-open-exposures" id="s-open"></span></div>
      <div class="card">Overdue: <span data-testid="summary-overdue" id="s-overdue"></span></div>
      <div class="card">Exploited: <span data-testid="summary-exploited-open" id="s-exp"></span></div>
      <div class="card">Risk: <span data-testid="summary-risk" id="s-risk"></span></div>
    </div>
    <div class="row">
      <label for="ecoSel">Ecosystem:</label>
      <select data-testid="exposures-ecosystem" id="ecoSel">
        <option value="">All</option>
        <option value="plain">plain</option>
        <option value="wren">wren</option>
        <option value="heron">heron</option>
        <option value="crane">crane</option>
      </select>
    </div>
    <div data-testid="exposures" id="expList"></div>
  </div>
<script>
(function() {
  const tokenEl = document.getElementById("token");
  const openBtn = document.getElementById("openBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const errBox = document.getElementById("errBox");
  const fleetEl = document.getElementById("fleet");
  const ecoSel = document.getElementById("ecoSel");
  const expList = document.getElementById("expList");
  let activeToken = "";

  function showError(msg) {
    errBox.textContent = msg;
    errBox.hidden = false;
    fleetEl.hidden = true;
    expList.innerHTML = "";
  }

  function renderExposures(items) {
    expList.innerHTML = "";
    for (const e of items) {
      const id = e.deployment_id + "/" + e.advisory_id;
      const row = document.createElement("div");
      row.className = "exp-row";
      row.setAttribute("data-testid", "exposure-" + id);

      const pkg = document.createElement("span");
      pkg.setAttribute("data-testid", "exposure-" + id + "-package");
      pkg.textContent = e.ecosystem + " " + e.package;

      const ver = document.createElement("span");
      ver.setAttribute("data-testid", "exposure-" + id + "-version");
      ver.textContent = e.version;

      const due = document.createElement("span");
      due.setAttribute("data-testid", "exposure-" + id + "-due");
      due.textContent = String(e.fix_by);

      const st = document.createElement("span");
      st.setAttribute("data-testid", "exposure-" + id + "-state");
      st.textContent = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");

      row.append(pkg, ver, due, st);
      expList.appendChild(row);
    }
  }

  async function loadFleet(tok) {
    const headers = { "Authorization": "Bearer " + tok };
    try {
      const sResp = await fetch("/summary", { headers });
      if (!sResp.ok) {
        showError("Unauthorized: ops token required.");
        return;
      }
      const sData = await sResp.json();
      const eco = ecoSel.value;
      const url = "/exposures?limit=50" + (eco ? ("&ecosystem=" + encodeURIComponent(eco)) : "");
      const eResp = await fetch(url, { headers });
      if (!eResp.ok) {
        showError("Failed to load exposures.");
        return;
      }
      const eData = await eResp.json();
      activeToken = tok;
      errBox.hidden = true;
      errBox.textContent = "";
      document.getElementById("s-day").textContent = String(sData.day);
      document.getElementById("s-open").textContent = String(sData.open_exposures);
      document.getElementById("s-overdue").textContent = String(sData.overdue);
      document.getElementById("s-exp").textContent = String(sData.exploited_open);
      document.getElementById("s-risk").textContent = String(sData.risk);
      renderExposures(eData.exposures || []);
      fleetEl.hidden = false;
    } catch (err) {
      showError("Network error.");
    }
  }

  openBtn.addEventListener("click", () => loadFleet(tokenEl.value.trim()));
  refreshBtn.addEventListener("click", () => loadFleet(activeToken || tokenEl.value.trim()));
  ecoSel.addEventListener("change", () => {
    if (!fleetEl.hidden) loadFleet(activeToken || tokenEl.value.trim());
  });
})();
</script>
</body>
</html>
"""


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

    def _send_html(self, status, html_text):
        raw = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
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

    def _parse_as_of_and_known(self, state, qs, allow_known=True):
        min_d = state.get("min_as_of", 0)
        hday = state["highest_day"]
        has_as_of = "as_of" in qs
        has_known = "known" in qs

        if has_as_of:
            raw_ao = qs["as_of"][0]
            if not re.fullmatch(r"[0-9]+", raw_ao):
                return None, None, (422, err_payload("validation_failed", "Invalid as_of."))
            as_of = int(raw_ao)
            if not (min_d <= as_of <= hday):
                return None, None, (422, err_payload("validation_failed", "as_of out of range."))
        else:
            as_of = hday

        if has_known:
            if not allow_known or not has_as_of:
                return None, None, (422, err_payload("validation_failed", "known requires as_of."))
            raw_kn = qs["known"][0]
            if not re.fullmatch(r"[0-9]+", raw_kn):
                return None, None, (422, err_payload("validation_failed", "Invalid known."))
            known = int(raw_kn)
            if not (max(as_of, min_d) <= known <= hday):
                return None, None, (422, err_payload("validation_failed", "known out of range."))
        else:
            known = hday

        return as_of, known, None

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        if path == "/dashboard":
            self._send_html(200, DASHBOARD_HTML)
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
                    as_of, known, err = self._parse_as_of_and_known(state, qs, allow_known=True)
                    if err:
                        self._send_json(*err)
                        return
                    snap = replay(state, as_of, known)
                    open_exps = [e for e in snap["exposures"].values() if e.get("closed_day") is None]
                    overdue_cnt = 0
                    exploited_cnt = 0
                    risk_sum = 0
                    for e in open_exps:
                        _, _, exploited, overdue, weight = exposure_metrics(snap, e, as_of)
                        if overdue:
                            overdue_cnt += 1
                        if exploited:
                            exploited_cnt += 1
                        risk_sum += weight
                    self._send_json(200, {
                        "day": as_of,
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
                    snap = replay(state, state["highest_day"], state["highest_day"])
                    if not ID_RE.fullmatch(aid) or aid not in snap["advisories"]:
                        self._send_json(404, err_payload("not_found", "Advisory not found."))
                        return
                    self._send_json(200, {"advisory": copy.deepcopy(snap["advisories"][aid])})
                    return

                if path.startswith("/deployments/"):
                    auth, err = self._auth(state, {"team", "ops"})
                    if err:
                        self._send_json(*err)
                        return
                    did = urllib.parse.unquote(path[len("/deployments/"):])
                    base_dep = state["base_deployments"].get(did)
                    if base_dep is None:
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return
                    if auth["role"] == "team" and base_dep["team_id"] != auth["team_id"]:
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return
                    as_of, known, err = self._parse_as_of_and_known(state, qs, allow_known=False)
                    if err:
                        self._send_json(*err)
                        return
                    snap = replay(state, as_of, known)
                    self._send_json(200, {"deployment": deployment_view(snap["deployments"][did])})
                    return

                if path == "/exposures":
                    auth, err = self._auth(state, {"team", "ops"})
                    if err:
                        self._send_json(*err)
                        return
                    dep_filter = qs.get("deployment_id", [None])[0] if "deployment_id" in qs else None
                    if dep_filter is not None:
                        base_dep = state["base_deployments"].get(dep_filter)
                        if base_dep is None:
                            self._send_json(404, err_payload("not_found", "Deployment not found."))
                            return
                        if auth["role"] == "team" and base_dep["team_id"] != auth["team_id"]:
                            self._send_json(404, err_payload("not_found", "Deployment not found."))
                            return
                    eco_filter = qs.get("ecosystem", [None])[0] if "ecosystem" in qs else None
                    if eco_filter is not None and eco_filter not in ECOSYSTEM_SET:
                        self._send_json(422, err_payload("validation_failed", "Invalid ecosystem."))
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
                    as_of, known, err = self._parse_as_of_and_known(state, qs, allow_known=True)
                    if err:
                        self._send_json(*err)
                        return

                    snap = replay(state, as_of, known)
                    rows = []
                    for e in snap["exposures"].values():
                        if e.get("closed_day") is not None:
                            continue
                        if dep_filter is not None and e["deployment_id"] != dep_filter:
                            continue
                        if eco_filter is not None and e.get("ecosystem", "plain") != eco_filter:
                            continue
                        if auth["role"] == "team":
                            dep = snap["deployments"][e["deployment_id"]]
                            if dep["team_id"] != auth["team_id"]:
                                continue
                        key = (e["deployment_id"], e["advisory_id"])
                        if after_key is not None and key <= after_key:
                            continue
                        rows.append((key, exposure_view(state, snap, e, as_of)))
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
                    if not is_non_neg_int(body.get("highest_day")) or "tokens" not in body or "teams" not in body:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid import schema."))
                        return
                    imported = migrate_state(body, from_import=True)
                    self.server.store.save(conn, imported)
                    conn.execute("COMMIT;")
                    self._send_empty(204)
                    return

                role_map = {
                    "/tokens": {"ops"},
                    "/releases": {"feed"},
                    "/yanks": {"feed"},
                    "/advisories": {"feed"},
                    "/plans": {"ops"},
                    "/freezes": {"team", "ops"},
                    "/acceptances": {"team", "ops"},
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
                elif path.startswith("/advisories/") and path.endswith("/amendments"):
                    allowed_roles = {"feed"}
                    kind = "amendments"
                    target_id = urllib.parse.unquote(path[len("/advisories/"):-len("/amendments")])
                elif path.startswith("/advisories/") and path.endswith("/withdrawal"):
                    allowed_roles = {"feed"}
                    kind = "withdrawal"
                    target_id = urllib.parse.unquote(path[len("/advisories/"):-len("/withdrawal")])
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

                auth, err = self._auth(state, allowed_roles)
                if err:
                    conn.execute("ROLLBACK;")
                    self._send_json(*err)
                    return

                now_snap = replay(state, state["highest_day"], state["highest_day"]) if kind in ("exploited", "amendments", "withdrawal", "/acceptances", "/advisories") else None

                if kind in ("exploited", "amendments", "withdrawal"):
                    if not ID_RE.fullmatch(target_id) or target_id not in now_snap["advisories"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Advisory not found."))
                        return
                elif kind in ("scans", "changes"):
                    if not ID_RE.fullmatch(target_id) or target_id not in state["base_deployments"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return

                idem_key, err = self._check_idempotency_key()
                if err:
                    conn.execute("ROLLBACK;")
                    self._send_json(*err)
                    return

                body, ok = self._parse_json_strict(raw_body)
                if not ok:
                    conn.execute("ROLLBACK;")
                    self._send_json(422, err_payload("validation_failed", "Invalid JSON body."))
                    return

                body_hash = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                ck = f"{caller_key_of(auth)}\0{idem_key}"
                prev = state["idempotency"].get(ck)
                if prev is not None:
                    raw_hash = hashlib.sha256(raw_body).hexdigest()
                    if prev["path"] != path or (prev["body_hash"] != body_hash and prev["body_hash"] != raw_hash):
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("idempotency_key_reuse", "Idempotency key reused with different request."))
                        return
                    conn.execute("COMMIT;")
                    self._send_json(prev["status"], prev["body"])
                    return

                def finish(status, resp_body):
                    state["idempotency"][ck] = {
                        "path": path,
                        "body_hash": body_hash,
                        "status": status,
                        "body": resp_body,
                    }
                    self.server.store.save(conn, state)
                    conn.execute("COMMIT;")
                    self._send_json(status, resp_body)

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
                    keys = set(body.keys())
                    if not {"package", "version", "day"}.issubset(keys) or not keys.issubset({"ecosystem", "package", "version", "day", "requires"}):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid release payload."))
                        return
                    eco = body.get("ecosystem", "plain")
                    pkg, ver, day = body["package"], body["version"], body["day"]
                    reqs = body.get("requires", [])
                    if (
                        eco not in ECOSYSTEM_SET
                        or not isinstance(pkg, str) or not PKG_RE.fullmatch(pkg)
                        or parse_version(eco, ver) is None
                        or not is_non_neg_int(day)
                        or not validate_requires(eco, pkg, reqs)
                    ):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid release fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    if find_release(state, eco, pkg, ver) is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_released", "Version already released."))
                        return
                    rec = {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "day": day,
                        "requires": copy.deepcopy(reqs),
                        "yanked_day": None,
                    }
                    state["releases"].setdefault(pkg_key(eco, pkg), []).append(rec)
                    state["highest_day"] = day
                    finish(201, {"release": {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "day": day,
                        "requires": copy.deepcopy(reqs),
                    }})
                    return

                if kind == "/yanks":
                    keys = set(body.keys())
                    if not {"package", "version", "day"}.issubset(keys) or not keys.issubset({"ecosystem", "package", "version", "day"}):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid yank payload."))
                        return
                    eco = body.get("ecosystem", "plain")
                    pkg, ver, day = body["package"], body["version"], body["day"]
                    if eco not in ECOSYSTEM_SET or not isinstance(pkg, str) or not PKG_RE.fullmatch(pkg) or parse_version(eco, ver) is None or not is_non_neg_int(day):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid yank fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    rel = find_release(state, eco, pkg, ver)
                    if rel is None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("unknown_release", "Version not released."))
                        return
                    if rel.get("yanked_day") is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_yanked", "Release already yanked."))
                        return
                    rel["yanked_day"] = day
                    state["highest_day"] = day
                    finish(200, {"yank": {"ecosystem": eco, "package": pkg, "version": rel["version"], "day": day}})
                    return

                if kind == "/freezes":
                    if set(body.keys()) != {"deployment_id", "from", "until", "day"}:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid freeze payload."))
                        return
                    did, fday, uday, day = body["deployment_id"], body["from"], body["until"], body["day"]
                    if (
                        not isinstance(did, str) or not ID_RE.fullmatch(did)
                        or not is_non_neg_int(day) or not is_non_neg_int(fday) or not is_non_neg_int(uday)
                        or fday < day or uday < fday
                    ):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid freeze fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    dep = state["base_deployments"].get(did)
                    if dep is None or (auth["role"] == "team" and dep["team_id"] != auth["team_id"]):
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return
                    fr = {"deployment_id": did, "from": fday, "until": uday, "day": day}
                    state["freezes"].append(fr)
                    state["highest_day"] = day
                    finish(201, {"freeze": fr})
                    return

                if kind == "/acceptances":
                    if set(body.keys()) != {"deployment_id", "advisory_id", "until", "day"}:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid acceptance payload."))
                        return
                    did, aid, until, day = body["deployment_id"], body["advisory_id"], body["until"], body["day"]
                    if (
                        not isinstance(did, str) or not ID_RE.fullmatch(did)
                        or not isinstance(aid, str) or not ID_RE.fullmatch(aid)
                        or not is_non_neg_int(day) or not is_non_neg_int(until) or until < day
                    ):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid acceptance fields."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    dep = state["base_deployments"].get(did)
                    if dep is None or (auth["role"] == "team" and dep["team_id"] != auth["team_id"]):
                        conn.execute("ROLLBACK;")
                        self._send_json(404, err_payload("not_found", "Deployment not found."))
                        return
                    exp = now_snap["exposures"].get(f"{did}\0{aid}")
                    if exp is None or exp.get("closed_day") is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("not_exposed", "Deployment is not exposed to advisory."))
                        return
                    state["highest_day"] = day
                    append_event(state, "acceptance", day, {"deployment_id": did, "advisory_id": aid, "until": until})
                    finish(201, {"acceptance": {"deployment_id": did, "advisory_id": aid, "from": day, "until": until}})
                    return

                if kind == "/advisories":
                    req_k = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
                    keys = set(body.keys())
                    if not req_k.issubset(keys) or not keys.issubset(req_k | {"ecosystem"}):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid advisory payload."))
                        return
                    eco = body.get("ecosystem", "plain")
                    aid, pkg, rngs, sev, lik, day = (
                        body["advisory_id"], body["package"], body["ranges"],
                        body["severity"], body["likelihood"], body["day"],
                    )
                    if (
                        eco not in ECOSYSTEM_SET
                        or not isinstance(aid, str) or not ID_RE.fullmatch(aid)
                        or not isinstance(pkg, str) or not PKG_RE.fullmatch(pkg)
                        or not validate_ranges(eco, rngs)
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
                    if aid in now_snap["advisories"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_exists", "Advisory already exists."))
                        return
                    adv = {
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "ranges": copy.deepcopy(rngs),
                        "severity": sev,
                        "likelihood": lik,
                        "published_day": day,
                        "exploited_day": None,
                        "amended_day": None,
                        "withdrawn_day": None,
                    }
                    state["highest_day"] = day
                    append_event(state, "advisory_publish", day, {"advisory": adv})
                    finish(201, {"advisory": copy.deepcopy(adv)})
                    return

                if kind == "amendments":
                    keys = set(body.keys())
                    if "day" not in keys or not keys.issubset({"day", "ranges", "severity"}) or ("ranges" not in keys and "severity" not in keys):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid amendment payload."))
                        return
                    day = body["day"]
                    adv = now_snap["advisories"][target_id]
                    eco = adv.get("ecosystem", "plain")
                    if not is_non_neg_int(day):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid day."))
                        return
                    if "ranges" in body and not validate_ranges(eco, body["ranges"]):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid ranges."))
                        return
                    if "severity" in body and (not is_strict_int(body["severity"]) or not (0 <= body["severity"] <= 100)):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid severity."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    if adv.get("withdrawn_day") is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("withdrawn", "Advisory is withdrawn."))
                        return
                    ev_payload = {"advisory_id": target_id}
                    if "ranges" in body:
                        ev_payload["ranges"] = copy.deepcopy(body["ranges"])
                    if "severity" in body:
                        ev_payload["severity"] = body["severity"]
                    state["highest_day"] = day
                    append_event(state, "advisory_amend", day, ev_payload)
                    updated = replay(state, day, day)["advisories"][target_id]
                    finish(200, {"advisory": copy.deepcopy(updated)})
                    return

                if kind == "withdrawal":
                    if set(body.keys()) != {"day"} or not is_non_neg_int(body["day"]):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid withdrawal payload."))
                        return
                    day = body["day"]
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    adv = now_snap["advisories"][target_id]
                    if adv.get("withdrawn_day") is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("withdrawn", "Advisory already withdrawn."))
                        return
                    state["highest_day"] = day
                    append_event(state, "advisory_withdraw", day, {"advisory_id": target_id})
                    updated = replay(state, day, day)["advisories"][target_id]
                    finish(200, {"advisory": copy.deepcopy(updated)})
                    return

                if kind == "exploited":
                    keys = set(body.keys())
                    if "day" not in keys or not keys.issubset({"day", "since"}):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid exploited payload."))
                        return
                    day = body["day"]
                    if not is_non_neg_int(day):
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid day."))
                        return
                    since = body.get("since", day)
                    if not is_non_neg_int(since) or since > day:
                        conn.execute("ROLLBACK;")
                        self._send_json(422, err_payload("validation_failed", "Invalid since."))
                        return
                    if day < state["highest_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale day."))
                        return
                    adv = now_snap["advisories"][target_id]
                    if adv.get("withdrawn_day") is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("withdrawn", "Advisory is withdrawn."))
                        return
                    if since < adv["published_day"]:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("before_publication", "since is before publication."))
                        return
                    if adv["exploited_day"] is not None:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("already_exploited", "Advisory already exploited."))
                        return
                    state["highest_day"] = day
                    append_event(state, "advisory_exploit", day, {"advisory_id": target_id, "since": since})
                    updated = replay(state, day, day)["advisories"][target_id]
                    finish(200, {"advisory": copy.deepcopy(updated)})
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
                        if not isinstance(item, dict):
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Invalid scan package entry."))
                            return
                        ikeys = set(item.keys())
                        if not {"package", "version"}.issubset(ikeys) or not ikeys.issubset({"ecosystem", "package", "version"}):
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Invalid scan package keys."))
                            return
                        eco = item.get("ecosystem", "plain")
                        p, v = item["package"], item["version"]
                        pk = pkg_key(eco, p)
                        if eco not in ECOSYSTEM_SET or not isinstance(p, str) or not PKG_RE.fullmatch(p) or parse_version(eco, v) is None or pk in seen_pkgs:
                            conn.execute("ROLLBACK;")
                            self._send_json(422, err_payload("validation_failed", "Duplicate or invalid scan package."))
                            return
                        seen_pkgs.add(pk)
                        pkg_map[pk] = v
                    min_scan_day = max(state["highest_day"] - 14, state.get("min_as_of", 0))
                    if day < min_scan_day:
                        conn.execute("ROLLBACK;")
                        self._send_json(409, err_payload("stale_time", "Stale scan day."))
                        return
                    for pk, v in pkg_map.items():
                        eco, p = split_pkg_key(pk)
                        if find_release(state, eco, p, v) is None:
                            conn.execute("ROLLBACK;")
                            self._send_json(409, err_payload("unknown_release", "Unreleased package version."))
                            return
                    if day > state["highest_day"]:
                        state["highest_day"] = day
                    append_event(state, "scan", day, {"deployment_id": target_id, "packages": pkg_map})
                    cur_dep = replay(state, state["highest_day"], state["highest_day"])["deployments"][target_id]
                    finish(200, {"deployment": deployment_view(cur_dep)})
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
                    ev_payload = {"deployment_id": target_id}
                    if "criticality" in body:
                        ev_payload["criticality"] = body["criticality"]
                    if "windows" in body:
                        ev_payload["windows"] = list(body["windows"])
                    state["highest_day"] = day
                    append_event(state, "change", day, ev_payload)
                    cur_dep = replay(state, day, day)["deployments"][target_id]
                    finish(200, {"deployment": deployment_view(cur_dep)})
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

                    snap = replay(state, day, day)
                    ordered = []
                    for e in snap["exposures"].values():
                        if e.get("closed_day") is not None:
                            continue
                        _, acc_until, _, _, w = exposure_metrics(snap, e, day)
                        if acc_until is not None:
                            continue
                        ordered.append((-w, e["deployment_id"], e["advisory_id"], e))
                    ordered.sort(key=lambda x: (x[0], x[1], x[2]))

                    upgrades = []
                    dep_upgrades = {}
                    shared_slots = []
                    slots_used = 0

                    def shares_slot(eco, pkg, ver):
                        if eco == "plain":
                            return False
                        return any(se == eco and sp == pkg and ver_cmp(eco, sv, ver) == 0 for se, sp, sv in shared_slots)

                    def apply_upgrade(did, pk, ver):
                        nonlocal slots_used
                        eco, pkg = split_pkg_key(pk)
                        dep_upgrades.setdefault(did, {})[pk] = ver
                        if not shares_slot(eco, pkg, ver):
                            slots_used += 1
                            if eco != "plain":
                                shared_slots.append((eco, pkg, ver))
                        upgrades.append({
                            "deployment_id": did,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                        })

                    def is_closed_by_plan(e):
                        did = e["deployment_id"]
                        eco = e.get("ecosystem", "plain")
                        pk = pkg_key(eco, e["package"])
                        if pk not in dep_upgrades.get(did, {}):
                            return False
                        adv = snap["advisories"][e["advisory_id"]]
                        return not is_exposed(eco, dep_upgrades[did][pk], adv["ranges"])

                    while True:
                        added_single = False
                        for _, did, aid, e in ordered:
                            if is_closed_by_plan(e):
                                continue
                            dep = snap["deployments"][did]
                            if is_frozen(state, did, day) or (day % 7) not in dep["windows"]:
                                continue
                            eco = e.get("ecosystem", "plain")
                            pkg = e["package"]
                            pk = pkg_key(eco, pkg)
                            if pk in dep_upgrades.get(did, {}):
                                continue
                            cur_ver = e["version"]
                            adv = snap["advisories"][aid]
                            cands = [
                                r["version"] for r in state["releases"].get(pk, [])
                                if r.get("yanked_day") is None
                                and ver_cmp(eco, r["version"], cur_ver) > 0
                                and not is_exposed(eco, r["version"], adv["ranges"])
                            ]
                            if not cands:
                                continue
                            cands.sort(key=functools.cmp_to_key(lambda a, b: ver_cmp(eco, a, b)))
                            existing = dep_upgrades.get(did, {})
                            chosen = None
                            for cv in cands:
                                cost = 0 if shares_slot(eco, pkg, cv) else 1
                                if slots_used + cost > slots:
                                    continue
                                trial = dict(existing)
                                trial[pk] = cv
                                if check_dep_rule3(state, dep, trial) is None:
                                    chosen = cv
                                    break
                            if chosen is not None:
                                apply_upgrade(did, pk, chosen)
                                added_single = True
                                break
                        if added_single:
                            continue

                        added_group = False
                        for _, did, aid, e in ordered:
                            if is_closed_by_plan(e):
                                continue
                            dep = snap["deployments"][did]
                            if is_frozen(state, did, day) or (day % 7) not in dep["windows"]:
                                continue
                            eco = e.get("ecosystem", "plain")
                            pk = pkg_key(eco, e["package"])
                            if pk in dep_upgrades.get(did, {}):
                                continue
                            adv = snap["advisories"][aid]
                            group = find_minimal_upgrade_set(
                                state, dep, dep_upgrades.get(did, {}), pk,
                                adv["ranges"], slots - slots_used, shared_slots
                            )
                            if group is not None:
                                for gpk in sorted(group.keys()):
                                    apply_upgrade(did, gpk, group[gpk])
                                added_group = True
                                break
                        if not added_group:
                            break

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
