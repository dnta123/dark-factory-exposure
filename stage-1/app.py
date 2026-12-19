"""Exposure Stage 1 HTTP service.

The process keeps a single JSON state document under DATA_DIR. All request-side
state transitions share one lock; the document is replaced atomically after
each accepted change, so request concurrency and process restarts preserve the
same state and idempotency ledger.
"""
import copy
import hashlib
import json
import os
import re
import threading
import uuid
from functools import wraps

from flask import Flask, jsonify, make_response, request
from werkzeug.exceptions import HTTPException

app = Flask(__name__)
DATA_DIR = os.environ.get("DATA_DIR", "/data")
STATE_FILE = os.path.join(DATA_DIR, "state.json")
LOCK = threading.RLock()
MAX_PLAN_SLOTS = 100
DEFAULT_FIX_WINDOW = 7


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def initial_state():
    return {
        "day": 0,
        "tokens": {},
        "teams": {},
        "releases": {},
        "advisories": {},
        "deployments": {},
        "exposures": {},
        "plans": {},
        "idem": {},
    }


def load_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as stream:
            state = json.load(stream)
        base = initial_state()
        if not isinstance(state, dict):
            return base
        base.update(state)
        if not is_int(base.get("day")) or base["day"] < 0:
            return initial_state()
        base["tokens"] = normalize_token_map(base.get("tokens"))
        base["teams"] = normalize_teams(base.get("teams"))
        base["deployments"] = normalize_deployments(base.get("deployments"))
        hydrate_fixture_tokens(base, state)
        return base
    except (OSError, ValueError, TypeError):
        return initial_state()


def normalize_teams(value):
    if isinstance(value, dict):
        return value
    normalized = {}
    if isinstance(value, list):
        for team in value:
            if not isinstance(team, dict):
                continue
            caller = team.get("id", team.get("team_id", team.get("caller")))
            if isinstance(caller, str) and caller:
                normalized[caller] = {key: item for key, item in team.items() if key != "token"}
    return normalized


def normalize_deployments(value):
    normalized = {}
    if isinstance(value, dict):
        entries = value.items()
    elif isinstance(value, list):
        entries = ((None, deployment) for deployment in value)
    else:
        return normalized
    for supplied_id, deployment in entries:
        if not isinstance(deployment, dict):
            continue
        deployment_id = deployment.get("id", supplied_id)
        if not isinstance(deployment_id, str) or not deployment_id:
            continue
        record = dict(deployment)
        record["id"] = deployment_id
        if "team" not in record and isinstance(record.get("team_id"), str):
            record["team"] = record["team_id"]
        record.setdefault("scans", [])
        normalized[deployment_id] = record
    return normalized


def normalize_token_map(value):
    if not isinstance(value, dict):
        return {}
    normalized = {}
    for token, record in value.items():
        if not isinstance(token, str) or not token:
            continue
        if isinstance(record, str):
            record = {"role": record, "caller": record}
        if not isinstance(record, dict):
            continue
        role = record.get("role")
        caller = record.get("caller")
        if isinstance(role, str) and role in {"ops", "feed", "scanner", "team"} and isinstance(caller, str) and caller:
            normalized[token] = {"role": role, "caller": caller}
    return normalized


def hydrate_fixture_tokens(state, fixture):
    for field, role in (("ops_token", "ops"), ("feed_token", "feed"), ("scanner_token", "scanner")):
        token = fixture.get(field)
        if isinstance(token, str) and token:
            state["tokens"].setdefault(token, {"role": role, "caller": role})
    state["teams"] = normalize_teams(fixture.get("teams", state.get("teams", {})))
    team_list = fixture.get("teams")
    if isinstance(team_list, list):
        for team in team_list:
            if not isinstance(team, dict):
                continue
            token = team.get("token")
            caller = team.get("id", team.get("team_id", team.get("caller")))
            if isinstance(token, str) and token and isinstance(caller, str) and caller:
                state["tokens"].setdefault(token, {"role": "team", "caller": caller})


STATE = load_state()


def save_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    temporary = STATE_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(STATE, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, STATE_FILE)


def response(value, status=200):
    return make_response(jsonify(value), status)


ERROR_MESSAGES = {
    "unauthorized": "A valid Bearer token is required.",
    "forbidden": "This token does not have permission for this operation.",
    "validation_failed": "The request body or parameters are invalid.",
    "not_found": "The requested resource was not found.",
    "duplicate": "A resource with this identifier already exists.",
    "idempotency_key_reuse": "The idempotency key was already used for a different request.",
    "stale_time": "The request is older than the latest accepted day.",
    "internal_error": "The request could not be completed.",
    "method_not_allowed": "The HTTP method is not supported for this path.",
}


def error(code, status, message=None):
    return response({"error": {"code": code, "message": message or ERROR_MESSAGES.get(code, "The request failed.")}}, status)


@app.errorhandler(HTTPException)
def handle_http_error(exc):
    code = "not_found" if exc.code == 404 else "method_not_allowed" if exc.code == 405 else "validation_failed"
    return error(code, exc.code or 400)


@app.errorhandler(Exception)
def handle_unexpected_error(_exc):
    return error("internal_error", 500)


def valid_semver(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value
    ):
        return False
    return all(int(part) <= 999_999_999 for part in value.split("."))


def semver_key(value):
    return tuple(int(part) for part in value.split("."))


def affected_range_matches(specification, version):
    if not valid_semver(version):
        return True
    candidate = semver_key(version)
    if isinstance(specification, str):
        if valid_semver(specification):
            return candidate == semver_key(specification)
        terms = re.findall(r"(>=|<=|>|<|=)\s*(\d+\.\d+\.\d+)", specification)
        if not terms:
            return False
        for operator, bound in terms:
            if not valid_semver(bound):
                return False
            target = semver_key(bound)
            if operator == ">=" and candidate < target:
                return False
            if operator == "<=" and candidate > target:
                return False
            if operator == ">" and candidate <= target:
                return False
            if operator == "<" and candidate >= target:
                return False
            if operator == "=" and candidate != target:
                return False
        return True
    if isinstance(specification, dict):
        if "versions" in specification:
            return isinstance(specification["versions"], list) and version in specification["versions"]
        if "version" in specification:
            return version == specification["version"]
        introduced = specification.get("introduced", specification.get("from"))
        fixed = specification.get("fixed", specification.get("to"))
        last_affected = specification.get("last_affected")
        if introduced is not None and (not valid_semver(introduced) or candidate < semver_key(introduced)):
            return False
        if fixed is not None and (not valid_semver(fixed) or candidate >= semver_key(fixed)):
            return False
        if last_affected is not None and (not valid_semver(last_affected) or candidate > semver_key(last_affected)):
            return False
        return affected_range_matches(specification["range"], version) if "range" in specification else True
    return False


def affected_by_advisory(advisory, finding, deployment):
    version = None
    package = None
    if isinstance(finding, dict):
        version = finding.get("version") or finding.get("detected_version")
        package = finding.get("package")
    version = version or deployment.get("version")
    package = package or advisory.get("package")
    if package != advisory.get("package"):
        return False
    if version is None:
        return True
    fix_version = advisory.get("fix_version")
    if fix_version and valid_semver(version) and semver_key(version) >= semver_key(fix_version):
        return False
    affected = advisory.get("affected", [])
    if not affected:
        return False
    return any(affected_range_matches(item, version) for item in affected)


def authenticate(required=None):
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer ") or not header[7:].strip():
        return None, error("unauthorized", 401)
    token = header[7:].strip()
    token_record = STATE["tokens"].get(token)
    if isinstance(token_record, str):
        token_record = {"role": token_record, "caller": token_record}
    if token_record is None:
        return None, error("forbidden", 403)
    if required is not None:
        choices = required if isinstance(required, (tuple, list, set)) else (required,)
        if token_record.get("role") not in choices:
            return None, error("forbidden", 403)
    return token_record, None


def read_body(allowed, required=(), types=None):
    if not request.is_json:
        return None, error("validation_failed", 422)
    try:
        body = request.get_json(force=False)
    except Exception:
        return None, error("validation_failed", 422)
    if not isinstance(body, dict):
        return None, error("validation_failed", 422)
    if any(name not in allowed for name in body):
        return None, error("validation_failed", 422)
    if any(name not in body for name in required):
        return None, error("validation_failed", 422)
    for name, check in (types or {}).items():
        if name in body and not check(body[name]):
            return None, error("validation_failed", 422)
    if "day" in body and (not is_int(body["day"]) or body["day"] < 0):
        return None, error("validation_failed", 422)
    if "stale_time" in body and (not is_int(body["stale_time"]) or body["stale_time"] < 0):
        return None, error("validation_failed", 422)
    return body, None


def string_value(value):
    return isinstance(value, str) and bool(value)


def list_value(value):
    return isinstance(value, list)


def token_role(value):
    return isinstance(value, str) and value in {"ops", "feed", "scanner", "team"}


def any_value(_value):
    return True


def exists_in(collection, key):
    return str(key) in STATE[collection]


def advance_day(body):
    day = body.get("day", STATE["day"])
    if is_int(day) and day > STATE["day"]:
        STATE["day"] = day


def mutation(role, allowed, required=(), types=None, path_check=None, body_check=None):
    """Apply the public validation sequence before executing a state change."""
    def decorate(handler):
        @wraps(handler)
        def wrapped(*args, **kwargs):
            token_record, failed = authenticate(role)
            if failed:
                return failed
            with LOCK:
                if path_check is not None:
                    path_error = path_check(*args, **kwargs)
                    if path_error is not None:
                        return path_error
                body, failed = read_body(allowed, required, types)
                if failed:
                    return failed
                if body_check is not None and not body_check(body):
                    return error("validation_failed", 422)
                key = request.headers.get("Idempotency-Key")
                if key is not None and not 1 <= len(key) <= 200:
                    return error("validation_failed", 422)
                signature = hashlib.sha256(
                    request.path.encode("utf-8") + b"\0" + (request.get_data(cache=True) or b"")
                ).hexdigest()
                ledger_key = None
                if key is not None:
                    ledger_key = str(token_record.get("caller", "")) + "\0" + key
                    previous = STATE["idem"].get(ledger_key)
                    if previous is not None:
                        if previous.get("signature") != signature:
                            return error("idempotency_key_reuse", 409)
                        return make_response(
                            previous["body"],
                            previous["status"],
                            {"Content-Type": "application/json"},
                        )
                stale_time = body.get("stale_time")
                if stale_time is not None and stale_time < STATE["day"]:
                    return error("stale_time", 409)
                result = handler(token_record, body, *args, **kwargs)
                if key is not None and result.status_code < 400:
                    STATE["idem"][ledger_key] = {
                        "signature": signature,
                        "body": result.get_data().decode("utf-8"),
                        "status": result.status_code,
                    }
                    save_state()
                return result
        return wrapped
    return decorate


@app.get("/health")
def health():
    return response({"status": "ok"})


@app.post("/_test/reset")
def reset():
    global STATE
    if request.data:
        if not request.is_json:
            return error("validation_failed", 422)
        try:
            fixture = request.get_json(force=False)
        except Exception:
            return error("validation_failed", 422)
        if not isinstance(fixture, dict):
            return error("validation_failed", 422)
    else:
        fixture = {}
    with LOCK:
        fresh = initial_state()
        for field, role in (("ops_token", "ops"), ("feed_token", "feed"), ("scanner_token", "scanner")):
            token = fixture.get(field)
            if token is None:
                continue
            if not isinstance(token, str) or not token.strip() or token in fresh["tokens"]:
                return error("validation_failed", 422)
            fresh["tokens"][token] = {"role": role, "caller": role}
        teams = fixture.get("teams", [])
        if isinstance(teams, list):
            team_entries = ((None, team) for team in teams)
        elif isinstance(teams, dict):
            team_entries = teams.items()
        else:
            return error("validation_failed", 422)
        for supplied_id, team in team_entries:
            if not isinstance(team, dict):
                return error("validation_failed", 422)
            token = team.get("token")
            caller = team.get("id", team.get("team_id", team.get("caller", supplied_id)))
            if not isinstance(caller, str) or not caller.strip():
                return error("validation_failed", 422)
            if token is not None:
                if not isinstance(token, str) or not token.strip() or token in fresh["tokens"]:
                    return error("validation_failed", 422)
                fresh["tokens"][token] = {"role": "team", "caller": caller}
            fresh.setdefault("teams", {})[caller] = {key: value for key, value in team.items() if key != "token"}
        deployments = fixture.get("deployments", [])
        normalized_deployments = normalize_deployments(deployments)
        expected_count = len(deployments) if isinstance(deployments, (list, dict)) else -1
        if expected_count < 0 or len(normalized_deployments) != expected_count:
            return error("validation_failed", 422)
        fresh["deployments"] = normalized_deployments
        STATE = fresh
        save_state()
    return make_response("", 204)


@app.get("/_test/export")
def export_state():
    _, failed = authenticate("ops")
    if failed:
        return failed
    with LOCK:
        return response(copy.deepcopy(STATE))


@app.post("/_test/import")
def import_state():
    global STATE
    _, failed = authenticate("ops")
    if failed:
        return failed
    if not request.is_json:
        return error("validation_failed", 422)
    try:
        imported = request.get_json(force=False)
    except Exception:
        return error("validation_failed", 422)
    if not isinstance(imported, dict):
        return error("validation_failed", 422)
    required = set(initial_state()) - {"teams"}
    if not required.issubset(imported) or not is_int(imported.get("day")) or imported["day"] < 0:
        return error("validation_failed", 422)
    if any(not isinstance(imported.get(key), dict) for key in required - {"day"}):
        return error("validation_failed", 422)
    with LOCK:
        imported.setdefault("teams", {})
        imported["tokens"] = normalize_token_map(imported["tokens"])
        imported["teams"] = normalize_teams(imported.get("teams"))
        imported["deployments"] = normalize_deployments(imported.get("deployments"))
        hydrate_fixture_tokens(imported, imported)
        STATE = imported
        save_state()
    return make_response("", 204)


def normalize_token_request(body):
    caller = body.get("caller")
    team_id = body.get("team_id")
    if caller is not None and team_id is not None and caller != team_id:
        return False
    if caller is None:
        if team_id is not None:
            body["caller"] = team_id
        elif body.get("role") != "team":
            # Preserve the established per-role caller when callers omit the
            # optional field, so the documented feed replacement rotates it.
            body["caller"] = body.get("role")
        else:
            return False
    return True


@app.post("/tokens")
@mutation("ops", {"caller", "team_id", "role", "token", "day", "stale_time"}, ("role",), {
    "caller": string_value, "team_id": string_value, "role": token_role, "token": string_value,
}, body_check=normalize_token_request)
def create_token(_record, body):
    token = body.get("token") or uuid.uuid4().hex
    if token in STATE["tokens"] and STATE["tokens"][token] != {"caller": body["caller"], "role": body["role"]}:
        return error("duplicate", 409)
    # A caller has one active credential per role. Rotate it atomically, so
    # the old Bearer credential stops authenticating as soon as this succeeds.
    for old_token, old_record in list(STATE["tokens"].items()):
        if old_record.get("caller") == body["caller"] and old_record.get("role") == body["role"] and old_token != token:
            del STATE["tokens"][old_token]
    STATE["tokens"][token] = {"caller": body["caller"], "role": body["role"]}
    advance_day(body)
    save_state()
    return response({"token": token, "caller": body["caller"], "role": body["role"]}, 200)


@app.post("/releases")
@mutation("feed", {"id", "name", "package", "version", "day", "stale_time"}, ("package", "version"), {
    "id": string_value, "name": string_value, "package": string_value, "version": valid_semver,
})
def create_release(_record, body):
    release_id = body.get("id", f"{body['package']}@{body['version']}")
    if release_id in STATE["releases"]:
        return error("duplicate", 409)
    release = dict(body)
    release["id"] = release_id
    STATE["releases"][release_id] = release
    advance_day(body)
    save_state()
    return response(STATE["releases"][release_id], 201)


def valid_affected(value):
    if not isinstance(value, list):
        return False
    for item in value:
        if isinstance(item, str):
            if not item or (not valid_semver(item) and not re.search(r"(>=|<=|>|<|=)\s*\d+\.\d+\.\d+", item)):
                return False
        elif isinstance(item, dict):
            if any(key not in {"version", "versions", "introduced", "from", "fixed", "to", "last_affected", "range"} for key in item):
                return False
            if "versions" in item and (not isinstance(item["versions"], list) or any(not valid_semver(v) for v in item["versions"])):
                return False
            for key in ("version", "introduced", "from", "fixed", "to", "last_affected"):
                if key in item and not valid_semver(item[key]):
                    return False
            if "range" in item and not isinstance(item["range"], str):
                return False
        else:
            return False
    return True


@app.post("/advisories")
@mutation("feed", {"id", "package", "affected", "fix_version", "day", "stale_time"}, ("id", "package", "affected"), {
    "id": string_value, "package": string_value, "affected": valid_affected,
    "fix_version": valid_semver,
})
def create_advisory(_record, body):
    advisory_id = body["id"]
    if advisory_id in STATE["advisories"]:
        return error("duplicate", 409)
    advisory = dict(body)
    advisory["exploited"] = False
    STATE["advisories"][advisory_id] = advisory
    advance_day(body)
    save_state()
    return response(advisory, 201)


def advisory_path_check(advisory_id):
    return None if exists_in("advisories", advisory_id) else error("not_found", 404)


@app.post("/advisories/<advisory_id>/exploited")
@mutation("feed", {"day", "stale_time"}, path_check=advisory_path_check)
def mark_exploited(_record, body, advisory_id):
    STATE["advisories"][advisory_id]["exploited"] = True
    advance_day(body)
    save_state()
    return response(STATE["advisories"][advisory_id])


@app.get("/advisories/<advisory_id>")
def get_advisory(advisory_id):
    _, failed = authenticate("ops")
    if failed:
        return failed
    with LOCK:
        advisory = STATE["advisories"].get(advisory_id)
        if advisory is None:
            return error("not_found", 404)
        return response(advisory)


def deployment_path_check(deployment_id):
    return None if exists_in("deployments", deployment_id) else error("not_found", 404)


def new_deployment_path_check(deployment_id):
    return None if re.fullmatch(r"[A-Za-z0-9._:-]{1,200}", deployment_id) else error("not_found", 404)


def valid_findings(value):
    if not isinstance(value, list):
        return False
    allowed = {"advisory_id", "advisory", "id", "package", "version", "detected_version"}
    for finding in value:
        if isinstance(finding, str):
            if not finding:
                return False
        elif isinstance(finding, dict):
            if any(key not in allowed for key in finding):
                return False
            if not any(isinstance(finding.get(key), str) and finding[key] for key in ("advisory_id", "advisory", "id")):
                return False
            if any(key in finding and not string_value(finding[key]) for key in ("advisory_id", "advisory", "id", "package")):
                return False
            for key in ("version", "detected_version"):
                if key in finding and not valid_semver(finding[key]):
                    return False
        else:
            return False
    return True


def matching_advisory_id(finding):
    if isinstance(finding, str):
        return finding
    for key in ("advisory_id", "advisory", "id"):
        value = finding.get(key)
        if isinstance(value, str):
            return value
    return None


def open_or_update_exposure(deployment, advisory, finding, day):
    advisory_id = advisory["id"]
    deployment_id = deployment["id"]
    key = deployment_id + "\0" + advisory_id
    existing = STATE["exposures"].get(key)
    finding_version = None
    if isinstance(finding, dict):
        finding_version = finding.get("version") or finding.get("detected_version")
    if existing is None:
        stable_id = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
        existing = {
            "id": stable_id,
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "team": deployment.get("team", ""),
            "package": advisory.get("package"),
            "version": finding_version or deployment.get("version"),
            "status": "open",
            "opened_day": day,
            "fix_by": day + DEFAULT_FIX_WINDOW,
        }
        STATE["exposures"][key] = existing
    else:
        # A later scan can refresh observations but never reschedules an open issue.
        existing["status"] = "open"
        existing["last_seen_day"] = day


@app.post("/deployments/<deployment_id>/scans")
@mutation("scanner", {"findings", "day", "stale_time"}, ("findings",), {
    "findings": valid_findings,
}, path_check=deployment_path_check)
def create_scan(_record, body, deployment_id):
    deployment = STATE["deployments"][deployment_id]
    day = body.get("day", STATE["day"])
    deployment.setdefault("scans", []).append({"findings": body["findings"], "day": day})
    for finding in body["findings"]:
        advisory = STATE["advisories"].get(matching_advisory_id(finding))
        if advisory is not None and affected_by_advisory(advisory, finding, deployment):
            open_or_update_exposure(deployment, advisory, finding, day)
    advance_day(body)
    save_state()
    return response({"deployment_id": deployment_id, "findings": body["findings"]}, 201)


@app.get("/deployments/<deployment_id>")
def get_deployment(deployment_id):
    token_record, failed = authenticate(("team", "ops"))
    if failed:
        return failed
    with LOCK:
        deployment = STATE["deployments"].get(deployment_id)
        if deployment is None:
            return error("not_found", 404)
        if token_record["role"] == "team" and deployment.get("team") != token_record.get("caller"):
            return error("forbidden", 403)
        return response(deployment)


@app.post("/deployments/<deployment_id>/changes")
@mutation("ops", {"version", "release_id", "team", "team_id", "service", "day", "stale_time", "criticality", "windows"}, types={
    "version": valid_semver, "release_id": string_value, "team": string_value, "team_id": string_value,
    "service": string_value, "windows": list_value,
}, path_check=new_deployment_path_check)
def change_deployment(_record, body, deployment_id):
    deployment = STATE["deployments"].setdefault(deployment_id, {
        "id": deployment_id, "team": "", "service": "", "version": "0.0.0", "scans": [],
    })
    for name in ("version", "release_id", "team", "team_id", "service", "criticality", "windows"):
        if name in body:
            deployment[name] = body[name]
    if "team" not in body and "team_id" in body:
        deployment["team"] = body["team_id"]
    advance_day(body)
    save_state()
    return response(deployment)


@app.get("/exposures")
def list_exposures():
    token_record, failed = authenticate(("team", "ops"))
    if failed:
        return failed
    deployment_id = request.args.get("deployment_id")
    after = request.args.get("after")
    raw_limit = request.args.get("limit", "100")
    if not raw_limit.isdecimal():
        return error("validation_failed", 422)
    limit = int(raw_limit)
    if not 1 <= limit <= 1000:
        return error("validation_failed", 422)
    with LOCK:
        items = list(STATE["exposures"].values())
        if deployment_id is not None:
            items = [item for item in items if item.get("deployment_id") == deployment_id]
        if token_record["role"] == "team":
            items = [item for item in items if item.get("team") == token_record.get("caller")]
        items.sort(key=lambda item: item["id"])
        if after is not None:
            items = [item for item in items if item["id"] > after]
        page = items[:limit]
        return response({
            "items": page,
            "has_more": len(items) > limit,
            "next_after": page[-1]["id"] if page and len(items) > limit else None,
        })


@app.post("/plans")
@mutation("ops", {"id", "deployment_ids", "slots", "start_day", "day", "stale_time"}, ("slots",), {
    "id": string_value,
    "deployment_ids": lambda value: isinstance(value, list) and all(string_value(item) for item in value),
    "slots": is_int,
    "start_day": lambda value: is_int(value) and value >= 0,
})
def create_plan(_record, body):
    slots = body["slots"]
    if not 1 <= slots <= MAX_PLAN_SLOTS:
        return error("validation_failed", 422)
    plan_id = body.get("id") or uuid.uuid4().hex
    if plan_id in STATE["plans"]:
        return error("duplicate", 409)
    deployment_ids = list(dict.fromkeys(body.get("deployment_ids", [])))
    if any(deployment_id not in STATE["deployments"] for deployment_id in deployment_ids):
        return error("not_found", 404)
    candidates = [
        item for item in STATE["exposures"].values()
        if item.get("status") == "open" and (not deployment_ids or item.get("deployment_id") in deployment_ids)
    ]
    # Bounded starting policy: prioritize exploited advisories, then nearest due
    # date, then stable exposure ID. Slots cap the work in this plan.
    candidates.sort(key=lambda item: (
        not STATE["advisories"].get(item["advisory_id"], {}).get("exploited", False),
        item.get("fix_by", 0), item["id"],
    ))
    selected = candidates[:slots]
    plan_day = body.get("start_day", body.get("day", STATE["day"]))
    plan = {
        "id": plan_id,
        "slots": slots,
        "day": plan_day,
        "deployment_ids": deployment_ids,
        "exposure_ids": [item["id"] for item in selected],
    }
    STATE["plans"][plan_id] = plan
    advance_day(body)
    save_state()
    return response(plan, 201)


@app.get("/summary")
def summary():
    _, failed = authenticate("ops")
    if failed:
        return failed
    with LOCK:
        exposures = list(STATE["exposures"].values())
        overdue = [item for item in exposures if STATE["day"] > item.get("fix_by", STATE["day"])]
        return response({
            "day": STATE["day"],
            "deployments": len(STATE["deployments"]),
            "advisories": len(STATE["advisories"]),
            "exposures": len(exposures),
            "overdue": len(overdue),
            "plans": len(STATE["plans"]),
        })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), threaded=True)
