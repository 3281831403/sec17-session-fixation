"""Login session issuance for a browser application.

Six ordered stages: policy, request, credential, rotate, limits, issue.
A presented session identifier is evidence of an attack, never an input to
the identifier that gets issued.
"""

from __future__ import annotations

import hashlib
import hmac
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_policy",
    "read_request",
    "verify_credential",
    "rotate_session",
    "enforce_limits",
    "issue_cookie",
    "run_login",
)

ERROR = "invalid login exchange"
STAGES = ("policy", "request", "credential", "rotate", "limits", "issue")
SID = re.compile(r"^[0-9a-f]{32}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SECRET_RE = re.compile(r"^[0-9a-f]{32,64}$")
USER = re.compile(r"^[a-z][a-z0-9._-]{0,31}$")
UA = re.compile(r"^[0-9a-f]{6,32}$")
IP = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
ORIGIN = re.compile(r"^(https?)://([a-z0-9.-]+)(?::(\d{1,5}))?$")
PROOF_WINDOW = 60


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _tag(secret, *parts):
    material = "|".join([secret] + [str(part) for part in parts])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _hmac(secret, *parts):
    material = "|".join(str(part) for part in parts).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def profile():
    """Report the stage order, the proof window and the cookie contract."""
    return {
        "stages": list(STAGES),
        "proof_window": PROOF_WINDOW,
        "cookie": {"http_only": True, "secure": True, "same_site": "Strict"},
    }


def compile_policy(document):
    """Validate the session service policy."""
    if not isinstance(document, dict) or set(document) != {"session_service"}:
        _fail()
    raw = _exact(
        document["session_service"],
        ("origin", "secret", "idle", "absolute", "max_sessions"),
    )
    origin = _text(raw["origin"], 96)
    match = ORIGIN.match(origin)
    if match is None or match.group(1) != "https":
        _fail()
    if match.group(3) is not None and not 1 <= int(match.group(3)) <= 65535:
        _fail()
    secret = _text(raw["secret"], 64, 32)
    if SECRET_RE.match(secret) is None:
        _fail()
    idle = _int(raw["idle"], 60, 3600)
    absolute = _int(raw["absolute"], 300, 86400)
    if absolute <= idle:
        _fail()
    sessions = _int(raw["max_sessions"], 1, 5)
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "origin": origin,
        "secret": secret,
        "idle": idle,
        "absolute": absolute,
        "max_sessions": sessions,
    }


def read_request(policy, request):
    """Validate the login envelope and the client supplied identifiers."""
    if policy.get("state") != "ready":
        return policy
    raw = _exact(
        request, ("method", "origin", "sid", "user", "proof", "proof_at", "client", "now")
    )
    if raw["method"] != "POST":
        _fail()
    origin = _text(raw["origin"], 96)
    if origin != policy["origin"]:
        return _skip("request", "origin_mismatch")
    presented = raw["sid"]
    if presented is not None:
        presented = _text(presented, 32)
        if SID.match(presented) is None:
            _fail()
    user = _text(raw["user"], 32)
    if USER.match(user) is None:
        _fail()
    proof = _text(raw["proof"], 64)
    if HEX64.match(proof) is None:
        _fail()
    proof_at = _int(raw["proof_at"], 0, 4102444800)
    client = _exact(raw["client"], ("ip", "ua"))
    ip = _text(client["ip"], 15)
    address = IP.match(ip)
    if address is None or any(int(group) > 255 for group in address.groups()):
        _fail()
    ua = _text(client["ua"], 32)
    if UA.match(ua) is None:
        _fail()
    now = _int(raw["now"], 0, 4102444800)
    return {
        "state": "requested",
        "stage": "request",
        "stages": list(STAGES[:2]),
        "origin": policy["origin"],
        "secret": policy["secret"],
        "idle": policy["idle"],
        "absolute": policy["absolute"],
        "max_sessions": policy["max_sessions"],
        "method": raw["method"],
        "presented": presented,
        "user": user,
        "proof": proof,
        "proof_at": proof_at,
        "ip": ip,
        "ua": ua,
        "now": now,
    }


def verify_credential(requested, store):
    """Check the login proof and its freshness window."""
    if requested.get("state") != "requested":
        return requested
    expected = _hmac(requested["secret"], requested["user"], requested["proof_at"])
    if not hmac.compare_digest(expected, requested["proof"]):
        return _skip("credential", "bad_proof")
    age = requested["now"] - requested["proof_at"]
    if not 0 <= age <= PROOF_WINDOW:
        return _skip("credential", "stale_proof")
    state = dict(requested)
    state.update({"state": "proved", "stage": "credential", "stages": list(STAGES[:3])})
    return state


def rotate_session(proved, store):
    """Issue a server generated identifier and retire the presented one.

    A presented identifier is evidence of an attack: it is never adopted,
    and any record carrying it is removed before the fresh record lands.
    """
    if proved.get("state") != "proved":
        return proved
    sessions = store.setdefault("sessions", {})
    tested = proved["presented"]
    if tested is not None:
        sessions.pop(tested, None)
    counter = _int(store.get("counter", 0), 0, 4102444800) + 1
    store["counter"] = counter
    sid = _tag(
        proved["secret"],
        proved["user"],
        proved["ip"],
        proved["ua"],
        proved["now"],
        counter,
    )[:32]
    # The presented identifier must never reappear as the issued one, and
    # an issued identifier must never collide with a live session.
    while (tested is not None and sid == tested) or sid in sessions:
        counter += 1
        store["counter"] = counter
        sid = _tag(
            proved["secret"],
            proved["user"],
            proved["ip"],
            proved["ua"],
            proved["now"],
            counter,
        )[:32]
    binding = _tag(proved["secret"], proved["user"], proved["ip"], proved["ua"])[:16]
    state = dict(proved)
    state.update(
        {
            "state": "rotated",
            "stage": "rotate",
            "stages": list(STAGES[:4]),
            "sid": sid,
            "binding": binding,
            "replaced": tested is not None,
        }
    )
    return state


def enforce_limits(rotated, store):
    """Apply idle and absolute deadlines, then the per user session budget."""
    if rotated.get("state") != "rotated":
        return rotated
    sessions = store.setdefault("sessions", {})
    now = rotated["now"]
    for key in list(sessions):
        record = sessions[key]
        # Idle deadline first, then absolute: both are closed intervals and
        # the first one reached wins.
        if now - record["seen_at"] >= rotated["idle"]:
            del sessions[key]
        elif now - record["issued_at"] >= rotated["absolute"]:
            del sessions[key]
    record = {
        "user": rotated["user"],
        "binding": rotated["binding"],
        "issued_at": now,
        "seen_at": now,
        "origin": rotated["origin"],
    }
    sessions[rotated["sid"]] = record
    mine = sorted(
        (item["issued_at"], sid) for sid, item in sessions.items() if item["user"] == rotated["user"]
    )
    if len(mine) > rotated["max_sessions"]:
        for _, sid in mine[: len(mine) - rotated["max_sessions"]]:
            del sessions[sid]
    state = dict(rotated)
    state.update(
        {
            "state": "limited",
            "stage": "limits",
            "stages": list(STAGES[:5]),
            "active": len([1 for item in sessions.values() if item["user"] == rotated["user"]]),
        }
    )
    return state


def issue_cookie(limited):
    """Mint the session cookie with a lifetime that respects both deadlines."""
    if limited.get("state") != "limited":
        return limited
    now = limited["now"]
    max_age = min(limited["idle"], limited["absolute"])
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "allowed": True,
        "sid": limited["sid"],
        "binding": limited["binding"],
        "replaced": limited["replaced"],
        "active": limited["active"],
        "cookie": {
            "name": "sid",
            "value": limited["sid"],
            "http_only": True,
            "secure": True,
            "same_site": "Strict",
            "max_age": max_age,
            "expires_at": now + max_age,
        },
    }


def run_login(document, request, store):
    """Drive policy, request, credential, rotate, limits and issue."""
    if not isinstance(store, dict):
        _fail()
    try:
        policy = compile_policy(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        requested = read_request(policy, request)
    except (ValueError, TypeError, AttributeError):
        return _reject("request", "malformed_request")
    if requested.get("state") != "requested":
        return requested
    try:
        proved = verify_credential(requested, store)
    except (ValueError, TypeError, KeyError):
        return _reject("credential", "malformed_credential")
    if proved.get("state") != "proved":
        return proved
    try:
        rotated = rotate_session(proved, store)
    except (ValueError, TypeError, KeyError):
        return _reject("rotate", "malformed_rotation")
    if rotated.get("state") != "rotated":
        return rotated
    try:
        limited = enforce_limits(rotated, store)
    except (ValueError, TypeError, KeyError):
        return _reject("limits", "malformed_limits")
    if limited.get("state") != "limited":
        return limited
    try:
        return issue_cookie(limited)
    except (ValueError, TypeError, KeyError):
        return _reject("issue", "malformed_cookie")