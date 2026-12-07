"""Public acceptance tests for login session issuance."""

from __future__ import annotations

import hashlib
import hmac

from sessiongate import (
    STAGES,
    compile_policy,
    enforce_limits,
    issue_cookie,
    profile,
    read_request,
    rotate_session,
    run_login,
    verify_credential,
)

ORIGIN = "https://app.example"
SECRET = "00112233445566778899aabbccddeeff"
NOW = 1700000000


def proof(user="alice", at=NOW - 10):
    return hmac.new(
        SECRET.encode("utf-8"), f"{user}|{at}".encode("utf-8"), hashlib.sha256
    ).hexdigest()


def policy(**over):
    raw = {
        "origin": ORIGIN,
        "secret": SECRET,
        "idle": 300,
        "absolute": 3600,
        "max_sessions": 2,
    }
    raw.update(over)
    return {"session_service": raw}


def request(**over):
    raw = {
        "method": "POST",
        "origin": ORIGIN,
        "sid": None,
        "user": "alice",
        "proof": proof(),
        "proof_at": NOW - 10,
        "client": {"ip": "10.0.0.1", "ua": "abc123def0"},
        "now": NOW,
    }
    raw.update(over)
    return raw


def store():
    return {"sessions": {}, "counter": 0}


def seed(st, sid, user="alice", issued=NOW - 5, seen=NOW - 5):
    st["sessions"][sid] = {
        "user": user,
        "binding": "x" * 16,
        "issued_at": issued,
        "seen_at": seen,
        "origin": ORIGIN,
    }


def test_cookie_carries_the_hardened_attributes():
    state = run_login(policy(), request(), store())
    assert state["state"] == "issued"
    assert state["stages"] == list(STAGES)
    assert state["cookie"]["same_site"] == "Strict"
    assert state["cookie"]["http_only"] is True
    assert state["cookie"]["secure"] is True
    assert len(state["sid"]) == 32


def test_presented_identifier_is_never_adopted():
    fixated = "a" * 32
    state = run_login(policy(), request(sid=fixated), store())
    assert state["state"] == "issued"
    assert state["sid"] != fixated


def test_presented_identifier_is_retired():
    st = store()
    seed(st, "b" * 32)
    run_login(policy(), request(sid="b" * 32), st)
    assert "b" * 32 not in st["sessions"]


def test_origin_must_match_exactly():
    state = run_login(policy(), request(origin="http://app.example"), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "origin_mismatch"


def test_login_proof_has_a_short_window():
    state = run_login(
        policy(), request(proof_at=NOW - 120, proof=proof(at=NOW - 120)), store()
    )
    assert state["state"] == "skipped"
    assert state["reason"] == "stale_proof"