"""Unit tests for the SSH/Telnet AuthStateMachine credential trap."""

from __future__ import annotations

from honeypot.config import AuthConfig, CredentialPair
from honeypot.listeners.ssh_decoy import AuthStateMachine


def test_accepts_decoy_creds_on_third_attempt() -> None:
    cfg = AuthConfig(
        accept_on_attempt=3,
        max_auth_attempts=6,
        accepted_credentials=[
            CredentialPair(username="admin", password="admin"),
            CredentialPair(username="deploy", password="Northstar2026!"),
        ],
    )
    sm = AuthStateMachine(cfg)

    # Attempt 1 & 2 rejected even with decoy credentials
    d1 = sm.attempt("admin", "admin")
    assert d1.accepted is False
    assert d1.locked_out is False
    assert d1.attempt_number == 1
    assert sm.authenticated is False

    d2 = sm.attempt("deploy", "Northstar2026!")
    assert d2.accepted is False
    assert d2.locked_out is False
    assert d2.attempt_number == 2
    assert sm.authenticated is False

    # Attempt 3 succeeds with valid decoy credential pair
    d3 = sm.attempt("deploy", "Northstar2026!")
    assert d3.accepted is True
    assert d3.locked_out is False
    assert d3.attempt_number == 3
    assert sm.authenticated is True
    assert sm.username == "deploy"


def test_invalid_creds_on_third_attempt_then_admin_on_fourth() -> None:
    sm = AuthStateMachine(AuthConfig())
    assert sm.attempt("root", "123456").accepted is False
    assert sm.attempt("root", "password").accepted is False
    assert sm.attempt("root", "wrong").accepted is False
    d4 = sm.attempt("admin", "admin")
    assert d4.accepted is True
    assert sm.authenticated is True
    assert sm.username == "admin"


def test_lockout_at_max_attempts() -> None:
    cfg = AuthConfig(accept_on_attempt=3, max_auth_attempts=4)
    sm = AuthStateMachine(cfg)

    for idx in range(1, 4):
        res = sm.attempt("bad", f"guess{idx}")
        assert res.accepted is False
        assert res.locked_out is False

    res4 = sm.attempt("bad", "guess4")
    assert res4.accepted is False
    assert res4.locked_out is True
    assert "Too many authentication failures" in res4.message
    assert sm.locked_out is True

    # Subsequent calls stay locked out
    res5 = sm.attempt("admin", "admin")
    assert res5.accepted is False
    assert res5.locked_out is True
