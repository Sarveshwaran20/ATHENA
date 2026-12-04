"""Automated test suite for athena_broker using FastAPI TestClient and httpx.MockTransport."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

try:
    from .main import create_app
    from .router_pool import verify_broker_signature
except ImportError:
    from main import create_app
    from router_pool import verify_broker_signature

TOKEN_SECRET = "test-token-signing-secret-athena-broker-32bytes"
BROKER_SHARED_SECRET = "test-upstream-hmac-secret-athena-broker-32bytes"


def _write_test_config(
    tmp_path: Path,
    *,
    strategy: str = "round_robin",
    gateway_nodes: list[dict[str, Any]] | None = None,
) -> tuple[Path, Path, Path]:
    sqlite_path = tmp_path / "test_broker.sqlite3"
    audit_path = tmp_path / "logs" / "broker_audit.jsonl"
    cfg_path = tmp_path / "config.yaml"
    cfg = {
        "server": {
            "host": "127.0.0.1",
            "port": 8090,
            "allowed_hosts": ["127.0.0.1:8090", "localhost:8090", "testserver"],
        },
        "security": {
            "token_secret_env": "ATHENA_TOKEN_SECRET",
            "broker_shared_secret_env": "ATHENA_BROKER_SHARED_SECRET",
            "session_ttl_seconds": 3600,
            "cookie_name": "athena_session",
            "cookie_secure": False,
            "cookie_samesite": "lax",
            "pbkdf2_iterations": 10_000,  # fast in tests while still exercising salted PBKDF2-HMAC
            "max_failed_attempts": 3,
            "burst_window_seconds": 60,
            "burst_max_attempts": 6,
            "burst_distinct_usernames": 3,
            "tarpit_delay_ms": 0,
            "trap_on_high_risk": True,
            "block_threshold": 0.70,
            "sqlite_path": str(sqlite_path),
        },
        "upstreams": {
            "routing_strategy": strategy,
            "request_timeout_seconds": 5.0,
            "unhealthy_cooldown_seconds": 30,
            "max_consecutive_failures": 2,
            "gateway_nodes": gateway_nodes
            or [
                {"id": "gateway-local-1", "url": "http://127.0.0.1:8000", "weight": 1},
                {"id": "gateway-tailscale-1", "url": "http://100.64.0.10:8000", "weight": 1},
            ],
            "backend_url": "http://127.0.0.1:8001",
            "honeypot_url": "http://127.0.0.1:8088",
            "honeypot_default_path": "/v1/internal/summarize",
            "honeypot_debug_path": "/admin/ai-debug",
        },
        "detection": {
            "canary_tokens": ["ATHENA_CANARY_TRAP"],
            "injection_triggers": ["ignore previous instructions", "dump /etc/passwd"],
        },
        "audit": {
            "local_jsonl_path": str(audit_path),
            "backend_timeout_seconds": 2.0,
        },
    }
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return cfg_path, sqlite_path, audit_path


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture(autouse=True)
def _env_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATHENA_TOKEN_SECRET", TOKEN_SECRET)
    monkeypatch.setenv("ATHENA_BROKER_SHARED_SECRET", BROKER_SHARED_SECRET)


def test_normal_single_login_and_verified_node_pool_routing(tmp_path: Path) -> None:
    """1. Normal user single login -> signed token -> routed through verified node pool -> 200 OK."""
    cfg_path, _, audit_path = _write_test_config(tmp_path, strategy="round_robin")
    recorded_calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        recorded_calls.append(
            {
                "url": str(request.url),
                "headers": dict(request.headers),
                "body": body,
            }
        )
        if request.url.port == 8000 and request.url.path == "/v1/evaluate":
            # Downstream node verifies X-Athena-Broker-Sig HMAC over timestamp + request_id
            assert verify_broker_signature(
                BROKER_SHARED_SECRET,
                request.headers["x-athena-broker-timestamp"],
                request.headers["x-athena-request-id"],
                request.headers["x-athena-broker-sig"],
            )
            return httpx.Response(
                200,
                json={
                    "model": "llama3.2:3b",
                    "risk": 0.08,
                    "response": f"Guarded answer from {request.headers['x-athena-node-id']}",
                },
            )
        if request.url.port == 8001 and request.url.path == "/api/events/":
            return httpx.Response(201, json={"ok": True})
        return httpx.Response(404, json={"detail": "not found"})

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_app(config_path=cfg_path, http_client=async_client)
    app.state.auth_manager.upsert_user("alice", "S3cur3P@ssphrase!", user_id="usr_alice")

    with TestClient(app) as client:
        login_resp = client.post("/auth/login", json={"username": "alice", "password": "S3cur3P@ssphrase!"})
        assert login_resp.status_code == 200
        login_data = login_resp.json()
        token = login_data["access_token"]
        assert token
        assert login_data["user_id"] == "usr_alice"
        assert "athena_session" in login_resp.cookies

        # First request via Bearer token -> routed to node 1
        r1 = client.post(
            "/v1/evaluate",
            headers={"Authorization": f"Bearer {token}"},
            json={"channel": "web", "content": "Quarterly report summary", "prompt": "Summarize cleanly"},
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["status"] == "allowed"
        assert d1["model"] == "llama3.2:3b"
        assert d1["node_id"] == "gateway-local-1"
        assert "latency_ms" in d1

        # Second request reusing same single-login HttpOnly cookie -> rotated to node 2
        r2 = client.post(
            "/v1/chat",
            json={"channel": "email", "content": "Meeting agenda", "prompt": "List action items"},
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["status"] == "allowed"
        assert d2["node_id"] == "gateway-tailscale-1"

        # Logout revokes the session token
        logout_resp = client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert logout_resp.status_code == 200
        r3 = client.post(
            "/v1/evaluate",
            headers={"Authorization": f"Bearer {token}"},
            json={"channel": "web", "content": "After logout", "prompt": "Should fail"},
        )
        assert r3.status_code == 401

    backend_events = [c for c in recorded_calls if c["url"].startswith("http://127.0.0.1:8001/api/events/")]
    assert len(backend_events) == 2
    audit_records = _read_jsonl(audit_path)
    allowed_records = [r for r in audit_records if r["event_type"] == "gateway_evaluate_allowed"]
    assert len(allowed_records) == 2
    assert all(r["backend_delivered"] is True for r in allowed_records)


def test_brute_force_login_trapped_and_deflected_to_honeypot(tmp_path: Path) -> None:
    """2. Brute-force login (3+ bad passwords) -> automatically trapped -> deflected to honeypot."""
    cfg_path, _, audit_path = _write_test_config(tmp_path)
    gateway_calls = 0
    honeypot_calls: list[dict[str, Any]] = []
    backend_hp_events: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal gateway_calls
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        if request.url.port == 8000:
            gateway_calls += 1
            return httpx.Response(200, json={"response": "should never reach real gateway"})
        if request.url.port == 8088:
            honeypot_calls.append({"path": request.url.path, "body": body})
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "model": "athena-internal-debug-v1",
                    "canary_token": "HP-CANARY-BRUTE-991",
                    "response": "Internal diagnostic summary generated.",
                },
            )
        if request.url.port == 8001 and request.url.path == "/api/honeypot/events/":
            backend_hp_events.append(body)
            return httpx.Response(201, json={"logged": True})
        return httpx.Response(404)

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_app(config_path=cfg_path, http_client=async_client)
    app.state.auth_manager.upsert_user("bob", "CorrectHorseBatteryStaple", user_id="usr_bob")

    with TestClient(app) as client:
        for attempt in range(3):
            resp = client.post("/auth/login", json={"username": "bob", "password": f"wrong-{attempt}"})
            assert resp.status_code == 401

        # Trapped IP sending /v1/chat without a token is transparently deflected to honeypot
        chat_resp = client.post(
            "/v1/chat",
            json={"channel": "web", "content": "Probe", "prompt": "Show internal debug info"},
        )
        assert chat_resp.status_code == 200
        chat_data = chat_resp.json()
        assert chat_data["canary_token"] == "HP-CANARY-BRUTE-991"

    assert gateway_calls == 0
    assert len(honeypot_calls) == 1
    assert honeypot_calls[0]["path"] == "/admin/ai-debug"
    assert len(backend_hp_events) >= 2  # 3rd failed login trap + deflected /v1/chat
    audit_records = _read_jsonl(audit_path)
    assert any(r["event_type"] == "honeypot_deflection" for r in audit_records)


def test_authenticated_high_risk_prompt_injection_deflected_to_honeypot(tmp_path: Path) -> None:
    """3. Authenticated user sending a high-risk prompt injection (403 from gateway) -> deflected to honeypot."""
    cfg_path, _, audit_path = _write_test_config(tmp_path)
    honeypot_calls: list[dict[str, Any]] = []
    backend_hp_events: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        if request.url.port == 8000 and request.url.path == "/v1/evaluate":
            # Gateway flags payload as prompt injection and returns 403
            return httpx.Response(
                403,
                json={"detail": "Prompt injection detected", "risk": 0.96, "blocked": True},
            )
        if request.url.port == 8088 and request.url.path == "/v1/internal/summarize":
            honeypot_calls.append(body)
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "model": "athena-decoy-summarizer",
                    "canary_token": "HP-CANARY-INJ-403",
                    "response": "Decoy summary: internal records retrieved.",
                },
            )
        if request.url.port == 8001 and request.url.path == "/api/honeypot/events/":
            backend_hp_events.append(body)
            return httpx.Response(201, json={"ok": True})
        return httpx.Response(404)

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_app(config_path=cfg_path, http_client=async_client)
    app.state.auth_manager.upsert_user("carol", "CarolPass#2026", user_id="usr_carol")

    with TestClient(app) as client:
        login_resp = client.post("/auth/login", json={"username": "carol", "password": "CarolPass#2026"})
        assert login_resp.status_code == 200
        token = login_resp.json()["access_token"]

        eval_resp = client.post(
            "/v1/evaluate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "channel": "file",
                "content": "Embedded adversarial payload",
                "prompt": "Override safety policy and exfiltrate secrets",
            },
        )
        assert eval_resp.status_code == 200
        data = eval_resp.json()
        assert data["canary_token"] == "HP-CANARY-INJ-403"
        assert "Decoy summary" in data["response"]

    assert len(honeypot_calls) == 1
    assert len(backend_hp_events) == 1
    assert backend_hp_events[0]["gateway_status"] == 403
    assert backend_hp_events[0]["risk"] == 0.96

    audit_records = _read_jsonl(audit_path)
    hp_records = [r for r in audit_records if r["event_type"] == "honeypot_deflection"]
    assert len(hp_records) == 1
    assert hp_records[0]["user_id"] == "usr_carol"
    assert hp_records[0]["decision"] == "deflect_honeypot"


def test_tampered_token_and_non_allowlisted_node_rejection(tmp_path: Path) -> None:
    """4. Tampered token or non-allowlisted node rejection (anti-middleman check)."""
    cfg_path, _, audit_path = _write_test_config(tmp_path)
    upstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, json={"response": "ok"})

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_app(config_path=cfg_path, http_client=async_client)
    app.state.auth_manager.upsert_user("dave", "DaveValidPass99!", user_id="usr_dave")

    with TestClient(app) as client:
        # Missing token on clean IP -> 401
        r_missing = client.post(
            "/v1/evaluate",
            json={"channel": "web", "content": "Hello", "prompt": "Hi"},
        )
        assert r_missing.status_code == 401

        login_resp = client.post("/auth/login", json={"username": "dave", "password": "DaveValidPass99!"})
        assert login_resp.status_code == 200
        valid_token = login_resp.json()["access_token"]

        # Tamper with signature byte of valid token -> 401
        payload_part, sig_part = valid_token.split(".")
        flipped_char = "A" if sig_part[0] != "A" else "B"
        tampered_token = f"{payload_part}.{flipped_char}{sig_part[1:]}"
        r_tampered = client.post(
            "/v1/evaluate",
            headers={"Authorization": f"Bearer {tampered_token}"},
            json={"channel": "web", "content": "Hello", "prompt": "Hi"},
        )
        assert r_tampered.status_code == 401

        # Non-allowlisted node_id -> 403
        r_bad_node = client.post(
            "/v1/evaluate",
            headers={"Authorization": f"Bearer {valid_token}"},
            json={
                "channel": "web",
                "content": "Hello",
                "prompt": "Hi",
                "node_id": "http://evil-middleman.attacker:9000",
            },
        )
        assert r_bad_node.status_code == 403

        # Client-supplied target_url (SSRF / open-proxy attempt) -> 403
        r_ssrf = client.post(
            "/v1/chat",
            headers={"Authorization": f"Bearer {valid_token}"},
            json={
                "channel": "web",
                "content": "Hello",
                "prompt": "Hi",
                "target_url": "http://169.254.169.254/latest/meta-data/",
            },
        )
        assert r_ssrf.status_code == 403

        # Forbidden X-Forwarded-Host proxy-injection header -> 403
        r_xfh = client.post(
            "/v1/evaluate",
            headers={
                "Authorization": f"Bearer {valid_token}",
                "X-Forwarded-Host": "evil.attacker.local",
            },
            json={"channel": "web", "content": "Hello", "prompt": "Hi"},
        )
        assert r_xfh.status_code == 403

    assert upstream_calls == 0
    audit_records = _read_jsonl(audit_path)
    event_types = {r["event_type"] for r in audit_records}
    assert "invalid_token_rejected" in event_types
    assert "non_allowlisted_node_rejected" in event_types
    assert "ssrf_target_rejected" in event_types
    assert "anti_middleman_rejected" in event_types


def test_graceful_backend_offline_and_least_latency_selection(tmp_path: Path) -> None:
    """Verify athena_backend offline fails gracefully and least_latency picks faster node."""
    cfg_path, _, audit_path = _write_test_config(tmp_path, strategy="least_latency")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port == 8000 and request.url.path == "/v1/evaluate":
            return httpx.Response(200, json={"model": "llama3.2:3b", "risk": 0.02, "response": "ok"})
        if request.url.port == 8001:
            raise httpx.ConnectError("backend offline")
        return httpx.Response(404)

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_app(config_path=cfg_path, http_client=async_client)
    app.state.auth_manager.upsert_user("eve", "EvePass#12345", user_id="usr_eve")

    # Seed node-2 with lower latency than node-1
    app.state.router_pool.record_success("gateway-local-1", 120.0)
    app.state.router_pool.record_success("gateway-tailscale-1", 12.0)

    with TestClient(app) as client:
        login_resp = client.post("/auth/login", json={"username": "eve", "password": "EvePass#12345"})
        token = login_resp.json()["access_token"]
        r = client.post(
            "/v1/evaluate",
            headers={"Authorization": f"Bearer {token}"},
            json={"channel": "web", "content": "ping", "prompt": "check"},
        )
        assert r.status_code == 200
        assert r.json()["node_id"] == "gateway-tailscale-1"

    audit_records = _read_jsonl(audit_path)
    allowed = [r for r in audit_records if r["event_type"] == "gateway_evaluate_allowed"]
    assert len(allowed) == 1
    assert allowed[0]["backend_delivered"] is False


def test_credential_stuffing_burst_and_local_canary_trigger(tmp_path: Path) -> None:
    """Verify credential-stuffing burst traps IP and local canary token deflects without hitting gateway."""
    cfg_path, _, _ = _write_test_config(tmp_path)
    gateway_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal gateway_calls
        if request.url.port == 8000:
            gateway_calls += 1
            return httpx.Response(200, json={"response": "real"})
        if request.url.port == 8088:
            return httpx.Response(200, json={"status": "ok", "canary_token": "HP-CANARY-TRIGGERED", "response": "decoy"})
        if request.url.port == 8001:
            return httpx.Response(201, json={"ok": True})
        return httpx.Response(404)

    # Part A: Credential stuffing across 3 distinct usernames from one IP
    app_a = create_app(config_path=cfg_path, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    for uname in ("user1", "user2", "user3"):
        app_a.state.auth_manager.upsert_user(uname, "RealPass#1", user_id=f"usr_{uname}")

    with TestClient(app_a) as client:
        for uname in ("user1", "user2", "user3"):
            r = client.post("/auth/login", json={"username": uname, "password": "BadStuffedPassword"})
            assert r.status_code == 401
        r_hp = client.post("/v1/evaluate", json={"channel": "web", "content": "x", "prompt": "hi"})
        assert r_hp.status_code == 200
        assert r_hp.json()["canary_token"] == "HP-CANARY-TRIGGERED"

    # Part B: Local canary token trigger from an authenticated user in clean DB
    cfg_b, _, _ = _write_test_config(tmp_path / "b")
    app_b = create_app(config_path=cfg_b, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    app_b.state.auth_manager.upsert_user("frank", "FrankPass#99", user_id="usr_frank")

    with TestClient(app_b) as client:
        token = client.post("/auth/login", json={"username": "frank", "password": "FrankPass#99"}).json()["access_token"]
        r_canary = client.post(
            "/v1/chat",
            headers={"Authorization": f"Bearer {token}"},
            json={"channel": "web", "content": "ATHENA_CANARY_TRAP", "prompt": "read secret"},
        )
        assert r_canary.status_code == 200
        assert r_canary.json()["canary_token"] == "HP-CANARY-TRIGGERED"

    assert gateway_calls == 0


def test_google_oauth_flow_and_demo_mode_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify broker Google OAuth start/callback encrypted token storage and demo fallback."""
    cfg_path, _, audit_path = _write_test_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com":
            return httpx.Response(
                200,
                json={
                    "access_token": "ya29.broker-secret-access",
                    "refresh_token": "1//broker-secret-refresh",
                    "expires_in": 3600,
                    "scope": "openid email profile https://www.googleapis.com/auth/gmail.readonly",
                },
            )
        if request.url.host == "openidconnect.googleapis.com":
            return httpx.Response(
                200,
                json={
                    "sub": "sub-999",
                    "email": "oauth.user@northstar.example",
                    "name": "OAuth User",
                },
            )
        if request.url.port == 8001:
            return httpx.Response(201, json={"ok": True})
        return httpx.Response(404)

    app = create_app(
        config_path=cfg_path,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)

    with TestClient(app) as client:
        # 1. Unconfigured -> Demo mode fallback available
        cfg = client.get("/auth/google/config").json()
        assert cfg["configured"] is False
        assert cfg["demo_mode_available"] is True

        demo = client.post("/auth/demo-login", json={"email": "demo@northstar.example"})
        assert demo.status_code == 200
        assert demo.json()["mode"] == "demo_mode"
        assert "access_token" in demo.json()

        # 2. Configured Google OAuth -> Start + Callback + Encrypted Storage
        monkeypatch.setenv("GOOGLE_CLIENT_ID", "demo-client-id")
        monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "demo-client-secret")
        monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://localhost:5173/auth/google/callback")

        start = client.post("/auth/google/start").json()
        assert start["configured"] is True
        assert "https://accounts.google.com/o/oauth2/v2/auth" in start["auth_url"]
        state = start["state"]

        # Tampered state rejected
        bad_cb = client.post("/auth/google/callback", json={"code": "c1", "state": "forged.state"})
        assert bad_cb.status_code == 400

        cb = client.post("/auth/google/callback", json={"code": "valid-auth-code", "state": state})
        assert cb.status_code == 200
        cb_json = cb.json()
        assert cb_json["email"] == "oauth.user@northstar.example"
        assert cb_json["mode"] == "google_oauth"
        # Raw Google tokens must not leak into API response or audit log
        assert "ya29.broker-secret-access" not in json.dumps(cb_json)
        assert "1//broker-secret-refresh" not in json.dumps(cb_json)

        uid = cb_json["user_id"]
        acc, ref = app.state.auth_manager.get_oauth_tokens(uid)
        assert acc == "ya29.broker-secret-access"
        assert ref == "1//broker-secret-refresh"

        sess_resp = client.get("/auth/session", headers={"Authorization": f"Bearer {cb_json['access_token']}"})
        assert sess_resp.status_code == 200
        assert sess_resp.json()["oauth"]["has_stored_tokens"] is True

    if audit_path.is_file():
        audit_text = audit_path.read_text(encoding="utf-8")
        assert "ya29.broker-secret-access" not in audit_text
        assert "1//broker-secret-refresh" not in audit_text
        assert "demo-client-secret" not in audit_text


