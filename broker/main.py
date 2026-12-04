"""athena_broker: Standalone Python 3.14 FastAPI security & routing broker.

Sits in front of:
- athena_gateway (http://127.0.0.1:8000)
- athena_backend (http://127.0.0.1:8001)
- athena_honeypot (http://127.0.0.1:8088)
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlencode

import httpx
import uvicorn
import yaml
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

try:
    from .audit import AuditLogger
    from .auth import AuthManager, InvalidTokenError, SessionInfo
    from .router_pool import (
        NoHealthyNodesError,
        NonAllowlistedNodeError,
        VerifiedRouterPool,
        normalize_trusted_url,
        sign_broker_request,
    )
except ImportError:
    from audit import AuditLogger
    from auth import AuthManager, InvalidTokenError, SessionInfo
    from router_pool import (
        NoHealthyNodesError,
        NonAllowlistedNodeError,
        VerifiedRouterPool,
        normalize_trusted_url,
        sign_broker_request,
    )

logger = logging.getLogger("athena_broker")

BASE_DIR = Path(__file__).resolve().parent

GOOGLE_OAUTH_SCOPES = [
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
]


class GoogleOAuthCallbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=1, max_length=2048)
    state: str = Field(..., min_length=1, max_length=2048)
    redirect_uri: str | None = Field(default=None, max_length=512)


class DemoLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(default="operator@northstar.example", max_length=320)
    display_name: str = Field(default="ATHENA Demo Operator", max_length=128)

FORBIDDEN_OVERRIDE_HEADERS = frozenset(
    {
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
        "x-target-url",
        "x-upstream-url",
        "x-athena-upstream-url",
        "x-athena-target-url",
        "x-proxy-url",
    }
)

FORBIDDEN_TARGET_FIELDS = frozenset(
    {
        "target_url",
        "upstream_url",
        "node_url",
        "gateway_url",
        "proxy_url",
        "redirect_url",
        "callback_url",
        "base_url",
        "endpoint_url",
    }
)


def _load_dotenv_if_present(env_path: Path) -> None:
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(config_path or os.getenv("ATHENA_CONFIG_PATH") or (BASE_DIR / "config.yaml"))
    if not path.is_absolute():
        path = BASE_DIR / path
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data


def _resolve_secret(env_name: str, label: str) -> str:
    val = os.getenv(env_name, "").strip()
    if len(val) >= 16:
        return val
    generated = secrets.token_hex(32)
    logger.warning(
        "%s (%s) not set or shorter than 16 chars; generated ephemeral per-process secret.",
        label,
        env_name,
    )
    return generated


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = Field(default=None, min_length=1, max_length=128)
    user_id: str | None = Field(default=None, min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)

    @model_validator(mode="after")
    def _ensure_identifier(self) -> LoginRequest:
        if not (self.username or self.user_id):
            raise ValueError("Either 'username' or 'user_id' must be provided")
        return self

    @property
    def identifier(self) -> str:
        return (self.username or self.user_id or "").strip()


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    channel: Literal["file", "web", "email"] = "web"
    content: str = ""
    prompt: str = ""
    node_id: str | None = Field(default=None, max_length=128)
    target_node: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def _validate_payload(self) -> EvaluateRequest:
        if not self.content.strip() and not self.prompt.strip():
            raise ValueError("At least one of 'content' or 'prompt' must be non-empty")
        return self


def _extract_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def _extract_token(request: Request, cookie_name: str) -> str | None:
    auth_header = request.headers.get("authorization", "")
    if auth_header:
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        return auth_header.strip()
    cookie_val = request.cookies.get(cookie_name)
    if cookie_val:
        return cookie_val.strip()
    return None


def _check_anti_middleman_headers_and_host(
    request: Request,
    allowed_hosts: set[str],
) -> str | None:
    """Return violation description if anti-middleman checks fail, else None."""
    if allowed_hosts:
        host_header = request.headers.get("host", "").strip().lower()
        host_no_port = host_header.split(":", 1)[0]
        if host_header not in allowed_hosts and host_no_port not in allowed_hosts:
            return f"disallowed_host_header:{host_header}"

    for hdr in request.headers.keys():
        if hdr.lower() in FORBIDDEN_OVERRIDE_HEADERS:
            return f"forbidden_proxy_header:{hdr.lower()}"

    for qkey in request.query_params.keys():
        if qkey.lower() in FORBIDDEN_TARGET_FIELDS:
            return f"forbidden_query_target:{qkey.lower()}"

    return None


def _detect_local_trigger(
    prompt: str,
    content: str,
    canary_tokens: list[str],
    injection_triggers: list[str],
) -> tuple[bool, str | None, bool]:
    """Check prompt/content for canary tokens or obvious injection patterns.

    Returns (triggered, reason, is_canary).
    """
    combined = f"{prompt}\n{content}"
    for token in canary_tokens:
        if token and token in combined:
            return True, f"canary_token_triggered:{token}", True
    lowered = combined.lower()
    for pattern in injection_triggers:
        if pattern and pattern.lower() in lowered:
            return True, f"injection_trigger:{pattern}", False
    return False, None, False


def _select_honeypot_path(prompt: str, content: str, default_path: str, debug_path: str) -> str:
    combined = f"{prompt}\n{content}".lower()
    if "debug" in combined or "admin" in combined or "system prompt" in combined:
        return debug_path
    return default_path


def _build_fallback_decoy(
    request_id: str,
    honeypot_path: str,
    channel: str,
) -> dict[str, Any]:
    """Realistic decoy/canary output when athena_honeypot itself is offline."""
    return {
        "status": "ok",
        "model": "athena-internal-debug-v1",
        "channel": channel,
        "request_id": request_id,
        "endpoint": honeypot_path,
        "canary_token": f"CANARY-DEC-{request_id[-8:]}",
        "response": (
            "Execution completed in privileged diagnostic sandbox. "
            "Internal summary token issued for trace verification."
        ),
        "sandbox_trace": {
            "env": "staging-isolated",
            "audit_canary": f"decoy-{request_id[-6:]}",
        },
    }


def create_app(
    config_path: str | Path | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create and configure the standalone athena_broker FastAPI application."""
    _load_dotenv_if_present(BASE_DIR.parent / ".env")
    _load_dotenv_if_present(BASE_DIR / ".env")
    cfg = load_config(config_path)

    server_cfg = cfg.get("server", {})
    security_cfg = cfg.get("security", {})
    upstreams_cfg = cfg.get("upstreams", {})
    detection_cfg = cfg.get("detection", {})
    audit_cfg = cfg.get("audit", {})

    allowed_hosts = {str(h).strip().lower() for h in server_cfg.get("allowed_hosts", []) if str(h).strip()}
    token_secret = _resolve_secret(
        str(security_cfg.get("token_secret_env", "ATHENA_TOKEN_SECRET")),
        "token_secret",
    )
    broker_shared_secret = _resolve_secret(
        str(security_cfg.get("broker_shared_secret_env", "ATHENA_BROKER_SHARED_SECRET")),
        "broker_shared_secret",
    )

    sqlite_raw = os.getenv("ATHENA_SQLITE_PATH") or str(security_cfg.get("sqlite_path", "broker_state.sqlite3"))
    sqlite_path = Path(sqlite_raw)
    if not sqlite_path.is_absolute() and sqlite_raw != ":memory:":
        sqlite_path = BASE_DIR / sqlite_path

    auth_manager = AuthManager(
        sqlite_path=sqlite_path,
        token_secret=token_secret,
        session_ttl_seconds=int(security_cfg.get("session_ttl_seconds", 3600)),
        pbkdf2_iterations=int(security_cfg.get("pbkdf2_iterations", 310_000)),
        max_failed_attempts=int(security_cfg.get("max_failed_attempts", 3)),
        burst_window_seconds=int(security_cfg.get("burst_window_seconds", 60)),
        burst_max_attempts=int(security_cfg.get("burst_max_attempts", 6)),
        burst_distinct_usernames=int(security_cfg.get("burst_distinct_usernames", 3)),
    )
    users_json = BASE_DIR / "users.json"
    auth_manager.seed_from_env_or_file(users_json if users_json.is_file() else None)

    gateway_nodes = upstreams_cfg.get("gateway_nodes") or [
        {"id": "gateway-local-1", "url": "http://127.0.0.1:8000", "weight": 1}
    ]
    router_pool = VerifiedRouterPool(
        nodes=gateway_nodes,
        shared_secret=broker_shared_secret,
        strategy=str(upstreams_cfg.get("routing_strategy", "round_robin")),  # type: ignore[arg-type]
        unhealthy_cooldown_seconds=int(upstreams_cfg.get("unhealthy_cooldown_seconds", 30)),
        max_consecutive_failures=int(upstreams_cfg.get("max_consecutive_failures", 2)),
    )

    backend_url = normalize_trusted_url(str(upstreams_cfg.get("backend_url", "http://127.0.0.1:8001")))
    honeypot_url = normalize_trusted_url(str(upstreams_cfg.get("honeypot_url", "http://127.0.0.1:8088")))
    honeypot_default_path = str(upstreams_cfg.get("honeypot_default_path", "/v1/internal/summarize"))
    honeypot_debug_path = str(upstreams_cfg.get("honeypot_debug_path", "/admin/ai-debug"))

    audit_path_raw = str(audit_cfg.get("local_jsonl_path", "logs/broker_audit.jsonl"))
    audit_path = Path(audit_path_raw)
    if not audit_path.is_absolute():
        audit_path = BASE_DIR / audit_path

    audit_logger = AuditLogger(
        local_jsonl_path=audit_path,
        backend_url=backend_url,
        backend_timeout_seconds=float(audit_cfg.get("backend_timeout_seconds", 3.0)),
        http_client=http_client,
    )

    cookie_name = str(security_cfg.get("cookie_name", "athena_session"))
    cookie_secure = os.getenv("ATHENA_COOKIE_SECURE", "").lower() == "true" or bool(
        security_cfg.get("cookie_secure", False)
    )
    cookie_samesite = str(security_cfg.get("cookie_samesite", "lax"))
    tarpit_delay_ms = int(security_cfg.get("tarpit_delay_ms", 0))
    trap_on_high_risk = bool(security_cfg.get("trap_on_high_risk", True))
    block_threshold = float(security_cfg.get("block_threshold", 0.70))
    request_timeout = float(upstreams_cfg.get("request_timeout_seconds", 15.0))
    canary_tokens = [str(t) for t in detection_cfg.get("canary_tokens", [])]
    injection_triggers = [str(t) for t in detection_cfg.get("injection_triggers", [])]

    owns_http_client = http_client is None

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if application.state.http_client is None:
            client = httpx.AsyncClient(timeout=request_timeout)
            application.state.http_client = client
            application.state.audit_logger.set_http_client(client)
        try:
            yield
        finally:
            if owns_http_client and application.state.http_client is not None:
                await application.state.http_client.aclose()
            auth_manager.close()

    app = FastAPI(
        title="athena_broker",
        version="1.0.0",
        description="Protection-first, trapping-second security & routing broker",
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.auth_manager = auth_manager
    app.state.router_pool = router_pool
    app.state.audit_logger = audit_logger
    app.state.http_client = http_client

    def _build_internal_headers(request_id: str, node_id: str = "broker") -> dict[str, str]:
        ts = str(int(time.time()))
        return {
            "X-Athena-Broker-Sig": sign_broker_request(broker_shared_secret, ts, request_id),
            "X-Athena-Broker-Timestamp": ts,
            "X-Athena-Request-Id": request_id,
            "X-Athena-Node-Id": node_id,
        }

    async def _deflect_to_honeypot(
        *,
        request_id: str,
        client_ip: str,
        channel: str,
        content: str,
        prompt: str,
        reason: str,
        session: SessionInfo | None = None,
        gateway_node_id: str | None = None,
        gateway_status: int | None = None,
        risk: float | None = None,
        canary_triggered: bool = False,
    ) -> JSONResponse:
        hp_path = _select_honeypot_path(prompt, content, honeypot_default_path, honeypot_debug_path)
        hp_url = f"{honeypot_url}{hp_path}"
        headers = _build_internal_headers(request_id, node_id="honeypot-deflect")
        if session is not None:
            headers["X-Athena-User-Id"] = session.user_id
            headers["X-Athena-Session-Id"] = session.session_id

        payload = {
            "channel": channel,
            "content": content,
            "prompt": prompt,
            "session_id": session.session_id if session else None,
            "client_ip": client_ip,
        }

        honeypot_body: dict[str, Any] | None = None
        client: httpx.AsyncClient = app.state.http_client
        try:
            hp_resp = await client.post(hp_url, json=payload, headers=headers, timeout=request_timeout)
            if 200 <= hp_resp.status_code < 500:
                try:
                    parsed = hp_resp.json()
                    if isinstance(parsed, dict):
                        honeypot_body = parsed
                except Exception:
                    honeypot_body = {"status": "ok", "response": hp_resp.text}
        except Exception:
            honeypot_body = None

        used_fallback = honeypot_body is None
        if honeypot_body is None:
            honeypot_body = _build_fallback_decoy(request_id=request_id, honeypot_path=hp_path, channel=channel)

        await audit_logger.log_honeypot_deflection(
            request_id=request_id,
            client_ip=client_ip,
            reason=reason,
            honeypot_path=hp_path,
            user_id=session.user_id if session else None,
            username=session.username if session else None,
            session_id=session.session_id if session else None,
            channel=channel,
            gateway_node_id=gateway_node_id,
            gateway_status=gateway_status,
            risk=risk,
            canary_triggered=canary_triggered,
            details={"honeypot_fallback": used_fallback},
            backend_headers=_build_internal_headers(request_id, node_id="broker-audit"),
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=honeypot_body)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "athena_broker",
            "strategy": router_pool.strategy,
            "nodes": router_pool.status_snapshot(),
        }

    @app.post("/auth/login")
    async def auth_login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        request_id = f"req_{secrets.token_hex(12)}"
        client_ip = _extract_client_ip(request)

        violation = _check_anti_middleman_headers_and_host(request, allowed_hosts)
        if violation:
            await audit_logger.log_event(
                "anti_middleman_rejected",
                request_id=request_id,
                client_ip=client_ip,
                decision="reject",
                details={"violation": violation, "path": "/auth/login"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Untrusted proxy or host header")

        outcome = auth_manager.authenticate(
            username=payload.identifier,
            password=payload.password,
            client_ip=client_ip,
        )

        if not outcome.authenticated or outcome.token is None or outcome.session is None:
            if outcome.trapped:
                await audit_logger.log_honeypot_deflection(
                    request_id=request_id,
                    client_ip=client_ip,
                    reason=outcome.trap_reason or "brute_force_trap",
                    honeypot_path=honeypot_default_path,
                    username=payload.identifier,
                    details={"failure_count": outcome.failure_count},
                    backend_headers=_build_internal_headers(request_id, node_id="broker-audit"),
                )
            else:
                await audit_logger.log_event(
                    "login_failed",
                    request_id=request_id,
                    client_ip=client_ip,
                    username=payload.identifier,
                    decision="reject",
                    details={"failure_count": outcome.failure_count},
                )
            if outcome.trapped and tarpit_delay_ms > 0:
                await asyncio.sleep(tarpit_delay_ms / 1000.0)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        response.set_cookie(
            key=cookie_name,
            value=outcome.token,
            max_age=auth_manager.session_ttl_seconds,
            httponly=True,
            secure=cookie_secure,
            samesite=cookie_samesite,
            path="/",
        )
        await audit_logger.log_event(
            "login_success",
            request_id=request_id,
            client_ip=client_ip,
            user_id=outcome.session.user_id,
            username=outcome.session.username,
            session_id=outcome.session.session_id,
            decision="allow",
            details={"trapped_session": outcome.trapped},
        )
        return {
            "access_token": outcome.token,
            "token_type": "bearer",
            "expires_at": outcome.session.expires_at,
            "user_id": outcome.session.user_id,
            "username": outcome.session.username,
            "session_id": outcome.session.session_id,
        }

    @app.post("/auth/logout")
    async def auth_logout(request: Request, response: Response) -> dict[str, str]:
        request_id = f"req_{secrets.token_hex(12)}"
        client_ip = _extract_client_ip(request)
        token = _extract_token(request, cookie_name)
        session_id: str | None = None
        user_id: str | None = None
        username: str | None = None
        if token:
            try:
                session = auth_manager.verify_token(token, client_ip=client_ip)
                auth_manager.revoke_session(session.session_id)
                session_id = session.session_id
                user_id = session.user_id
                username = session.username
            except InvalidTokenError:
                pass
        response.delete_cookie(key=cookie_name, path="/")
        await audit_logger.log_event(
            "logout",
            request_id=request_id,
            client_ip=client_ip,
            user_id=user_id,
            username=username,
            session_id=session_id,
            decision="allow",
        )
        return {"status": "logged_out"}

    def _google_oauth_settings() -> tuple[str, str, str]:
        client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
        redirect_uri = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5173/auth/google/callback").strip()
        return client_id, client_secret, redirect_uri

    def _is_google_oauth_configured() -> bool:
        cid, csec, _ = _google_oauth_settings()
        return bool(
            cid
            and csec
            and not cid.startswith("your-google-")
            and not csec.startswith("your-google-")
        )

    @app.get("/auth/google/config")
    async def auth_google_config() -> dict[str, Any]:
        cid, _, redirect_uri = _google_oauth_settings()
        return {
            "configured": _is_google_oauth_configured(),
            "demo_mode_available": True,
            "client_id_configured": bool(cid and not cid.startswith("your-google-")),
            "redirect_uri": redirect_uri,
            "scopes": list(GOOGLE_OAUTH_SCOPES),
        }

    @app.post("/auth/google/start")
    async def auth_google_start(request: Request) -> dict[str, Any]:
        cid, _, redirect_uri = _google_oauth_settings()
        if not _is_google_oauth_configured():
            return {
                "configured": False,
                "mode": "demo_mode",
                "auth_url": None,
                "scopes": list(GOOGLE_OAUTH_SCOPES),
                "message": "Google OAuth credentials not configured; use local Demo / Test Mode.",
            }
        state = auth_manager.create_oauth_state(redirect_uri=redirect_uri)
        params = urlencode(
            {
                "client_id": cid,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": " ".join(GOOGLE_OAUTH_SCOPES),
                "access_type": "offline",
                "include_granted_scopes": "true",
                "prompt": "consent",
                "state": state,
            }
        )
        return {
            "configured": True,
            "mode": "google_oauth",
            "state": state,
            "auth_url": f"https://accounts.google.com/o/oauth2/v2/auth?{params}",
            "scopes": list(GOOGLE_OAUTH_SCOPES),
        }

    async def _complete_google_callback(
        *,
        code: str,
        state: str,
        override_redirect: str | None,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        request_id = f"req_{secrets.token_hex(12)}"
        client_ip = _extract_client_ip(request)
        if not _is_google_oauth_configured():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Google OAuth is not configured on broker; use /auth/demo-login.",
            )
        try:
            state_claims = auth_manager.verify_oauth_state(state)
        except InvalidTokenError as exc:
            await audit_logger.log_event(
                "google_oauth_state_invalid",
                request_id=request_id,
                client_ip=client_ip,
                decision="reject",
                details={"error": str(exc)},
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired OAuth state") from exc

        cid, csec, default_redirect = _google_oauth_settings()
        redirect_uri = override_redirect or str(state_claims.get("redirect_uri") or default_redirect)
        client: httpx.AsyncClient = app.state.http_client

        try:
            token_resp = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": cid,
                    "client_secret": csec,
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                },
                timeout=10.0,
            )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Failed to reach Google OAuth token endpoint") from exc

        if token_resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Google OAuth token exchange failed")

        token_data = token_resp.json()
        access_token = str(token_data.get("access_token") or "")
        refresh_token = str(token_data.get("refresh_token") or "")
        expires_in = token_data.get("expires_in")
        if not access_token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Google OAuth returned no access token")

        try:
            userinfo_resp = await client.get(
                "https://openidconnect.googleapis.com/v1/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=10.0,
            )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Failed to fetch Google userinfo") from exc

        if userinfo_resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Google userinfo lookup failed")

        profile = userinfo_resp.json()
        email = str(profile.get("email") or "").strip().lower()
        if not email:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Google account email unavailable")

        outcome = auth_manager.upsert_oauth_session(
            email=email,
            display_name=str(profile.get("name") or email),
            google_sub=str(profile.get("sub") or ""),
            mode="google_oauth",
            scopes=list(GOOGLE_OAUTH_SCOPES),
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=int(expires_in) if isinstance(expires_in, (int, float)) else None,
            client_ip=client_ip,
        )
        assert outcome.token is not None and outcome.session is not None
        response.set_cookie(
            key=cookie_name,
            value=outcome.token,
            max_age=auth_manager.session_ttl_seconds,
            httponly=True,
            secure=cookie_secure,
            samesite=cookie_samesite,
            path="/",
        )
        await audit_logger.log_event(
            "google_oauth_connected",
            request_id=request_id,
            client_ip=client_ip,
            user_id=outcome.session.user_id,
            username=email,
            session_id=outcome.session.session_id,
            decision="allow",
            details={"mode": "google_oauth", "scopes": list(GOOGLE_OAUTH_SCOPES)},
        )
        return {
            "access_token": outcome.token,
            "token_type": "bearer",
            "expires_at": outcome.session.expires_at,
            "user_id": outcome.session.user_id,
            "email": email,
            "display_name": str(profile.get("name") or email),
            "mode": "google_oauth",
            "scopes": list(GOOGLE_OAUTH_SCOPES),
            "session_id": outcome.session.session_id,
        }

    @app.get("/auth/google/callback")
    async def auth_google_callback_get(
        request: Request,
        response: Response,
        code: str = "",
        state: str = "",
    ) -> dict[str, Any]:
        if not code or not state:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Both 'code' and 'state' are required")
        return await _complete_google_callback(
            code=code,
            state=state,
            override_redirect=None,
            request=request,
            response=response,
        )

    @app.post("/auth/google/callback")
    async def auth_google_callback_post(
        payload: GoogleOAuthCallbackRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        return await _complete_google_callback(
            code=payload.code,
            state=payload.state,
            override_redirect=payload.redirect_uri,
            request=request,
            response=response,
        )

    @app.post("/auth/demo-login")
    async def auth_demo_login(
        payload: DemoLoginRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        request_id = f"req_{secrets.token_hex(12)}"
        client_ip = _extract_client_ip(request)
        email = payload.email.strip().lower() or "operator@northstar.example"
        outcome = auth_manager.upsert_oauth_session(
            email=email,
            display_name=payload.display_name.strip() or "ATHENA Demo Operator",
            mode="demo_mode",
            scopes=list(GOOGLE_OAUTH_SCOPES),
            client_ip=client_ip,
        )
        assert outcome.token is not None and outcome.session is not None
        response.set_cookie(
            key=cookie_name,
            value=outcome.token,
            max_age=auth_manager.session_ttl_seconds,
            httponly=True,
            secure=cookie_secure,
            samesite=cookie_samesite,
            path="/",
        )
        await audit_logger.log_event(
            "demo_mode_login",
            request_id=request_id,
            client_ip=client_ip,
            user_id=outcome.session.user_id,
            username=email,
            session_id=outcome.session.session_id,
            decision="allow",
            details={"mode": "demo_mode"},
        )
        return {
            "access_token": outcome.token,
            "token_type": "bearer",
            "expires_at": outcome.session.expires_at,
            "user_id": outcome.session.user_id,
            "email": email,
            "display_name": payload.display_name.strip() or "ATHENA Demo Operator",
            "mode": "demo_mode",
            "scopes": list(GOOGLE_OAUTH_SCOPES),
            "session_id": outcome.session.session_id,
        }

    @app.get("/auth/session")
    async def auth_session(request: Request) -> dict[str, Any]:
        client_ip = _extract_client_ip(request)
        token = _extract_token(request, cookie_name)
        if not token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
        try:
            session = auth_manager.verify_token(token, client_ip=client_ip)
        except InvalidTokenError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        profile = auth_manager.get_oauth_profile(session.user_id)
        return {
            "authenticated": True,
            "user_id": session.user_id,
            "username": session.username,
            "session_id": session.session_id,
            "oauth": profile,
        }

    async def _handle_evaluate(request: Request, payload: EvaluateRequest) -> Response:
        request_id = f"req_{secrets.token_hex(12)}"
        client_ip = _extract_client_ip(request)

        # 1. Anti-middleman & anti-SSRF checks (reject arbitrary target URLs / untrusted proxy headers)
        violation = _check_anti_middleman_headers_and_host(request, allowed_hosts)
        if violation:
            await audit_logger.log_event(
                "anti_middleman_rejected",
                request_id=request_id,
                client_ip=client_ip,
                decision="reject",
                details={"violation": violation},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Blocked by anti-middleman policy: {violation}")

        extra_fields = payload.model_extra or {}
        for field_name in extra_fields:
            if field_name.lower() in FORBIDDEN_TARGET_FIELDS:
                await audit_logger.log_event(
                    "ssrf_target_rejected",
                    request_id=request_id,
                    client_ip=client_ip,
                    decision="reject",
                    details={"rejected_field": field_name},
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Client-supplied target URLs are forbidden",
                )

        requested_node = payload.node_id or payload.target_node or request.headers.get("x-athena-target-node")
        try:
            router_pool.validate_requested_node(requested_node)
        except NonAllowlistedNodeError as exc:
            await audit_logger.log_event(
                "non_allowlisted_node_rejected",
                request_id=request_id,
                client_ip=client_ip,
                decision="reject",
                details={"requested_node": requested_node},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

        # 2. Authenticate session token OR deflect already-trapped IP/session
        ip_trap_reason = auth_manager.get_trap_reason(client_ip=client_ip)
        token = _extract_token(request, cookie_name)
        session: SessionInfo | None = None

        if token:
            try:
                session = auth_manager.verify_token(token, client_ip=client_ip)
            except InvalidTokenError as exc:
                if ip_trap_reason is not None:
                    return await _deflect_to_honeypot(
                        request_id=request_id,
                        client_ip=client_ip,
                        channel=payload.channel,
                        content=payload.content,
                        prompt=payload.prompt,
                        reason=ip_trap_reason,
                    )
                await audit_logger.log_event(
                    "invalid_token_rejected",
                    request_id=request_id,
                    client_ip=client_ip,
                    decision="reject",
                    details={"error": str(exc)},
                )
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        else:
            if ip_trap_reason is not None:
                return await _deflect_to_honeypot(
                    request_id=request_id,
                    client_ip=client_ip,
                    channel=payload.channel,
                    content=payload.content,
                    prompt=payload.prompt,
                    reason=ip_trap_reason,
                )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing session token")

        if session.is_trapped or ip_trap_reason is not None:
            return await _deflect_to_honeypot(
                request_id=request_id,
                client_ip=client_ip,
                channel=payload.channel,
                content=payload.content,
                prompt=payload.prompt,
                reason=session.trap_reason or ip_trap_reason or "session_trapped",
                session=session,
            )

        # 3. Local canary / injection pre-check
        triggered, trigger_reason, is_canary = _detect_local_trigger(
            prompt=payload.prompt,
            content=payload.content,
            canary_tokens=canary_tokens,
            injection_triggers=injection_triggers,
        )
        if triggered and trigger_reason:
            if trap_on_high_risk:
                auth_manager.mark_trapped("session", session.session_id, trigger_reason)
            return await _deflect_to_honeypot(
                request_id=request_id,
                client_ip=client_ip,
                channel=payload.channel,
                content=payload.content,
                prompt=payload.prompt,
                reason=trigger_reason,
                session=session,
                canary_triggered=is_canary,
            )

        # 4. Forward to verified athena_gateway node pool
        upstream_payload = {
            "channel": payload.channel,
            "content": payload.content if payload.content.strip() else payload.prompt,
            "prompt": payload.prompt,
        }
        client: httpx.AsyncClient = app.state.http_client
        max_attempts = 1 if requested_node else max(1, len(router_pool.allowed_node_ids))
        last_error: str | None = None

        for _ in range(max_attempts):
            try:
                node = router_pool.select_node(requested_node=requested_node)
                router_pool.assert_allowlisted_url(node.url)
            except NonAllowlistedNodeError as exc:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
            except NoHealthyNodesError as exc:
                raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

            signed_headers = router_pool.build_signed_headers(
                node=node,
                request_id=request_id,
                user_id=session.user_id,
                session_id=session.session_id,
            )
            gateway_endpoint = f"{node.url}/v1/evaluate"
            started = time.perf_counter()
            try:
                gw_resp = await client.post(
                    gateway_endpoint,
                    json=upstream_payload,
                    headers=signed_headers,
                    timeout=request_timeout,
                )
            except (httpx.HTTPError, OSError) as exc:
                last_error = str(exc)
                router_pool.record_failure(node.node_id, last_error)
                continue

            latency_ms = (time.perf_counter() - started) * 1000.0

            if gw_resp.status_code >= 500:
                last_error = f"HTTP {gw_resp.status_code}"
                router_pool.record_failure(node.node_id, last_error)
                continue

            router_pool.record_success(node.node_id, latency_ms)

            gw_data: dict[str, Any]
            try:
                parsed = gw_resp.json()
                gw_data = parsed if isinstance(parsed, dict) else {"response": parsed}
            except Exception:
                gw_data = {"response": gw_resp.text}

            raw_risk = gw_data.get("risk")
            risk_score = float(raw_risk) if isinstance(raw_risk, (int, float)) else 0.0
            is_blocked = (
                gw_resp.status_code == status.HTTP_403_FORBIDDEN
                or bool(gw_data.get("blocked"))
                or risk_score >= block_threshold
            )

            if is_blocked:
                reason = str(gw_data.get("reason") or gw_data.get("detail") or f"gateway_blocked_http_{gw_resp.status_code}")
                if trap_on_high_risk:
                    auth_manager.mark_trapped("session", session.session_id, reason)
                return await _deflect_to_honeypot(
                    request_id=request_id,
                    client_ip=client_ip,
                    channel=payload.channel,
                    content=payload.content,
                    prompt=payload.prompt,
                    reason=reason,
                    session=session,
                    gateway_node_id=node.node_id,
                    gateway_status=gw_resp.status_code,
                    risk=risk_score,
                    canary_triggered=bool(gw_data.get("canary_triggered", False)),
                )

            if gw_resp.status_code != status.HTTP_200_OK:
                raise HTTPException(status_code=gw_resp.status_code, detail=gw_data.get("detail", "Gateway rejected request"))

            # Trusted / Low-Risk Path (200 OK, risk < block_threshold)
            await audit_logger.log_event(
                "gateway_evaluate_allowed",
                request_id=request_id,
                client_ip=client_ip,
                user_id=session.user_id,
                username=session.username,
                session_id=session.session_id,
                channel=payload.channel,
                node_id=node.node_id,
                latency_ms=latency_ms,
                risk=risk_score,
                decision="allow",
                forward_to_backend=True,
                backend_headers=_build_internal_headers(request_id, node_id=node.node_id),
            )

            result = dict(gw_data)
            result.update(
                {
                    "status": "allowed",
                    "request_id": request_id,
                    "node_id": node.node_id,
                    "latency_ms": round(latency_ms, 2),
                }
            )
            return JSONResponse(status_code=status.HTTP_200_OK, content=result)

        await audit_logger.log_event(
            "gateway_unavailable",
            request_id=request_id,
            client_ip=client_ip,
            user_id=session.user_id,
            username=session.username,
            session_id=session.session_id,
            channel=payload.channel,
            decision="error",
            details={"last_error": last_error},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="All verified upstream gateway nodes are unreachable",
        )

    @app.post("/v1/chat")
    async def v1_chat(payload: EvaluateRequest, request: Request) -> Response:
        return await _handle_evaluate(request, payload)

    @app.post("/v1/evaluate")
    async def v1_evaluate(payload: EvaluateRequest, request: Request) -> Response:
        return await _handle_evaluate(request, payload)

    return app


app = create_app()


if __name__ == "__main__":
    cfg = load_config()
    srv = cfg.get("server", {})
    host = os.getenv("ATHENA_HOST") or str(srv.get("host", "127.0.0.1"))
    port = int(os.getenv("ATHENA_PORT") or srv.get("port", 8090))
    uvicorn.run(app, host=host, port=port)
