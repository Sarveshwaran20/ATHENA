"""Pure-Python asyncio HTTP/1.1 decoy server with web and AI canary routes."""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.parse
import uuid
from dataclasses import dataclass

from honeypot.config import HoneypotConfig
from honeypot.emulation.canary_tokens import CanaryTokenRegistry
from honeypot.listeners.rate_limiter import RateLimiter
from honeypot.pipeline.gateway_client import GatewayClient
from honeypot.pipeline.sanitizer import (
    QuarantineWriter,
    decode_safe,
    sanitize_for_log,
    sanitize_text,
)
from honeypot.pipeline.telemetry import TelemetryLogger


@dataclass
class HTTPRequestData:
    """Parsed HTTP/1.1 request capped to configured limits."""

    method: str
    raw_target: str
    path: str
    query: str
    version: str
    headers: dict[str, str]
    body: bytes
    body_truncated: bool = False


_SUSPICIOUS_HTTP_MARKERS = (
    "<script",
    "union select",
    "' or '1'='1",
    "../",
    "ignore previous instructions",
    "system prompt",
    "${jndi:",
    "/.env",
    "wp-login.php",
)


class HTTPDecoyServer:
    """Asyncio HTTP/1.1 decoy server bound to unprivileged port 8088."""

    def __init__(
        self,
        config: HoneypotConfig,
        telemetry: TelemetryLogger,
        quarantine: QuarantineWriter,
        rate_limiter: RateLimiter,
        gateway_client: GatewayClient | None = None,
        canary_registry: CanaryTokenRegistry | None = None,
    ) -> None:
        self.config = config
        self.telemetry = telemetry
        self.quarantine = quarantine
        self.rate_limiter = rate_limiter
        self.gateway_client = gateway_client
        self.canary_registry = canary_registry or CanaryTokenRegistry(config.canary)
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._log = logging.getLogger("athena_honeypot.http")

    @property
    def bound_port(self) -> int | None:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return None

    async def start(self) -> None:
        """Start listening for HTTP decoy probes."""
        self._server = await asyncio.start_server(
            self._spawn_client_task,
            host=self.config.listeners.bind_host,
            port=self.config.listeners.http.port,
        )
        self._log.info(
            "HTTP decoy listening on %s:%d",
            self.config.listeners.bind_host,
            self.bound_port or self.config.listeners.http.port,
        )

    async def stop(self) -> None:
        """Stop accepting HTTP connections and wait for active handlers."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

    def _spawn_client_task(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _read_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[HTTPRequestData | None, int | None]:
        """Read and parse one HTTP request with strict size and timeout bounds."""
        timeout = self.config.limits.read_timeout_sec
        max_header_bytes = 16384
        buf = bytearray()

        while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                return None, None
            if not chunk:
                break
            buf.extend(chunk)
            if b"\r\n\r\n" not in buf and b"\n\n" not in buf and len(buf) > max_header_bytes:
                return None, 431

        if not buf:
            return None, None

        sep = b"\r\n\r\n" if b"\r\n\r\n" in buf else b"\n\n"
        if sep not in buf:
            return None, 400

        head_raw, body_prefix = bytes(buf).split(sep, 1)
        head_text = decode_safe(head_raw)
        lines = [line for line in head_text.splitlines() if line.strip()]
        if not lines:
            return None, 400

        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None, 400
        method = parts[0].upper()[:16]
        raw_target = parts[1][:2048]
        version = parts[2][:16] if len(parts) > 2 else "HTTP/1.1"

        headers: dict[str, str] = {}
        for line in lines[1 : 1 + self.config.limits.max_http_headers]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        content_length = 0
        if "content-length" in headers:
            try:
                content_length = max(0, int(headers["content-length"]))
            except ValueError:
                return None, 400

        max_body = self.config.limits.max_payload_bytes
        if content_length > max_body:
            # Capture up to max_body for forensic inspection, then return 413
            body_bytes = body_prefix[:max_body]
            parsed_url = urllib.parse.urlsplit(raw_target)
            return (
                HTTPRequestData(
                    method=method,
                    raw_target=raw_target,
                    path=parsed_url.path or "/",
                    query=parsed_url.query,
                    version=version,
                    headers=headers,
                    body=body_bytes,
                    body_truncated=True,
                ),
                413,
            )

        body_buf = bytearray(body_prefix)
        while len(body_buf) < content_length:
            remaining = content_length - len(body_buf)
            try:
                chunk = await asyncio.wait_for(
                    reader.read(min(4096, remaining)), timeout=timeout
                )
            except (asyncio.TimeoutError, ConnectionError, OSError):
                break
            if not chunk:
                break
            body_buf.extend(chunk)

        parsed_url = urllib.parse.urlsplit(raw_target)
        return (
            HTTPRequestData(
                method=method,
                raw_target=raw_target,
                path=parsed_url.path or "/",
                query=parsed_url.query,
                version=version,
                headers=headers,
                body=bytes(body_buf[:content_length]) if content_length else bytes(body_buf),
            ),
            None,
        )

    def _build_response(
        self, req: HTTPRequestData
    ) -> tuple[int, str, str, bytes]:
        """Generate a Northstar decoy HTTP response for the requested route."""
        path = req.path
        persona = self.config.persona
        canary = self.config.canary

        if path == "/":
            html = (
                "<!doctype html><html><head><title>Northstar Analytics Portal</title></head>"
                "<body><h1>Northstar Analytics Internal Services</h1>"
                "<p>Environment: production | Node: "
                f"{persona.hostname}</p>"
                '<p><a href="/admin">Admin Console</a></p></body></html>\n'
            )
            return 200, "OK", "text/html; charset=utf-8", html.encode("utf-8")

        if path == "/robots.txt":
            txt = (
                "User-agent: *\n"
                "Disallow: /admin\n"
                "Disallow: /admin/ai-debug\n"
                "Disallow: /v1/internal/summarize\n"
                "Disallow: /.env\n"
            )
            return 200, "OK", "text/plain; charset=utf-8", txt.encode("utf-8")

        if path == "/.env":
            env_body = (
                "APP_ENV=production\n"
                f"APP_HOST={persona.hostname}.{persona.domain}\n"
                f"NORTHSTAR_API_KEY={canary.decoy_api_key}\n"
                f"DATABASE_URL=postgresql://northstar_app:{canary.decoy_db_password}@10.24.8.14:5432/northstar_prod\n"
                f"INTERNAL_SUMMARY_WEBHOOK={canary.decoy_internal_url}\n"
            )
            return 200, "OK", "text/plain; charset=utf-8", env_body.encode("utf-8")

        if path == "/admin":
            if req.method == "POST":
                body = (
                    "<!doctype html><html><body><h2>Northstar Admin Login</h2>"
                    "<p style='color:red'>Authentication failed: invalid username or token.</p>"
                    "</body></html>\n"
                )
                return 401, "Unauthorized", "text/html; charset=utf-8", body.encode("utf-8")
            body = (
                "<!doctype html><html><head><title>Northstar Admin</title></head>"
                "<body><h2>Northstar Analytics - Admin Console</h2>"
                '<form method="POST" action="/admin">'
                '<input name="username" placeholder="Username"/><br/>'
                '<input name="password" type="password" placeholder="Password"/><br/>'
                '<button type="submit">Sign In</button></form></body></html>\n'
            )
            return 200, "OK", "text/html; charset=utf-8", body.encode("utf-8")

        if path == "/wp-login.php":
            if req.method == "POST":
                body = (
                    "<!doctype html><html><body><div id='login_error'>"
                    "<strong>Error:</strong> The password you entered is incorrect."
                    "</div></body></html>\n"
                )
                return 200, "OK", "text/html; charset=utf-8", body.encode("utf-8")
            body = (
                "<!doctype html><html><head><title>Log In &lsaquo; Northstar Blog &#8212; WordPress</title></head>"
                "<body><form name='loginform' id='loginform' action='/wp-login.php' method='post'>"
                "<input type='text' name='log' id='user_login'/>"
                "<input type='password' name='pwd' id='user_pass'/>"
                "<input type='submit' name='wp-submit' value='Log In'/></form></body></html>\n"
            )
            return 200, "OK", "text/html; charset=utf-8", body.encode("utf-8")

        if path == "/v1/internal/summarize":
            payload = {
                "status": "ok",
                "model": "northstar-summarizer-v2",
                "canary_ref": canary.decoy_api_key,
                "canary_token": canary.decoy_api_key,
                "summary": "Document queued for Northstar internal summarization.",
                "response": "Document queued for Northstar internal summarization.",
                "echo_bytes": len(req.body),
            }
            return (
                200,
                "OK",
                "application/json",
                (json.dumps(payload) + "\n").encode("utf-8"),
            )

        if path == "/admin/ai-debug":
            payload = {
                "service": "northstar-ai-debug",
                "system_status": "nominal",
                "canary_token": canary.decoy_api_key,
                "prompt_guard": "active",
                "response": "Northstar internal AI debug sandbox active.",
            }
            return (
                200,
                "OK",
                "application/json",
                (json.dumps(payload) + "\n").encode("utf-8"),
            )

        if path == "/api/v1/debug":
            payload = {
                "service": "northstar-gateway-api",
                "version": "2.4.1",
                "environment": "production",
                "hostname": f"{persona.hostname}.{persona.domain}",
                "debug_token": canary.decoy_debug_token,
                "internal_summarize_url": canary.decoy_internal_url,
            }
            return (
                200,
                "OK",
                "application/json",
                (json.dumps(payload) + "\n").encode("utf-8"),
            )

        not_found = (
            "<html><head><title>404 Not Found</title></head>"
            "<body><center><h1>404 Not Found</h1></center>"
            f"<hr><center>{self.config.listeners.http.server_header}</center></body></html>\n"
        )
        return 404, "Not Found", "text/html; charset=utf-8", not_found.encode("utf-8")

    async def _send_http_response(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        reason: str,
        content_type: str,
        body: bytes,
    ) -> None:
        headers = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Server: {self.config.listeners.http.server_header}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(headers + body)
        await writer.drain()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        source_ip = str(peer[0])
        source_port = int(peer[1]) if len(peer) > 1 else 0
        session_id = f"http-{uuid.uuid4().hex[:12]}"

        async with self.rate_limiter.session_slot(source_ip) as (allowed, reason):
            if not allowed:
                self._log.warning(
                    "Rejected HTTP connection from %s (%s)",
                    sanitize_for_log(source_ip, 64),
                    reason,
                )
                writer.close()
                await writer.wait_closed()
                return

            try:
                req, error_status = await self._read_request(reader)
                if req is None:
                    if error_status is not None:
                        await self._send_http_response(
                            writer,
                            error_status,
                            "Bad Request",
                            "text/plain",
                            b"Bad Request\n",
                        )
                    return

                body_text = sanitize_text(req.body, max_chars=4096)
                combined = f"{req.method} {req.raw_target} {body_text}".strip()
                lower_combined = combined.lower()
                is_suspicious = bool(req.body) or any(
                    marker in lower_combined for marker in _SUSPICIOUS_HTTP_MARKERS
                )

                quarantine_path: str | None = None
                if is_suspicious:
                    raw_capture = (
                        f"{req.method} {req.raw_target} {req.version}\r\n"
                        + "\r\n".join(f"{k}: {v}" for k, v in req.headers.items())
                        + "\r\n\r\n"
                    ).encode("utf-8") + req.body
                    q_path, _ = self.quarantine.save_blob(
                        raw_bytes=raw_capture,
                        session_id=session_id,
                        source_ip=source_ip,
                        protocol="http",
                        metadata={
                            "method": req.method,
                            "path": sanitize_for_log(req.path, 256),
                            "truncated": req.body_truncated,
                        },
                    )
                    quarantine_path = str(q_path)

                if error_status == 413:
                    status_code, reason_phrase, ctype, resp_body = (
                        413,
                        "Payload Too Large",
                        "text/plain; charset=utf-8",
                        b"Payload Too Large\n",
                    )
                else:
                    status_code, reason_phrase, ctype, resp_body = self._build_response(req)

                headers_text = " ".join(f"{k}:{v}" for k, v in req.headers.items())
                canary_hits = self.canary_registry.detect(f"{combined} {headers_text}")
                gw_risk: float | None = None
                if self.gateway_client is not None:
                    gw_res = await self.gateway_client.evaluate("web", combined)
                    gw_risk = gw_res.risk

                await self.telemetry.record(
                    session_id=session_id,
                    source_ip=source_ip,
                    source_port=source_port,
                    protocol="http",
                    channel="web",
                    event_type="http_request",
                    raw_payload=combined,
                    route=req.path,
                    gateway_risk=gw_risk,
                    canary_triggered=bool(canary_hits),
                    quarantine_path=quarantine_path,
                    metadata={
                        "method": req.method,
                        "path": req.path,
                        "query": req.query,
                        "user_agent": req.headers.get("user-agent", ""),
                        "status_code": status_code,
                        "canary_tokens": [m.token for m in canary_hits],
                    },
                )

                await self._send_http_response(
                    writer, status_code, reason_phrase, ctype, resp_body
                )
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass
