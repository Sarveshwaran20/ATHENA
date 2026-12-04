"""Pure-Python asyncio HTTP/TCP file-drop decoy on port 2121."""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.parse
import uuid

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

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"OPTIONS ", b"DELETE ")


class FileDropDecoyServer:
    """Asyncio HTTP/TCP upload trap storing dropped payloads as inert 0600 blobs."""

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
        self._log = logging.getLogger("athena_honeypot.file_drop")

    @property
    def bound_port(self) -> int | None:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return None

    async def start(self) -> None:
        """Start listening for HTTP/TCP file drops."""
        self._server = await asyncio.start_server(
            self._spawn_client_task,
            host=self.config.listeners.bind_host,
            port=self.config.listeners.file_drop.port,
        )
        self._log.info(
            "File-drop decoy listening on %s:%d",
            self.config.listeners.bind_host,
            self.bound_port or self.config.listeners.file_drop.port,
        )

    async def stop(self) -> None:
        """Stop accepting file-drop connections."""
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

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        source_ip = str(peer[0])
        source_port = int(peer[1]) if len(peer) > 1 else 0
        session_id = f"drop-{uuid.uuid4().hex[:12]}"

        async with self.rate_limiter.session_slot(source_ip) as (allowed, reason):
            if not allowed:
                self._log.warning(
                    "Rejected file-drop connection from %s (%s)",
                    sanitize_for_log(source_ip, 64),
                    reason,
                )
                writer.close()
                await writer.wait_closed()
                return

            try:
                await asyncio.wait_for(
                    self._process_drop(reader, writer, session_id, source_ip, source_port),
                    timeout=self.config.limits.max_session_duration_sec,
                )
            except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass

    async def _process_drop(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        source_ip: str,
        source_port: int,
    ) -> None:
        timeout = self.config.limits.read_timeout_sec
        max_bytes = self.config.limits.max_payload_bytes

        try:
            first_chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return
        if not first_chunk:
            return

        if first_chunk.startswith(_HTTP_METHODS):
            await self._handle_http_upload(
                first_chunk, reader, writer, session_id, source_ip, source_port, max_bytes, timeout
            )
            return

        # Raw TCP binary/script drop
        buf = bytearray(first_chunk[:max_bytes])
        truncated = len(first_chunk) > max_bytes
        while len(buf) < max_bytes:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=0.5)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            remaining = max_bytes - len(buf)
            if len(chunk) > remaining:
                buf.extend(chunk[:remaining])
                truncated = True
                break
            buf.extend(chunk)

        raw_bytes = bytes(buf)
        q_path, digest = self.quarantine.save_blob(
            raw_bytes=raw_bytes,
            session_id=session_id,
            source_ip=source_ip,
            protocol="file_drop_tcp",
            metadata={"mode": "raw_tcp", "truncated": truncated},
        )
        text = sanitize_text(raw_bytes, max_chars=4096)
        canary_hits = self.canary_registry.detect(text)
        gw_risk: float | None = None
        if self.gateway_client is not None:
            gw_res = await self.gateway_client.evaluate("file", text)
            gw_risk = gw_res.risk

        await self.telemetry.record(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol="file_drop",
            channel="file",
            event_type="file_drop",
            raw_payload=text or f"binary_drop:{digest}",
            gateway_risk=gw_risk,
            canary_triggered=bool(canary_hits),
            quarantine_path=str(q_path),
            metadata={"mode": "raw_tcp", "size_bytes": len(raw_bytes), "sha256": digest},
        )
        writer.write(f"STORED {digest}\n".encode("ascii"))
        await writer.drain()

    async def _handle_http_upload(
        self,
        first_chunk: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        source_ip: str,
        source_port: int,
        max_bytes: int,
        timeout: float,
    ) -> None:
        buf = bytearray(first_chunk)
        while b"\r\n\r\n" not in buf and b"\n\n" not in buf and len(buf) < 16384:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            if not chunk:
                break
            buf.extend(chunk)

        sep = b"\r\n\r\n" if b"\r\n\r\n" in buf else b"\n\n"
        if sep not in buf:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nConnection: close\r\n\r\nBad Request\n")
            await writer.drain()
            return

        head_raw, body_prefix = bytes(buf).split(sep, 1)
        lines = [line for line in decode_safe(head_raw).splitlines() if line.strip()]
        req_parts = lines[0].split(" ") if lines else ["POST", "/upload", "HTTP/1.1"]
        method = req_parts[0].upper()[:16]
        target = req_parts[1][:2048] if len(req_parts) > 1 else "/upload"
        path = urllib.parse.urlsplit(target).path or "/upload"

        headers: dict[str, str] = {}
        for hline in lines[1 : 1 + self.config.limits.max_http_headers]:
            if ":" in hline:
                k, v = hline.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        content_length = 0
        if "content-length" in headers:
            try:
                content_length = max(0, int(headers["content-length"]))
            except ValueError:
                content_length = 0

        truncated = content_length > max_bytes
        target_len = min(content_length, max_bytes) if content_length else max_bytes
        body_buf = bytearray(body_prefix[:target_len])

        while content_length and len(body_buf) < target_len:
            chunk = await asyncio.wait_for(
                reader.read(min(4096, target_len - len(body_buf))),
                timeout=timeout,
            )
            if not chunk:
                break
            body_buf.extend(chunk)

        payload_bytes = bytes(body_buf[:target_len])
        q_path, digest = self.quarantine.save_blob(
            raw_bytes=payload_bytes,
            session_id=session_id,
            source_ip=source_ip,
            protocol="file_drop_http",
            metadata={
                "method": method,
                "path": sanitize_for_log(path, 256),
                "filename_header": sanitize_for_log(headers.get("x-filename", ""), 128),
                "truncated": truncated,
            },
        )

        text = sanitize_text(payload_bytes, max_chars=4096)
        combined = f"{method} {path} {text}".strip()
        canary_hits = self.canary_registry.detect(combined)
        gw_risk: float | None = None
        if self.gateway_client is not None:
            gw_res = await self.gateway_client.evaluate("file", text or combined)
            gw_risk = gw_res.risk

        await self.telemetry.record(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol="file_drop",
            channel="file",
            event_type="file_drop",
            raw_payload=combined,
            route=path,
            gateway_risk=gw_risk,
            canary_triggered=bool(canary_hits),
            quarantine_path=str(q_path),
            metadata={
                "method": method,
                "path": path,
                "size_bytes": len(payload_bytes),
                "sha256": digest,
                "canary_tokens": [m.token for m in canary_hits],
            },
        )

        resp_obj = {
            "status": "accepted",
            "id": session_id,
            "sha256": digest,
            "bytes_stored": len(payload_bytes),
        }
        resp_body = (json.dumps(resp_obj) + "\n").encode("utf-8")
        resp = (
            "HTTP/1.1 201 Created\r\n"
            f"Server: {self.config.listeners.http.server_header}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + resp_body
        writer.write(resp)
        await writer.drain()
