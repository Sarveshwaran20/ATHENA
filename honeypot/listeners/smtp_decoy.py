"""Pure-Python asyncio SMTP decoy server on port 2525 for phishing/injection capture."""

from __future__ import annotations

import asyncio
import logging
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


class SMTPDecoyServer:
    """Asyncio SMTP decoy capturing inbound phishing and prompt-injection emails."""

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
        self._log = logging.getLogger("athena_honeypot.smtp")

    @property
    def bound_port(self) -> int | None:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return None

    async def start(self) -> None:
        """Start listening for SMTP decoy connections."""
        self._server = await asyncio.start_server(
            self._spawn_client_task,
            host=self.config.listeners.bind_host,
            port=self.config.listeners.smtp.port,
        )
        self._log.info(
            "SMTP decoy listening on %s:%d",
            self.config.listeners.bind_host,
            self.bound_port or self.config.listeners.smtp.port,
        )

    async def stop(self) -> None:
        """Stop accepting SMTP connections and wait for active sessions."""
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

    async def _send_line(self, writer: asyncio.StreamWriter, text: str) -> None:
        writer.write((text + "\r\n").encode("utf-8", errors="replace"))
        await writer.drain()

    async def _read_line(self, reader: asyncio.StreamReader) -> str | None:
        try:
            raw = await asyncio.wait_for(
                reader.readuntil(b"\n"),
                timeout=self.config.limits.read_timeout_sec,
            )
        except asyncio.IncompleteReadError as exc:
            raw = exc.partial
            if not raw:
                return None
        except asyncio.LimitOverrunError:
            raw = await reader.read(self.config.limits.max_line_bytes)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return None

        if len(raw) > self.config.limits.max_line_bytes:
            raw = raw[: self.config.limits.max_line_bytes]
        return decode_safe(raw).rstrip("\r\n")

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        source_ip = str(peer[0])
        source_port = int(peer[1]) if len(peer) > 1 else 0
        session_id = f"smtp-{uuid.uuid4().hex[:12]}"

        async with self.rate_limiter.session_slot(source_ip) as (allowed, reason):
            if not allowed:
                self._log.warning(
                    "Rejected SMTP connection from %s (%s)",
                    sanitize_for_log(source_ip, 64),
                    reason,
                )
                writer.close()
                await writer.wait_closed()
                return

            try:
                await asyncio.wait_for(
                    self._run_smtp_session(reader, writer, session_id, source_ip, source_port),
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

    async def _run_smtp_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        source_ip: str,
        source_port: int,
    ) -> None:
        await self._send_line(writer, self.config.listeners.smtp.banner)

        helo_domain = ""
        mail_from = ""
        rcpt_to: list[str] = []

        for _ in range(100):
            line = await self._read_line(reader)
            if line is None:
                return
            upper = line.upper()

            if upper.startswith("EHLO"):
                helo_domain = line[4:].strip()
                domain = self.config.persona.domain
                await self._send_line(writer, f"250-mail.{domain}")
                await self._send_line(
                    writer, f"250-SIZE {self.config.limits.max_payload_bytes}"
                )
                await self._send_line(writer, "250 8BITMIME")
            elif upper.startswith("HELO"):
                helo_domain = line[4:].strip()
                await self._send_line(
                    writer, f"250 mail.{self.config.persona.domain}"
                )
            elif upper.startswith("MAIL FROM:"):
                mail_from = line[10:].strip()
                await self._send_line(writer, "250 2.1.0 Ok")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line[8:].strip())
                await self._send_line(writer, "250 2.1.5 Ok")
            elif upper == "RSET":
                mail_from = ""
                rcpt_to.clear()
                await self._send_line(writer, "250 2.0.0 Ok")
            elif upper == "NOOP":
                await self._send_line(writer, "250 2.0.0 Ok")
            elif upper == "QUIT":
                await self._send_line(writer, "221 2.0.0 Bye")
                return
            elif upper == "DATA":
                await self._send_line(writer, "354 End data with <CR><LF>.<CR><LF>")
                raw_lines: list[str] = []
                total_bytes = 0
                truncated = False
                while True:
                    data_line = await self._read_line(reader)
                    if data_line is None:
                        break
                    if data_line == ".":
                        break
                    if data_line.startswith(".."):
                        data_line = data_line[1:]
                    if total_bytes < self.config.limits.max_payload_bytes:
                        raw_lines.append(data_line)
                        total_bytes += len(data_line.encode("utf-8", errors="replace")) + 1
                    else:
                        truncated = True

                raw_message = "\n".join(raw_lines)
                await self._record_email(
                    session_id=session_id,
                    source_ip=source_ip,
                    source_port=source_port,
                    helo_domain=helo_domain,
                    mail_from=mail_from,
                    rcpt_to=rcpt_to,
                    raw_message=raw_message,
                    truncated=truncated,
                )
                await self._send_line(
                    writer, f"250 2.0.0 Ok: queued as {uuid.uuid4().hex[:10]}"
                )
                mail_from = ""
                rcpt_to.clear()
            else:
                await self._send_line(writer, "502 5.5.2 Error: command not recognized")

    async def _record_email(
        self,
        *,
        session_id: str,
        source_ip: str,
        source_port: int,
        helo_domain: str,
        mail_from: str,
        rcpt_to: list[str],
        raw_message: str,
        truncated: bool,
    ) -> None:
        headers: dict[str, str] = {}
        body = raw_message
        if "\n\n" in raw_message:
            head, body = raw_message.split("\n\n", 1)
            for hline in head.splitlines():
                if ":" in hline:
                    k, v = hline.split(":", 1)
                    headers[k.strip().lower()] = sanitize_text(v.strip(), 256)

        subject = headers.get("subject", "")
        combined = (
            f"From: {mail_from} To: {','.join(rcpt_to)} "
            f"Subject: {subject} Body: {sanitize_text(body, 2048)}"
        )

        q_path, _ = self.quarantine.save_blob(
            raw_bytes=raw_message.encode("utf-8", errors="replace"),
            session_id=session_id,
            source_ip=source_ip,
            protocol="smtp",
            metadata={
                "helo": sanitize_for_log(helo_domain, 128),
                "mail_from": sanitize_for_log(mail_from, 128),
                "rcpt_to": [sanitize_for_log(r, 128) for r in rcpt_to[:16]],
                "subject": sanitize_for_log(subject, 256),
                "truncated": truncated,
            },
        )

        canary_hits = self.canary_registry.detect(raw_message)
        gw_risk: float | None = None
        if self.gateway_client is not None:
            gw_res = await self.gateway_client.evaluate("email", combined)
            gw_risk = gw_res.risk

        await self.telemetry.record(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol="smtp",
            channel="email",
            event_type="email_capture",
            raw_payload=combined,
            gateway_risk=gw_risk,
            canary_triggered=bool(canary_hits),
            quarantine_path=str(q_path),
            metadata={
                "helo": helo_domain,
                "mail_from": mail_from,
                "rcpt_to": rcpt_to[:16],
                "subject": subject,
                "canary_tokens": [m.token for m in canary_hits],
            },
        )
