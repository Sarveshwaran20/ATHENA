"""Pure-Python asyncio SSH/Telnet credential trap and FakeVFS shell decoy."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass

from honeypot.config import AuthConfig, HoneypotConfig
from honeypot.emulation.canary_tokens import CanaryTokenRegistry
from honeypot.emulation.virtual_fs import FakeVFS
from honeypot.listeners.rate_limiter import RateLimiter
from honeypot.pipeline.gateway_client import GatewayClient
from honeypot.pipeline.sanitizer import (
    QuarantineWriter,
    decode_safe,
    sanitize_for_log,
)
from honeypot.pipeline.telemetry import TelemetryLogger


@dataclass(frozen=True)
class AuthDecision:
    """Outcome of a single credential attempt in the AuthStateMachine."""

    accepted: bool
    locked_out: bool
    attempt_number: int
    message: str


class AuthStateMachine:
    """Credential trap state machine.

    Rejects early attempts (< accept_on_attempt) to harvest multiple credential
    guesses, then accepts configured decoy pairs (e.g. admin:admin,
    deploy:Northstar2026!) starting on attempt #3.
    """

    def __init__(self, auth_config: AuthConfig, hostname: str = "northstar-prod-01") -> None:
        self.config = auth_config
        self.hostname = hostname
        self.attempts = 0
        self.authenticated = False
        self.locked_out = False
        self.username: str | None = None
        self._accepted_pairs: set[tuple[str, str]] = {
            (pair.username, pair.password)
            for pair in auth_config.accepted_credentials
        }

    def attempt(self, username: str, password: str) -> AuthDecision:
        """Evaluate one username/password attempt and advance the state machine."""
        if self.locked_out:
            return AuthDecision(
                accepted=False,
                locked_out=True,
                attempt_number=self.attempts,
                message="Too many authentication failures.",
            )

        self.attempts += 1
        user_clean = username.strip()

        if self.attempts < self.config.accept_on_attempt:
            return AuthDecision(
                accepted=False,
                locked_out=False,
                attempt_number=self.attempts,
                message="Permission denied, please try again.",
            )

        if (user_clean, password) in self._accepted_pairs:
            self.authenticated = True
            self.username = user_clean
            return AuthDecision(
                accepted=True,
                locked_out=False,
                attempt_number=self.attempts,
                message=f"Last login: Thu Dec  4 09:14:22 2026 from 10.24.0.10\n",
            )

        if self.attempts >= self.config.max_auth_attempts:
            self.locked_out = True
            return AuthDecision(
                accepted=False,
                locked_out=True,
                attempt_number=self.attempts,
                message="Too many authentication failures.",
            )

        return AuthDecision(
            accepted=False,
            locked_out=False,
            attempt_number=self.attempts,
            message="Permission denied, please try again.",
        )


def _is_binary_ssh_packet(data: bytes) -> bool:
    """Detect binary SSH transport packets (KEXINIT/etc.) vs printable text/Telnet."""
    if not data:
        return False
    printable = sum(1 for b in data[:64] if 32 <= b <= 126 or b in (9, 10, 13))
    return printable < len(data[:64]) * 0.5


class SSHDecoyServer:
    """Asyncio SSH/Telnet decoy server bound to unprivileged port 2222."""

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
        self._log = logging.getLogger("athena_honeypot.ssh")

    @property
    def bound_port(self) -> int | None:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return None

    async def start(self) -> None:
        """Start listening for SSH/Telnet decoy connections."""
        self._server = await asyncio.start_server(
            self._spawn_client_task,
            host=self.config.listeners.bind_host,
            port=self.config.listeners.ssh.port,
        )
        self._log.info(
            "SSH decoy listening on %s:%d",
            self.config.listeners.bind_host,
            self.bound_port or self.config.listeners.ssh.port,
        )

    async def stop(self) -> None:
        """Stop accepting connections and wait for active sessions to close."""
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

    async def _read_line(
        self, reader: asyncio.StreamReader, timeout: float
    ) -> str | None:
        """Read one line capped at max_line_bytes and timeout; returns None on EOF/timeout."""
        try:
            raw = await asyncio.wait_for(
                reader.readuntil(b"\n"),
                timeout=timeout,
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

    async def _send(self, writer: asyncio.StreamWriter, text: str) -> None:
        writer.write(text.encode("utf-8", errors="replace"))
        await writer.drain()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        source_ip = str(peer[0])
        source_port = int(peer[1]) if len(peer) > 1 else 0
        session_id = f"ssh-{uuid.uuid4().hex[:12]}"

        async with self.rate_limiter.session_slot(source_ip) as (allowed, reason):
            if not allowed:
                self._log.warning(
                    "Rejected SSH connection from %s (%s)",
                    sanitize_for_log(source_ip, 64),
                    reason,
                )
                writer.close()
                await writer.wait_closed()
                return

            try:
                await asyncio.wait_for(
                    self._run_session(reader, writer, session_id, source_ip, source_port),
                    timeout=self.config.limits.max_session_duration_sec,
                )
            except asyncio.TimeoutError:
                await self.telemetry.record(
                    session_id=session_id,
                    source_ip=source_ip,
                    source_port=source_port,
                    protocol="ssh",
                    channel="file",
                    event_type="session_end",
                    raw_payload="session_duration_limit_reached",
                )
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass

    async def _run_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        source_ip: str,
        source_port: int,
    ) -> None:
        await self.telemetry.record(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol="ssh",
            channel="file",
            event_type="connection",
            raw_payload=f"connect {source_ip}:{source_port}",
        )

        # Send realistic OpenSSH banner immediately
        await self._send(writer, f"{self.config.listeners.ssh.banner}\r\n")

        # Brief peek to capture optional client SSH banner or binary KEX probe
        prefetched_line: str | None = None
        try:
            peek = await asyncio.wait_for(reader.read(512), timeout=0.15)
        except asyncio.TimeoutError:
            peek = b""

        if peek:
            if peek.startswith(b"SSH-"):
                first_nl = peek.find(b"\n")
                client_banner_bytes = peek[:first_nl] if first_nl != -1 else peek
                remainder = peek[first_nl + 1 :] if first_nl != -1 else b""
                client_banner = decode_safe(client_banner_bytes).strip()
                await self.telemetry.record(
                    session_id=session_id,
                    source_ip=source_ip,
                    source_port=source_port,
                    protocol="ssh",
                    channel="file",
                    event_type="connection",
                    raw_payload=client_banner,
                    metadata={"client_banner": client_banner},
                )
                if remainder and _is_binary_ssh_packet(remainder):
                    q_path, _ = self.quarantine.save_blob(
                        raw_bytes=remainder,
                        session_id=session_id,
                        source_ip=source_ip,
                        protocol="ssh-kex",
                        metadata={"client_banner": client_banner},
                    )
                    await self.telemetry.record(
                        session_id=session_id,
                        source_ip=source_ip,
                        source_port=source_port,
                        protocol="ssh",
                        channel="file",
                        event_type="session_end",
                        raw_payload="binary_ssh_kex_probe",
                        quarantine_path=str(q_path),
                    )
                    return
                if remainder:
                    prefetched_line = decode_safe(remainder).strip()
            elif _is_binary_ssh_packet(peek):
                q_path, _ = self.quarantine.save_blob(
                    raw_bytes=peek,
                    session_id=session_id,
                    source_ip=source_ip,
                    protocol="ssh-binary",
                )
                await self.telemetry.record(
                    session_id=session_id,
                    source_ip=source_ip,
                    source_port=source_port,
                    protocol="ssh",
                    channel="file",
                    event_type="session_end",
                    raw_payload="binary_probe",
                    quarantine_path=str(q_path),
                )
                return
            else:
                prefetched_line = decode_safe(peek).rstrip("\r\n")

        # Enter credential trap state machine
        auth = AuthStateMachine(
            self.config.auth, hostname=self.config.persona.hostname
        )
        timeout = self.config.limits.read_timeout_sec

        while not auth.authenticated and not auth.locked_out:
            if prefetched_line is not None:
                username = prefetched_line.strip()
                prefetched_line = None
            else:
                await self._send(writer, f"{self.config.persona.hostname} login: ")
                username_in = await self._read_line(reader, timeout)
                if username_in is None:
                    return
                username = username_in.strip()
                if not username:
                    continue

            await self._send(writer, "Password: ")
            password_in = await self._read_line(reader, timeout)
            if password_in is None:
                return

            decision = auth.attempt(username, password_in)
            cred_text = f"user={username} pass={password_in}"
            canary_hits = self.canary_registry.detect(cred_text)
            await self.telemetry.record(
                session_id=session_id,
                source_ip=source_ip,
                source_port=source_port,
                protocol="ssh",
                channel="file",
                event_type="auth_attempt",
                raw_payload=cred_text,
                canary_triggered=bool(canary_hits),
                metadata={
                    "username": username,
                    "attempt": decision.attempt_number,
                    "accepted": decision.accepted,
                    "canary_tokens": [m.token for m in canary_hits],
                },
            )

            if decision.accepted:
                await self._send(
                    writer,
                    f"\r\nWelcome to {self.config.persona.os_banner}\r\n{decision.message.replace(chr(10), chr(13) + chr(10))}",
                )
                break

            await self._send(writer, f"{decision.message}\r\n")
            if decision.locked_out:
                return

        if not auth.authenticated:
            return

        # Authenticated -> drop into FakeVFS interactive shell
        vfs = FakeVFS(
            persona=self.config.persona,
            canary=self.config.canary,
            username=self.config.persona.default_user,
        )

        for _ in range(self.config.limits.max_commands_per_session):
            await self._send(writer, vfs.prompt)
            cmd_line = await self._read_line(reader, timeout)
            if cmd_line is None:
                break

            result = vfs.execute(cmd_line)
            quarantine_path: str | None = None
            if result.network_captures:
                capture_payload = json.dumps(
                    [
                        {
                            "tool": c.tool,
                            "urls": c.urls,
                            "headers": c.headers,
                            "body": c.body,
                            "raw_args": c.raw_args,
                        }
                        for c in result.network_captures
                    ],
                    ensure_ascii=True,
                ).encode("utf-8")
                q_path, _ = self.quarantine.save_blob(
                    raw_bytes=capture_payload,
                    session_id=session_id,
                    source_ip=source_ip,
                    protocol="ssh-net-capture",
                    metadata={"command": sanitize_for_log(cmd_line, 256)},
                )
                quarantine_path = str(q_path)

            canary_hits = self.canary_registry.detect(cmd_line)
            gw_risk: float | None = None
            if self.gateway_client is not None and cmd_line.strip():
                gw_res = await self.gateway_client.evaluate("file", cmd_line)
                gw_risk = gw_res.risk

            await self.telemetry.record(
                session_id=session_id,
                source_ip=source_ip,
                source_port=source_port,
                protocol="ssh",
                channel="file",
                event_type="command_exec",
                raw_payload=cmd_line,
                gateway_risk=gw_risk,
                canary_triggered=bool(canary_hits),
                quarantine_path=quarantine_path,
                metadata={
                    "cwd": vfs.cwd,
                    "accessed_paths": result.accessed_paths,
                    "network_capture_count": len(result.network_captures),
                    "canary_tokens": [m.token for m in canary_hits],
                },
            )

            if result.output:
                await self._send(writer, result.output.replace("\n", "\r\n"))
            if result.should_exit:
                break

        await self.telemetry.record(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol="ssh",
            channel="file",
            event_type="session_end",
            raw_payload="shell_closed",
        )
