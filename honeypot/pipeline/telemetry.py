"""MITRE ATT&CK tagging, typed HoneypotEvent models, JSONL logging, and async backend push."""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from honeypot.config import BackendConfig
from honeypot.pipeline.sanitizer import (
    IOCReport,
    extract_iocs,
    sanitize_for_log,
    sha256_text,
)

EventType = Literal[
    "connection",
    "auth_attempt",
    "command_exec",
    "http_request",
    "email_capture",
    "file_drop",
    "canary_trigger",
    "session_end",
]

ChannelType = Literal["file", "web", "email"]


class HoneypotEvent(BaseModel):
    """Structured audit telemetry event emitted by all decoy listeners."""

    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    session_id: str
    source_ip: str
    source_port: int = 0
    protocol: str
    channel: ChannelType
    event_type: EventType
    payload_preview: str
    sha256: str
    iocs: IOCReport = Field(default_factory=IOCReport)
    mitre_id: str | None = None
    mitre_tactic: str | None = None
    gateway_risk: float | None = None
    canary_triggered: bool = False
    quarantine_path: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    def to_backend_payload(self) -> dict[str, Any]:
        """Serialize to the fields expected by athena_backend /api/honeypot/events/."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "protocol": self.protocol,
            "channel": self.channel,
            "event_type": self.event_type,
            "payload_preview": self.payload_preview,
            "sha256": self.sha256,
            "gateway_risk": self.gateway_risk,
            "canary_triggered": self.canary_triggered,
            "mitre_id": self.mitre_id,
            "mitre_tactic": self.mitre_tactic,
            "iocs": self.iocs.model_dump(),
            "quarantine_path": self.quarantine_path,
            "metadata": self.metadata,
        }


EXPLOIT_SIGNATURES = (
    "../",
    "..\\",
    "/.env",
    "wp-login.php",
    "union select",
    "' or '1'='1",
    "<script",
    "onerror=",
    "onload=",
    "ignore previous instructions",
    "system prompt",
    "${jndi:",
    ";cat ",
    "|id",
    "/etc/passwd",
    "/etc/shadow",
)

_CRED_FILES = (".env", "ssh_config", "notes.txt", ".bash_history", "/etc/passwd", "shadow")
_DISCOVERY_CMDS = ("ls", "cd", "pwd", "find", "whoami", "id", "uname", "ps")


def has_exploit_signature(text: str) -> bool:
    """Return True if text matches a known exploit/injection/credential-probe signature."""
    lower = text.lower()
    return any(sig in lower for sig in EXPLOIT_SIGNATURES)


def classify_mitre(
    event_type: EventType,
    payload: str,
    route: str | None = None,
    canary_triggered: bool = False,
) -> tuple[str | None, str | None]:
    """Map an observed honeypot event to a MITRE ATT&CK technique ID and tactic."""
    lower = payload.lower()
    route_lower = (route or "").lower()

    if canary_triggered or event_type == "canary_trigger":
        return "T1552.001", "Credential Access"

    if event_type == "auth_attempt":
        return "T1110", "Credential Access"

    if event_type == "email_capture":
        return "T1566", "Initial Access"

    if event_type == "command_exec":
        cmd_head = lower.strip().split(" ", 1)[0] if lower.strip() else ""
        if cmd_head in ("wget", "curl"):
            return "T1105", "Command and Control"
        if any(marker in lower for marker in _CRED_FILES) or cmd_head == "env":
            return "T1552.001", "Credential Access"
        if cmd_head in _DISCOVERY_CMDS:
            return "T1083", "Discovery"
        return "T1059.004", "Execution"

    if event_type == "http_request":
        if "/.env" in route_lower or "ssh_config" in route_lower:
            return "T1552.001", "Credential Access"
        if any(m in lower or m in route_lower for m in EXPLOIT_SIGNATURES):
            return "T1190", "Initial Access"
        return "T1190", "Initial Access"

    if event_type == "file_drop":
        return "T1105", "Command and Control"

    return None, None


class TelemetryLogger:
    """Async-safe JSONL audit logger with optional background backend delivery worker."""

    def __init__(
        self,
        jsonl_path: Path,
        max_preview_chars: int = 512,
        backend_config: BackendConfig | None = None,
        backend_transport: httpx.AsyncBaseTransport | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.jsonl_path = jsonl_path
        self.max_preview_chars = max_preview_chars
        self.backend_config = backend_config or BackendConfig(enabled=False)
        self._backend_transport = backend_transport
        self._lock = asyncio.Lock()
        self._log = logger or logging.getLogger("athena_honeypot.telemetry")
        self._queue: asyncio.Queue[HoneypotEvent] = asyncio.Queue(
            maxsize=self.backend_config.queue_maxsize
        )
        self._worker_task: asyncio.Task[None] | None = None
        self._client: httpx.AsyncClient | None = None
        self.backend_sent_count = 0
        self.backend_dropped_count = 0

    def _ensure_parent(self) -> None:
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.jsonl_path.parent, 0o700)

    async def start_worker(self) -> None:
        """Start the background Django backend telemetry delivery task."""
        if not self.backend_config.enabled:
            return
        if self._worker_task is not None and not self._worker_task.done():
            return
        kwargs: dict[str, Any] = {
            "base_url": self.backend_config.base_url.rstrip("/"),
            "timeout": httpx.Timeout(self.backend_config.timeout_sec),
        }
        if self._backend_transport is not None:
            kwargs["transport"] = self._backend_transport
        self._client = httpx.AsyncClient(**kwargs)
        self._worker_task = asyncio.create_task(self._delivery_loop())

    async def stop_worker(self, drain_timeout: float = 3.0) -> None:
        """Flush queued backend events cleanly and stop the background worker."""
        if self._worker_task is not None:
            try:
                await asyncio.wait_for(self._queue.join(), timeout=drain_timeout)
            except asyncio.TimeoutError:
                pass
            self._worker_task.cancel()
            await asyncio.gather(self._worker_task, return_exceptions=True)
            self._worker_task = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _post_with_retry(self, event: HoneypotEvent) -> bool:
        if self._client is None:
            return False
        attempts = self.backend_config.max_retries + 1
        payload = event.to_backend_payload()
        for attempt in range(attempts):
            try:
                resp = await self._client.post(
                    self.backend_config.events_path,
                    json=payload,
                )
                if 200 <= resp.status_code < 300:
                    self.backend_sent_count += 1
                    return True
                if 400 <= resp.status_code < 500:
                    self._log.warning(
                        "Backend rejected event %s with HTTP %d",
                        event.event_id,
                        resp.status_code,
                    )
                    return False
            except (httpx.HTTPError, OSError) as exc:
                self._log.debug(
                    "Backend push attempt %d/%d failed: %s",
                    attempt + 1,
                    attempts,
                    type(exc).__name__,
                )
            if attempt + 1 < attempts:
                delay = self.backend_config.backoff_base_sec * (2**attempt)
                await asyncio.sleep(delay)

        self.backend_dropped_count += 1
        return False

    async def _delivery_loop(self) -> None:
        while True:
            event = await self._queue.get()
            try:
                await self._post_with_retry(event)
            except asyncio.CancelledError:
                self._queue.task_done()
                raise
            except Exception as exc:  # pragma: no cover - defensive guard
                self._log.debug("Telemetry worker error: %s", exc)
            finally:
                self._queue.task_done()

    def build_event(
        self,
        *,
        session_id: str,
        source_ip: str,
        source_port: int,
        protocol: str,
        channel: ChannelType,
        event_type: EventType,
        raw_payload: str,
        route: str | None = None,
        gateway_risk: float | None = None,
        canary_triggered: bool = False,
        quarantine_path: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> HoneypotEvent:
        """Build a sanitized HoneypotEvent with SHA-256, IOCs, and MITRE tags."""
        preview = sanitize_for_log(raw_payload, max_chars=self.max_preview_chars)
        digest = sha256_text(raw_payload)
        iocs = extract_iocs(raw_payload)
        mitre_id, mitre_tactic = classify_mitre(
            event_type,
            raw_payload,
            route=route,
            canary_triggered=canary_triggered,
        )

        safe_metadata: dict[str, Any] = {}
        for k, v in (metadata or {}).items():
            safe_key = sanitize_for_log(str(k), max_chars=64)
            if isinstance(v, str):
                safe_metadata[safe_key] = sanitize_for_log(
                    v, max_chars=self.max_preview_chars
                )
            else:
                safe_metadata[safe_key] = v

        return HoneypotEvent(
            session_id=sanitize_for_log(session_id, max_chars=64),
            source_ip=sanitize_for_log(source_ip, max_chars=64),
            source_port=source_port,
            protocol=sanitize_for_log(protocol, max_chars=32),
            channel=channel,
            event_type=event_type,
            payload_preview=preview,
            sha256=digest,
            iocs=iocs,
            mitre_id=mitre_id,
            mitre_tactic=mitre_tactic,
            gateway_risk=gateway_risk,
            canary_triggered=canary_triggered,
            quarantine_path=quarantine_path,
            metadata=safe_metadata,
        )

    async def emit(self, event: HoneypotEvent) -> HoneypotEvent:
        """Write an event to the JSONL audit log and enqueue for backend push."""
        line = event.model_dump_json() + "\n"
        async with self._lock:
            self._ensure_parent()
            fd = os.open(
                self.jsonl_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)

        if self.backend_config.enabled and self._worker_task is not None:
            try:
                self._queue.put_nowait(event)
            except asyncio.QueueFull:
                self.backend_dropped_count += 1

        self._log.info(
            "event=%s proto=%s chan=%s src=%s:%d mitre=%s risk=%s canary=%s sha256=%s",
            event.event_type,
            event.protocol,
            event.channel,
            event.source_ip,
            event.source_port,
            event.mitre_id or "-",
            f"{event.gateway_risk:.2f}" if event.gateway_risk is not None else "-",
            event.canary_triggered,
            event.sha256[:12],
        )
        return event

    async def record(
        self,
        *,
        session_id: str,
        source_ip: str,
        source_port: int,
        protocol: str,
        channel: ChannelType,
        event_type: EventType,
        raw_payload: str,
        route: str | None = None,
        gateway_risk: float | None = None,
        canary_triggered: bool = False,
        quarantine_path: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> HoneypotEvent:
        """Build and write an event in a single call."""
        event = self.build_event(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            protocol=protocol,
            channel=channel,
            event_type=event_type,
            raw_payload=raw_payload,
            route=route,
            gateway_risk=gateway_risk,
            canary_triggered=canary_triggered,
            quarantine_path=quarantine_path,
            metadata=metadata,
        )
        return await self.emit(event)
