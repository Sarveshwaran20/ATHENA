"""Structured local JSONL audit logging and asynchronous event forwarding
to athena_backend (/api/events/ and /api/honeypot/events/) with graceful offline fallback.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx


class AuditLogger:
    """Writes security/routing events to logs/broker_audit.jsonl and forwards to athena_backend."""

    def __init__(
        self,
        local_jsonl_path: str | Path,
        backend_url: str,
        backend_timeout_seconds: float = 3.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.local_jsonl_path = Path(local_jsonl_path)
        self.backend_url = backend_url.rstrip("/")
        self.backend_timeout_seconds = backend_timeout_seconds
        self._http_client = http_client
        self._lock = threading.Lock()
        self.local_jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    def set_http_client(self, client: httpx.AsyncClient) -> None:
        self._http_client = client

    def _write_local(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, separators=(",", ":"), default=str)
        with self._lock:
            self.local_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self.local_jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    async def _post_backend(
        self,
        endpoint_path: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> bool:
        url = f"{self.backend_url}{endpoint_path}"
        try:
            if self._http_client is not None:
                resp = await self._http_client.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=self.backend_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(timeout=self.backend_timeout_seconds) as client:
                    resp = await client.post(url, json=payload, headers=headers)
            return 200 <= resp.status_code < 300
        except Exception:
            # Fail gracefully if athena_backend is offline or unreachable
            return False

    async def log_event(
        self,
        event_type: str,
        *,
        request_id: str,
        client_ip: str,
        user_id: str | None = None,
        username: str | None = None,
        session_id: str | None = None,
        channel: str | None = None,
        node_id: str | None = None,
        latency_ms: float | None = None,
        risk: float | None = None,
        decision: str = "allow",
        details: dict[str, Any] | None = None,
        forward_to_backend: bool = False,
        backend_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Log a general or allowed-path audit event locally and optionally to /api/events/."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "epoch": round(time.time(), 3),
            "event_type": event_type,
            "request_id": request_id,
            "client_ip": client_ip,
            "user_id": user_id,
            "username": username,
            "session_id": session_id,
            "channel": channel,
            "node_id": node_id,
            "latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
            "risk": risk,
            "decision": decision,
            "details": details or {},
        }
        backend_delivered = False
        if forward_to_backend:
            backend_delivered = await self._post_backend(
                "/api/events/",
                record,
                headers=backend_headers,
            )
        record["backend_delivered"] = backend_delivered
        self._write_local(record)
        return record

    async def log_honeypot_deflection(
        self,
        *,
        request_id: str,
        client_ip: str,
        reason: str,
        honeypot_path: str,
        user_id: str | None = None,
        username: str | None = None,
        session_id: str | None = None,
        channel: str | None = None,
        gateway_node_id: str | None = None,
        gateway_status: int | None = None,
        risk: float | None = None,
        canary_triggered: bool = False,
        details: dict[str, Any] | None = None,
        backend_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Log a honeypot deflection to athena_backend (/api/honeypot/events/) and local JSONL."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "epoch": round(time.time(), 3),
            "event_type": "honeypot_deflection",
            "request_id": request_id,
            "client_ip": client_ip,
            "user_id": user_id,
            "username": username,
            "session_id": session_id,
            "channel": channel,
            "gateway_node_id": gateway_node_id,
            "gateway_status": gateway_status,
            "risk": risk,
            "reason": reason,
            "honeypot_path": honeypot_path,
            "canary_triggered": canary_triggered,
            "decision": "deflect_honeypot",
            "details": details or {},
        }
        backend_delivered = await self._post_backend(
            "/api/honeypot/events/",
            record,
            headers=backend_headers,
        )
        record["backend_delivered"] = backend_delivered
        self._write_local(record)
        return record
