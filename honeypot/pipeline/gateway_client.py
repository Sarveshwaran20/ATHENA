"""Async httpx client bridging honeypot captures to ATHENA Gateway /v1/evaluate."""

from __future__ import annotations

import logging
import time
from typing import Any, Literal

import httpx
from pydantic import BaseModel

from honeypot.config import GatewayConfig
from honeypot.pipeline.sanitizer import sanitize_text

ChannelType = Literal["file", "web", "email"]

_SOURCE_TO_CHANNEL: dict[str, ChannelType] = {
    "ssh": "file",
    "shell": "file",
    "file": "file",
    "file_drop": "file",
    "http": "web",
    "web": "web",
    "smtp": "email",
    "email": "email",
}


class GatewayEvalResult(BaseModel):
    """Normalized evaluation result returned by /v1/evaluate (or offline fallback)."""

    channel: ChannelType
    risk: float | None = None
    blocked: bool = False
    status: Literal["ok", "blocked", "offline", "disabled", "error"] = "ok"
    http_status: int | None = None
    latency_ms: float | None = None
    error: str | None = None


def map_source_to_channel(source: str) -> ChannelType:
    """Map a protocol/source name to an ATHENA CNN channel ('file', 'web', 'email')."""
    return _SOURCE_TO_CHANNEL.get(source.strip().lower(), "file")


class GatewayClient:
    """Asynchronous client for POST {ATHENA_GATEWAY_URL}/v1/evaluate."""

    def __init__(
        self,
        config: GatewayConfig,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._log = logging.getLogger("athena_honeypot.gateway")

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            kwargs: dict[str, Any] = {
                "base_url": self.config.base_url.rstrip("/"),
                "timeout": httpx.Timeout(self.config.timeout_sec),
            }
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def aclose(self) -> None:
        """Close underlying httpx connection pool."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _max_len_for_channel(self, channel: ChannelType) -> int:
        if channel == "web":
            return self.config.channel_max_len.web
        if channel == "email":
            return self.config.channel_max_len.email
        return self.config.channel_max_len.file

    async def evaluate(self, source_or_channel: str, raw_text: str) -> GatewayEvalResult:
        """Send sanitized, channel-capped text to ATHENA gateway /v1/evaluate."""
        channel = map_source_to_channel(source_or_channel)
        if not self.config.enabled:
            return GatewayEvalResult(channel=channel, status="disabled")

        max_len = self._max_len_for_channel(channel)
        clean_text = sanitize_text(raw_text, max_chars=max_len)
        if not clean_text.strip():
            return GatewayEvalResult(channel=channel, risk=0.0, status="ok", latency_ms=0.0)

        client = self._get_client()
        started = time.monotonic()
        try:
            resp = await client.post(
                self.config.evaluate_path,
                json={"channel": channel, "content": clean_text, "text": clean_text},
            )
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        except (httpx.HTTPError, OSError) as exc:
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            self._log.debug("Gateway offline/unreachable (%s): %s", channel, exc)
            return GatewayEvalResult(
                channel=channel,
                status="offline",
                latency_ms=elapsed_ms,
                error=type(exc).__name__,
            )

        data: dict[str, Any] = {}
        try:
            parsed = resp.json()
            if isinstance(parsed, dict):
                data = parsed
        except ValueError:
            data = {}

        raw_risk = data.get("risk", data.get("risk_score", data.get("score")))
        risk_val: float | None = None
        if isinstance(raw_risk, (int, float)):
            risk_val = max(0.0, min(1.0, float(raw_risk)))

        gw_latency = data.get("latency_ms", elapsed_ms)
        latency_val = float(gw_latency) if isinstance(gw_latency, (int, float)) else elapsed_ms

        if resp.status_code == 403:
            return GatewayEvalResult(
                channel=channel,
                risk=risk_val if risk_val is not None else 1.0,
                blocked=True,
                status="blocked",
                http_status=403,
                latency_ms=latency_val,
            )

        if 200 <= resp.status_code < 300:
            blocked = bool(
                data.get("blocked", False)
                or (risk_val is not None and risk_val >= self.config.block_threshold)
            )
            return GatewayEvalResult(
                channel=channel,
                risk=risk_val,
                blocked=blocked,
                status="ok",
                http_status=resp.status_code,
                latency_ms=latency_val,
            )

        return GatewayEvalResult(
            channel=channel,
            risk=risk_val,
            status="error",
            http_status=resp.status_code,
            latency_ms=latency_val,
            error=f"HTTP {resp.status_code}",
        )
