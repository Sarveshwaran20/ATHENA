"""Verified upstream node pool, round-robin / least-latency routing,
and anti-middleman / HMAC request signing for athena_broker.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlparse


class RouterPoolError(Exception):
    """Base error for upstream pool routing."""


class NonAllowlistedNodeError(RouterPoolError):
    """Raised when a client attempts to inject or select an untrusted/non-allowlisted node or URL."""


class NoHealthyNodesError(RouterPoolError):
    """Raised when no allowlisted upstream nodes are available."""


def normalize_trusted_url(raw_url: str) -> str:
    """Validate and normalize a server-configured upstream URL."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported upstream scheme in {raw_url!r}; must be http or https")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid upstream host in {raw_url!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"Embedded credentials not allowed in upstream URL {raw_url!r}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"Query/fragment not allowed in base upstream URL {raw_url!r}")
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def sign_broker_request(shared_secret: str, timestamp: str, request_id: str) -> str:
    """Compute X-Athena-Broker-Sig HMAC-SHA256 over '<timestamp>:<request_id>'."""
    message = f"{timestamp}:{request_id}".encode("utf-8")
    return hmac.new(shared_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_broker_signature(
    shared_secret: str,
    timestamp: str,
    request_id: str,
    provided_signature: str,
    max_skew_seconds: int = 300,
) -> bool:
    """Helper for downstream services/tests to verify X-Athena-Broker-Sig."""
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - ts) > max_skew_seconds:
        return False
    expected = sign_broker_request(shared_secret, timestamp, request_id)
    return hmac.compare_digest(expected, provided_signature or "")


@dataclass
class UpstreamNode:
    node_id: str
    url: str
    weight: int = 1
    healthy: bool = True
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
    ewma_latency_ms: float | None = None
    request_count: int = 0
    last_error: str | None = None
    last_checked_at: float = field(default_factory=time.time)

    def to_status_dict(self) -> dict[str, object]:
        return {
            "node_id": self.node_id,
            "url": self.url,
            "healthy": self.healthy,
            "consecutive_failures": self.consecutive_failures,
            "ewma_latency_ms": round(self.ewma_latency_ms, 2) if self.ewma_latency_ms is not None else None,
            "request_count": self.request_count,
            "last_error": self.last_error,
        }


class VerifiedRouterPool:
    """Manages a strict server-side allowlist of trusted athena_gateway nodes."""

    def __init__(
        self,
        nodes: list[dict[str, object]],
        shared_secret: str,
        strategy: Literal["round_robin", "least_latency"] = "round_robin",
        unhealthy_cooldown_seconds: int = 30,
        max_consecutive_failures: int = 2,
    ) -> None:
        if not shared_secret or len(shared_secret) < 16:
            raise ValueError("shared_secret must be at least 16 characters")
        if strategy not in {"round_robin", "least_latency"}:
            raise ValueError(f"Unsupported routing strategy: {strategy}")

        self.shared_secret = shared_secret
        self.strategy: Literal["round_robin", "least_latency"] = strategy
        self.unhealthy_cooldown_seconds = unhealthy_cooldown_seconds
        self.max_consecutive_failures = max_consecutive_failures
        self._lock = threading.Lock()
        self._rr_cursor = 0

        self._nodes: list[UpstreamNode] = []
        self._by_id: dict[str, UpstreamNode] = {}
        self._allowed_urls: set[str] = set()

        for idx, item in enumerate(nodes):
            raw_url = str(item.get("url", "")).strip()
            if not raw_url:
                continue
            norm_url = normalize_trusted_url(raw_url)
            node_id = str(item.get("id") or f"gateway-{idx + 1}").strip()
            weight = max(1, int(item.get("weight", 1)))
            if node_id in self._by_id:
                raise ValueError(f"Duplicate gateway node id: {node_id}")
            node = UpstreamNode(node_id=node_id, url=norm_url, weight=weight)
            self._nodes.append(node)
            self._by_id[node_id] = node
            self._allowed_urls.add(norm_url)

        if not self._nodes:
            raise ValueError("At least one trusted gateway node must be configured in allowlist")

    @property
    def allowed_urls(self) -> frozenset[str]:
        return frozenset(self._allowed_urls)

    @property
    def allowed_node_ids(self) -> frozenset[str]:
        return frozenset(self._by_id.keys())

    def validate_requested_node(self, requested_node: str | None) -> UpstreamNode | None:
        """Strictly reject any client-supplied node or URL not in the server-side allowlist."""
        if requested_node is None or requested_node == "":
            return None
        candidate = requested_node.strip()
        if candidate in self._by_id:
            return self._by_id[candidate]
        raise NonAllowlistedNodeError(
            f"Requested target node {candidate!r} is not in the server-side allowlist"
        )

    def assert_allowlisted_url(self, url: str) -> None:
        """Defense-in-depth check before dispatching any upstream HTTP call."""
        norm = normalize_trusted_url(url)
        if norm not in self._allowed_urls:
            raise NonAllowlistedNodeError(f"Upstream URL {url!r} is outside the trusted allowlist")

    def _eligible_nodes(self, now_mono: float) -> list[UpstreamNode]:
        eligible: list[UpstreamNode] = []
        for node in self._nodes:
            if node.healthy:
                eligible.append(node)
            elif now_mono >= node.cooldown_until:
                # Half-open recovery probe after cooldown expires
                eligible.append(node)
        return eligible

    def select_node(self, requested_node: str | None = None) -> UpstreamNode:
        """Select a verified healthy node using round_robin or least_latency."""
        with self._lock:
            explicit = self.validate_requested_node(requested_node)
            now_mono = time.monotonic()
            if explicit is not None:
                if not explicit.healthy and now_mono < explicit.cooldown_until:
                    raise NoHealthyNodesError(f"Allowlisted node {explicit.node_id} is temporarily unhealthy")
                explicit.request_count += 1
                return explicit

            candidates = self._eligible_nodes(now_mono)
            if not candidates:
                # Fall back to least-recently-failed allowlisted node so single-node recovery still works
                candidates = list(self._nodes)

            if self.strategy == "least_latency":
                chosen = min(
                    candidates,
                    key=lambda n: (
                        0.0 if n.ewma_latency_ms is None else n.ewma_latency_ms,
                        n.request_count,
                    ),
                )
            else:
                idx = self._rr_cursor % len(candidates)
                chosen = candidates[idx]
                self._rr_cursor = (self._rr_cursor + 1) % max(1, len(candidates))

            chosen.request_count += 1
            return chosen

    def record_success(self, node_id: str, latency_ms: float) -> None:
        """Mark node healthy and update EWMA latency."""
        with self._lock:
            node = self._by_id.get(node_id)
            if node is None:
                return
            node.healthy = True
            node.consecutive_failures = 0
            node.cooldown_until = 0.0
            node.last_error = None
            node.last_checked_at = time.time()
            if node.ewma_latency_ms is None:
                node.ewma_latency_ms = latency_ms
            else:
                node.ewma_latency_ms = (0.3 * latency_ms) + (0.7 * node.ewma_latency_ms)

    def record_failure(self, node_id: str, error: str) -> None:
        """Record an upstream failure and open circuit breaker when threshold is reached."""
        with self._lock:
            node = self._by_id.get(node_id)
            if node is None:
                return
            node.consecutive_failures += 1
            node.last_error = error
            node.last_checked_at = time.time()
            if node.consecutive_failures >= self.max_consecutive_failures:
                node.healthy = False
                node.cooldown_until = time.monotonic() + self.unhealthy_cooldown_seconds

    def build_signed_headers(
        self,
        node: UpstreamNode,
        request_id: str | None = None,
        user_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, str]:
        """Construct internal HMAC-signed headers proving request origin is athena_broker."""
        req_id = request_id or f"req_{secrets.token_hex(12)}"
        ts = str(int(time.time()))
        sig = sign_broker_request(self.shared_secret, ts, req_id)
        headers = {
            "X-Athena-Broker-Sig": sig,
            "X-Athena-Broker-Timestamp": ts,
            "X-Athena-Request-Id": req_id,
            "X-Athena-Node-Id": node.node_id,
        }
        if user_id:
            headers["X-Athena-User-Id"] = user_id
        if session_id:
            headers["X-Athena-Session-Id"] = session_id
        return headers

    def status_snapshot(self) -> list[dict[str, object]]:
        with self._lock:
            return [node.to_status_dict() for node in self._nodes]
