"""Asyncio orchestrator for athena_honeypot with graceful SIGINT/SIGTERM shutdown."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys
from pathlib import Path
from typing import Protocol

if __package__ in (None, ""):
    _parent = str(Path(__file__).resolve().parent.parent)
    if _parent not in sys.path:
        sys.path.insert(0, _parent)

import httpx

from honeypot.config import HoneypotConfig, load_config
from honeypot.emulation.canary_tokens import CanaryTokenRegistry
from honeypot.listeners.file_drop_decoy import FileDropDecoyServer
from honeypot.listeners.http_decoy import HTTPDecoyServer
from honeypot.listeners.rate_limiter import RateLimiter
from honeypot.listeners.smtp_decoy import SMTPDecoyServer
from honeypot.listeners.ssh_decoy import SSHDecoyServer
from honeypot.pipeline.gateway_client import GatewayClient
from honeypot.pipeline.sanitizer import QuarantineWriter
from honeypot.pipeline.telemetry import TelemetryLogger


class DecoyServer(Protocol):
    """Protocol implemented by all asyncio decoy listeners."""

    @property
    def bound_port(self) -> int | None: ...

    async def start(self) -> None: ...

    async def stop(self) -> None: ...


class HoneypotOrchestrator:
    """Manages lifecycle of all enabled protocol decoys and telemetry workers."""

    def __init__(
        self,
        config: HoneypotConfig,
        gateway_transport: httpx.AsyncBaseTransport | None = None,
        backend_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.rate_limiter = RateLimiter(config.limits)
        self.quarantine = QuarantineWriter(
            quarantine_dir=config.resolve_path(config.storage.quarantine_dir),
            max_payload_bytes=config.limits.max_payload_bytes,
            file_mode=config.storage.quarantine_file_mode,
        )
        self.canary_registry = CanaryTokenRegistry(config.canary)
        self.gateway_client = GatewayClient(
            config.gateway, transport=gateway_transport
        )
        self.telemetry = TelemetryLogger(
            jsonl_path=config.resolve_path(config.storage.jsonl_log_path),
            max_preview_chars=config.limits.max_log_preview_chars,
            backend_config=config.backend,
            backend_transport=backend_transport,
        )
        self.servers: list[DecoyServer] = []
        self.servers_by_name: dict[str, DecoyServer] = {}
        self._stop_event = asyncio.Event()
        self._log = logging.getLogger("athena_honeypot.main")

    async def start(self) -> None:
        """Start background telemetry worker and all enabled decoy listeners."""
        self.quarantine.ensure_dir()
        await self.telemetry.start_worker()

        if self.config.listeners.ssh.enabled:
            ssh = SSHDecoyServer(
                self.config,
                self.telemetry,
                self.quarantine,
                self.rate_limiter,
                gateway_client=self.gateway_client,
                canary_registry=self.canary_registry,
            )
            await ssh.start()
            self.servers.append(ssh)
            self.servers_by_name["ssh"] = ssh

        if self.config.listeners.http.enabled:
            http = HTTPDecoyServer(
                self.config,
                self.telemetry,
                self.quarantine,
                self.rate_limiter,
                gateway_client=self.gateway_client,
                canary_registry=self.canary_registry,
            )
            await http.start()
            self.servers.append(http)
            self.servers_by_name["http"] = http

        if self.config.listeners.smtp.enabled:
            smtp = SMTPDecoyServer(
                self.config,
                self.telemetry,
                self.quarantine,
                self.rate_limiter,
                gateway_client=self.gateway_client,
                canary_registry=self.canary_registry,
            )
            await smtp.start()
            self.servers.append(smtp)
            self.servers_by_name["smtp"] = smtp

        if self.config.listeners.file_drop.enabled:
            file_drop = FileDropDecoyServer(
                self.config,
                self.telemetry,
                self.quarantine,
                self.rate_limiter,
                gateway_client=self.gateway_client,
                canary_registry=self.canary_registry,
            )
            await file_drop.start()
            self.servers.append(file_drop)
            self.servers_by_name["file_drop"] = file_drop

        self._log.info(
            "athena_honeypot started (%d active listener(s): %s)",
            len(self.servers),
            ", ".join(self.servers_by_name.keys()),
        )

    async def stop(self) -> None:
        """Stop all decoy listeners, flush telemetry worker, and close HTTP pools."""
        self._log.info("Shutting down athena_honeypot listeners...")
        for server in reversed(self.servers):
            await server.stop()
        self.servers.clear()
        self.servers_by_name.clear()
        await self.telemetry.stop_worker()
        await self.gateway_client.aclose()
        self._log.info("athena_honeypot stopped cleanly.")

    def request_shutdown(self) -> None:
        """Signal the orchestrator run loop to exit."""
        self._stop_event.set()

    async def run_until_stopped(self) -> None:
        """Start listeners and block until shutdown is requested."""
        await self.start()
        try:
            await self._stop_event.wait()
        finally:
            await self.stop()


def configure_logging(level: str = "INFO") -> None:
    """Configure structured logging for stdout."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


async def async_main(config_path: Path | None = None) -> None:
    """Load config, install SIGINT/SIGTERM handlers, and run the honeypot."""
    config = load_config(config_path)
    orchestrator = HoneypotOrchestrator(config)
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, orchestrator.request_shutdown)
        except NotImplementedError:
            pass

    await orchestrator.run_until_stopped()


def main() -> None:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="ATHENA Honeypot (Northstar decoy)")
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to config.yaml (defaults to honeypot/config.yaml)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        help="Logging level (DEBUG, INFO, WARNING, ERROR)",
    )
    args = parser.parse_args()
    configure_logging(args.log_level)
    try:
        asyncio.run(async_main(args.config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
