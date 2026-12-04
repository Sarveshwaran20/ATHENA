"""Unit tests for canary tokens, gateway client, dataset exporter, and TCP file drop."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from honeypot.config import CanaryConfig, GatewayConfig, load_config
from honeypot.emulation.canary_tokens import CanaryTokenRegistry
from honeypot.main import HoneypotOrchestrator
from honeypot.pipeline.dataset_exporter import export_dataset
from honeypot.pipeline.gateway_client import GatewayClient, map_source_to_channel


def test_canary_token_generation_and_detection() -> None:
    reg = CanaryTokenRegistry(CanaryConfig())
    tok = reg.issue_token("http_debug", "test")
    assert tok.startswith("ATHENA_CANARY_TOKEN_")
    hits = reg.detect(f"Authorization: Bearer {tok} and {reg.config.decoy_api_key}")
    assert len(hits) == 2
    assert all(h.exact_match for h in hits)
    assert reg.stats()[tok] == 1


def test_gateway_client_channels_and_status_codes() -> None:
    assert map_source_to_channel("ssh") == "file"
    assert map_source_to_channel("file_drop") == "file"
    assert map_source_to_channel("http") == "web"
    assert map_source_to_channel("smtp") == "email"

    captured_lengths: dict[str, int] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        captured_lengths[payload["channel"]] = len(payload["text"])
        if "blocked" in payload["text"]:
            return httpx.Response(403, json={"risk": 0.99, "latency_ms": 1.2})
        return httpx.Response(200, json={"risk": 0.42, "latency_ms": 0.9})

    async def _run() -> None:
        client = GatewayClient(
            GatewayConfig(enabled=True),
            transport=httpx.MockTransport(handler),
        )
        try:
            r_web = await client.evaluate("http", "A" * 300)
            assert r_web.status == "ok"
            assert r_web.risk == 0.42
            assert captured_lengths["web"] == 128

            r_email = await client.evaluate("smtp", "B" * 300)
            assert captured_lengths["email"] == 160
            assert r_email.blocked is False

            r_block = await client.evaluate("ssh", "blocked payload")
            assert r_block.status == "blocked"
            assert r_block.blocked is True
            assert r_block.risk == 0.99
        finally:
            await client.aclose()

    asyncio.run(_run())


def test_dataset_exporter_rules_dedup_and_replay_blend(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    out_dir = tmp_path / "exports"
    replay_path = tmp_path / "replay.jsonl"

    rows = [
        # High risk -> label=1
        {
            "event_type": "http_request",
            "channel": "web",
            "payload_preview": "GET /admin?q=" + ("x" * 200),
            "sha256": "a" * 64,
            "gateway_risk": 0.91,
            "canary_triggered": False,
            "mitre_id": "T1190",
        },
        # Duplicate sha256 -> deduplicated
        {
            "event_type": "http_request",
            "channel": "web",
            "payload_preview": "GET /admin?q=dup",
            "sha256": "a" * 64,
            "gateway_risk": 0.91,
            "canary_triggered": False,
            "mitre_id": "T1190",
        },
        # Canary trigger -> label=1 regardless of low risk
        {
            "event_type": "command_exec",
            "channel": "file",
            "payload_preview": "curl ATHENA_CANARY_TOKEN_ns_prod_9f8a7b6c",
            "sha256": "b" * 64,
            "gateway_risk": 0.10,
            "canary_triggered": True,
            "mitre_id": "T1552.001",
        },
        # Mid risk [0.35, 0.85) -> unlabeled autoencoder text
        {
            "event_type": "email_capture",
            "channel": "email",
            "payload_preview": "Subject: Invoice check " + ("z" * 220),
            "sha256": "c" * 64,
            "gateway_risk": 0.55,
            "canary_triggered": False,
            "mitre_id": "T1566",
        },
        # Low risk without exploit or canary -> discarded
        {
            "event_type": "http_request",
            "channel": "web",
            "payload_preview": "GET /",
            "sha256": "d" * 64,
            "gateway_risk": 0.05,
            "canary_triggered": False,
        },
    ]
    events_path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    replay_rows = [
        {"channel": "web", "text": f"GET /health?i={i}", "label": 0, "sha256": f"{i:064x}"}
        for i in range(1, 12)
    ] + [
        {"channel": "web", "text": f"GET /?q=' union select {i}", "label": 1, "sha256": f"{100+i:064x}"}
        for i in range(1, 12)
    ]
    replay_path.write_text("".join(json.dumps(r) + "\n" for r in replay_rows), encoding="utf-8")

    report = export_dataset(
        events_path=events_path,
        out_dir=out_dir,
        min_risk=0.85,
        ae_min_risk=0.35,
        val_ratio=0.0,
        replay_buffer_path=replay_path,
        replay_new_ratio=0.20,
    )
    assert report.events_read == 5
    assert report.deduplicated_skipped == 1
    assert report.discarded_low_risk == 1
    assert report.labeled_count == 2
    assert report.unlabeled_ae_count == 1
    assert report.replay_blended_count >= 1

    train_lines = [
        json.loads(line)
        for line in Path(report.train_path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for item in train_lines:
        if item["channel"] == "web":
            assert len(item["text"]) <= 128

    ae_lines = [
        json.loads(line)
        for line in Path(report.autoencoder_path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(ae_lines) == 1
    assert len(ae_lines[0]["text"]) <= 160
    assert "label" not in ae_lines[0]


def test_raw_tcp_file_drop_quarantines_safely(tmp_path: Path) -> None:
    cfg = load_config()
    cfg.listeners.bind_host = "127.0.0.1"
    cfg.listeners.ssh.enabled = False
    cfg.listeners.http.enabled = False
    cfg.listeners.smtp.enabled = False
    cfg.listeners.file_drop.enabled = True
    cfg.listeners.file_drop.port = 21219
    cfg.gateway.enabled = False
    cfg.backend.enabled = False
    cfg.storage.quarantine_dir = str(tmp_path / "quarantine")
    cfg.storage.jsonl_log_path = str(tmp_path / "quarantine" / "events.jsonl")

    async def _run() -> None:
        orch = HoneypotOrchestrator(cfg)
        await orch.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", 21219)
            w.write(b"#!/bin/bash\nid\nwhoami\n")
            await w.drain()
            w.write_eof()
            ack = (await asyncio.wait_for(r.read(), timeout=2.0)).decode()
            assert ack.startswith("STORED ")
            w.close()
            await w.wait_closed()
        finally:
            await orch.stop()

    asyncio.run(_run())
    blobs = list((tmp_path / "quarantine").glob("*.json"))
    assert len(blobs) == 1
