"""Unit tests for config.yaml loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from honeypot.config import (
    HoneypotConfig,
    SSHListenerConfig,
    load_config,
)


def test_load_default_config_yaml() -> None:
    cfg = load_config()
    assert cfg.persona.hostname == "northstar-prod-01"
    assert cfg.listeners.bind_host == "127.0.0.1"
    assert cfg.listeners.ssh.port == 2222
    assert cfg.listeners.ssh.banner == "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    assert cfg.listeners.http.port == 8088
    assert cfg.listeners.smtp.port == 2525
    assert cfg.listeners.file_drop.port == 2121
    assert cfg.auth.accept_on_attempt == 3
    assert cfg.auth.max_auth_attempts == 6
    pairs = {(c.username, c.password) for c in cfg.auth.accepted_credentials}
    assert ("admin", "admin") in pairs
    assert ("deploy", "Northstar2026!") in pairs
    assert cfg.storage.quarantine_file_mode == 0o600


def test_privileged_port_rejected() -> None:
    with pytest.raises(ValidationError):
        SSHListenerConfig(port=22)


def test_custom_yaml_override(tmp_path: Path) -> None:
    custom = tmp_path / "custom.yaml"
    custom.write_text(
        "listeners:\n  bind_host: localhost\n  ssh:\n    port: 2229\nlimits:\n  max_payload_bytes: 2048\n",
        encoding="utf-8",
    )
    cfg = load_config(custom)
    assert isinstance(cfg, HoneypotConfig)
    assert cfg.listeners.bind_host == "127.0.0.1"
    assert cfg.listeners.ssh.port == 2229
    assert cfg.limits.max_payload_bytes == 2048
