"""Configuration models and YAML loader for athena_honeypot."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator


class PersonaConfig(BaseModel):
    """Decoy host persona settings."""

    hostname: str = "northstar-prod-01"
    domain: str = "northstar-internal.local"
    org_name: str = "Northstar Analytics"
    os_banner: str = "Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)"
    default_user: str = "deploy"
    default_home: str = "/home/deploy"


class SSHListenerConfig(BaseModel):
    """SSH/Telnet decoy listener configuration."""

    enabled: bool = True
    port: int = Field(default=2222, gt=1024, le=65535)
    banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"


class HTTPListenerConfig(BaseModel):
    """HTTP decoy listener configuration."""

    enabled: bool = True
    port: int = Field(default=8088, gt=1024, le=65535)
    server_header: str = "nginx/1.24.0 (Ubuntu)"


class SMTPListenerConfig(BaseModel):
    """SMTP decoy listener configuration."""

    enabled: bool = True
    port: int = Field(default=2525, gt=1024, le=65535)
    banner: str = "220 mail.northstar-internal.local ESMTP Postfix"


class FileDropListenerConfig(BaseModel):
    """File-drop decoy listener configuration."""

    enabled: bool = True
    port: int = Field(default=2121, gt=1024, le=65535)


class ListenersConfig(BaseModel):
    """All protocol decoy listener configs."""

    bind_host: str = "127.0.0.1"
    ssh: SSHListenerConfig = Field(default_factory=SSHListenerConfig)
    http: HTTPListenerConfig = Field(default_factory=HTTPListenerConfig)
    smtp: SMTPListenerConfig = Field(default_factory=SMTPListenerConfig)
    file_drop: FileDropListenerConfig = Field(default_factory=FileDropListenerConfig)

    @field_validator("bind_host")
    @classmethod
    def validate_bind_host(cls, value: str) -> str:
        """Ensure bind_host is a valid IP literal or localhost."""
        if value == "localhost":
            return "127.0.0.1"
        ipaddress.ip_address(value)
        return value


class CredentialPair(BaseModel):
    """Decoy credential accepted by the SSH/Telnet credential trap."""

    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=128)


class AuthConfig(BaseModel):
    """Credential trap state-machine configuration."""

    accept_on_attempt: int = Field(default=3, ge=1, le=20)
    max_auth_attempts: int = Field(default=6, ge=1, le=50)
    accepted_credentials: list[CredentialPair] = Field(
        default_factory=lambda: [
            CredentialPair(username="admin", password="admin"),
            CredentialPair(username="deploy", password="Northstar2026!"),
        ]
    )

    @field_validator("max_auth_attempts")
    @classmethod
    def validate_max_attempts(cls, value: int, info: Any) -> int:
        """Ensure max_auth_attempts >= accept_on_attempt."""
        accept_on = info.data.get("accept_on_attempt", 3)
        if value < accept_on:
            raise ValueError("max_auth_attempts must be >= accept_on_attempt")
        return value


class CanaryConfig(BaseModel):
    """Canary token templates embedded in decoy artifacts."""

    token_prefix: str = "ATHENA_CANARY_TOKEN_"
    decoy_api_key: str = "ATHENA_CANARY_TOKEN_ns_prod_9f8a7b6c"
    decoy_internal_url: str = (
        "http://127.0.0.1:8088/v1/internal/summarize?token=ATHENA_CANARY_TOKEN_url_42d1"
    )
    decoy_db_password: str = "ATHENA_CANARY_TOKEN_pg_77c3e9"
    decoy_debug_token: str = "ATHENA_CANARY_TOKEN_dbg_31e8a0"


class LimitsConfig(BaseModel):
    """Resource and rate limits to prevent exhaustion."""

    max_concurrent_sessions: int = Field(default=64, ge=1, le=4096)
    max_connections_per_ip_per_min: int = Field(default=30, ge=1, le=10000)
    max_session_duration_sec: float = Field(default=120.0, gt=0.5, le=3600.0)
    read_timeout_sec: float = Field(default=30.0, gt=0.5, le=600.0)
    max_payload_bytes: int = Field(default=65536, ge=256, le=1048576)
    max_line_bytes: int = Field(default=4096, ge=128, le=65536)
    max_log_preview_chars: int = Field(default=512, ge=32, le=8192)
    max_commands_per_session: int = Field(default=100, ge=1, le=2000)
    max_http_headers: int = Field(default=64, ge=4, le=256)


class StorageConfig(BaseModel):
    """Quarantine and audit log storage paths."""

    quarantine_dir: str = "quarantine"
    jsonl_log_path: str = "quarantine/events.jsonl"
    quarantine_file_mode: int = Field(default=0o600, ge=0o400, le=0o600)


class ChannelMaxLenConfig(BaseModel):
    """ATHENA 1D-CNN channel max_len settings."""

    file: int = Field(default=192, ge=16, le=4096)
    web: int = Field(default=128, ge=16, le=4096)
    email: int = Field(default=160, ge=16, le=4096)


class GatewayConfig(BaseModel):
    """ATHENA FastAPI gateway client settings."""

    enabled: bool = True
    base_url: str = "http://127.0.0.1:8000"
    evaluate_path: str = "/v1/evaluate"
    timeout_sec: float = Field(default=2.5, gt=0.1, le=30.0)
    block_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    channel_max_len: ChannelMaxLenConfig = Field(default_factory=ChannelMaxLenConfig)


class BackendConfig(BaseModel):
    """ATHENA Django backend telemetry sink settings."""

    enabled: bool = True
    base_url: str = "http://127.0.0.1:8001"
    events_path: str = "/api/honeypot/events/"
    timeout_sec: float = Field(default=3.0, gt=0.1, le=30.0)
    max_retries: int = Field(default=2, ge=0, le=10)
    backoff_base_sec: float = Field(default=0.25, ge=0.05, le=10.0)
    queue_maxsize: int = Field(default=512, ge=16, le=10000)


class HoneypotConfig(BaseModel):
    """Root configuration model for athena_honeypot."""

    ATHENA_GATEWAY_URL: str = "http://127.0.0.1:8000"
    ATHENA_BACKEND_URL: str = "http://127.0.0.1:8001"
    persona: PersonaConfig = Field(default_factory=PersonaConfig)
    listeners: ListenersConfig = Field(default_factory=ListenersConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    canary: CanaryConfig = Field(default_factory=CanaryConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    gateway: GatewayConfig = Field(default_factory=GatewayConfig)
    backend: BackendConfig = Field(default_factory=BackendConfig)
    base_dir: Path = Field(default_factory=lambda: Path(__file__).resolve().parent)

    def resolve_path(self, raw_path: str) -> Path:
        """Resolve a storage path relative to base_dir unless already absolute."""
        candidate = Path(raw_path)
        if candidate.is_absolute():
            return candidate
        return (self.base_dir / candidate).resolve()


def _strip_yaml_comment(line: str) -> str:
    """Strip unquoted YAML comments from a line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_yaml_scalar(raw: str) -> Any:
    """Parse a scalar YAML value into Python types."""
    val = raw.strip()
    if val in ("", "null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        inner = val[1:-1]
        if val.startswith('"'):
            inner = (
                inner.replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
            )
        return inner
    if val.startswith("[") and val.endswith("]"):
        inside = val[1:-1].strip()
        if not inside:
            return []
        return [_parse_yaml_scalar(part) for part in inside.split(",")]
    try:
        if val.startswith("0o"):
            return int(val, 8)
        if val.startswith("0x"):
            return int(val, 16)
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _split_key_value(text: str) -> tuple[str, str]:
    """Split a YAML 'key: value' line without breaking colons inside quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1 :].strip()
    raise ValueError(f"Invalid YAML mapping line: {text!r}")


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Pure-Python subset YAML parser used when PyYAML is not installed."""
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    if not tokens:
        return {}

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if tokens[index][1].startswith("- "):
            items: list[Any] = []
            while index < len(tokens):
                indent, content = tokens[index]
                if indent < expected_indent or not content.startswith("- "):
                    break
                if indent > expected_indent:
                    break
                rest = content[2:].strip()
                if not rest:
                    child, index = parse_block(index + 1, indent + 2)
                    items.append(child)
                elif ":" in rest and not rest.startswith(('"', "'")):
                    key, val_str = _split_key_value(rest)
                    item_dict: dict[str, Any] = {
                        key: _parse_yaml_scalar(val_str) if val_str else None
                    }
                    index += 1
                    if index < len(tokens) and tokens[index][0] > indent:
                        extra, index = parse_block(index, tokens[index][0])
                        if isinstance(extra, dict):
                            item_dict.update(extra)
                    items.append(item_dict)
                else:
                    items.append(_parse_yaml_scalar(rest))
                    index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < expected_indent or content.startswith("- "):
                break
            if indent > expected_indent:
                break
            key, val_str = _split_key_value(content)
            key = str(_parse_yaml_scalar(key)) if key.startswith(('"', "'")) else key
            if val_str:
                mapping[key] = _parse_yaml_scalar(val_str)
                index += 1
            else:
                if index + 1 < len(tokens) and tokens[index + 1][0] > indent:
                    child, index = parse_block(index + 1, tokens[index + 1][0])
                    mapping[key] = child
                else:
                    mapping[key] = {}
                    index += 1
        return mapping, index

    parsed, _ = parse_block(0, tokens[0][0])
    if not isinstance(parsed, dict):
        raise ValueError("Top-level config.yaml must be a mapping")
    return parsed


def load_yaml_file(path: Path) -> dict[str, Any]:
    """Load YAML via PyYAML if installed, otherwise use the built-in YAML subset parser."""
    raw = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]

        data = yaml.safe_load(raw) or {}
    except ImportError:
        data = _parse_simple_yaml(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected mapping in {path}, got {type(data).__name__}")
    return data


def load_config(config_path: str | Path | None = None) -> HoneypotConfig:
    """Load and validate HoneypotConfig from YAML and optional env overrides."""
    default_path = Path(__file__).resolve().parent / "config.yaml"
    resolved = Path(config_path).resolve() if config_path else default_path
    data = load_yaml_file(resolved) if resolved.exists() else {}

    bind_override = os.environ.get("ATHENA_HONEYPOT_BIND_HOST")
    if bind_override:
        data.setdefault("listeners", {})["bind_host"] = bind_override

    gw_url = os.environ.get("ATHENA_GATEWAY_URL") or data.get("ATHENA_GATEWAY_URL")
    if gw_url:
        data["ATHENA_GATEWAY_URL"] = gw_url
        data.setdefault("gateway", {}).setdefault("base_url", gw_url)

    be_url = os.environ.get("ATHENA_BACKEND_URL") or data.get("ATHENA_BACKEND_URL")
    if be_url:
        data["ATHENA_BACKEND_URL"] = be_url
        data.setdefault("backend", {}).setdefault("base_url", be_url)

    data["base_dir"] = resolved.parent
    return HoneypotConfig.model_validate(data)
