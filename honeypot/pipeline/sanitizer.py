"""Input sanitization, regex IOC extraction, and inert 0600 quarantine storage."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

# CSI / OSC / C1 / 2-byte ESC ANSI escape sequences
_ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
# Control characters except tab (\x09), LF (\x0a), CR (\x0d)
_CONTROL_NOISE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Single-line log injection control chars (includes \r, \n, \t)
_LOG_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

# Regex-only IOC extractors (never resolve DNS or fetch URLs)
_URL_RE = re.compile(
    r"\bhttps?://[A-Za-z0-9.\-:\[\]]+(?:/[^\s\"'<>`]*)?",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b",
    re.IGNORECASE,
)

# Common non-IOC file extensions/false positives when scanning shell text for domains
_NON_DOMAIN_TLDS = frozenset(
    {"sh", "txt", "log", "env", "py", "js", "php", "json", "yaml", "yml", "conf", "cfg"}
)


class IOCReport(BaseModel):
    """Regex-extracted indicators of compromise."""

    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    ipv4s: list[str] = Field(default_factory=list)


def strip_telnet_iac(data: bytes) -> bytes:
    """Remove Telnet IAC (0xFF) negotiation sequences from raw bytes."""
    if b"\xff" not in data:
        return data
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        if data[i] == 0xFF:
            if i + 1 < n and data[i + 1] in (0xFB, 0xFC, 0xFD, 0xFE):
                i += 3
                continue
            if i + 1 < n and data[i + 1] == 0xFA:
                # Skip subnegotiation until IAC SE (0xFF 0xF0)
                end = data.find(b"\xff\xf0", i + 2)
                i = end + 2 if end != -1 else n
                continue
            i += 2
            continue
        out.append(data[i])
        i += 1
    return bytes(out)


def decode_safe(raw: bytes | str, max_bytes: int | None = None) -> str:
    """Decode attacker bytes safely with replacement, stripping Telnet IAC."""
    if isinstance(raw, str):
        return raw[:max_bytes] if max_bytes is not None else raw
    cleaned = strip_telnet_iac(raw[:max_bytes] if max_bytes is not None else raw)
    return cleaned.decode("utf-8", errors="replace")


def sanitize_text(raw: bytes | str, max_chars: int = 4096) -> str:
    """Strip ANSI escape sequences and binary control noise from attacker text."""
    text = decode_safe(raw)
    text = _ANSI_RE.sub("", text)
    text = _CONTROL_NOISE_RE.sub("", text)
    if len(text) > max_chars:
        return text[:max_chars]
    return text


def sanitize_for_log(raw: bytes | str, max_chars: int = 512) -> str:
    """Produce a single-line log-safe string preventing CR/LF/ANSI log injection."""
    text = sanitize_text(raw, max_chars=max_chars * 2)
    text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    text = _LOG_CONTROL_RE.sub("?", text)
    if len(text) > max_chars:
        return text[: max_chars - 3] + "..."
    return text


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Compute SHA-256 hex digest of UTF-8 text."""
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def extract_iocs(text: str, max_items: int = 32) -> IOCReport:
    """Extract URLs, domains, and IPv4s purely via regex (no network lookups)."""
    cleaned = sanitize_text(text, max_chars=65536)

    urls: list[str] = []
    seen_urls: set[str] = set()
    for match in _URL_RE.findall(cleaned):
        u = match.rstrip(".,;)")
        if u not in seen_urls:
            seen_urls.add(u)
            urls.append(u)
            if len(urls) >= max_items:
                break

    ipv4s: list[str] = []
    seen_ips: set[str] = set()
    for match in _IPV4_RE.findall(cleaned):
        try:
            ipaddress.IPv4Address(match)
        except ValueError:
            continue
        if match not in seen_ips:
            seen_ips.add(match)
            ipv4s.append(match)
            if len(ipv4s) >= max_items:
                break

    domains: list[str] = []
    seen_domains: set[str] = set()
    for match in _DOMAIN_RE.findall(cleaned):
        dom = match.lower()
        tld = dom.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_TLDS:
            continue
        if dom not in seen_domains and dom not in seen_ips:
            seen_domains.add(dom)
            domains.append(dom)
            if len(domains) >= max_items:
                break

    return IOCReport(urls=urls, domains=domains, ipv4s=ipv4s)


class QuarantineWriter:
    """Stores captured attacker payloads as inert JSON/base64 blobs with 0600 permissions."""

    def __init__(
        self,
        quarantine_dir: Path,
        max_payload_bytes: int = 65536,
        file_mode: int = 0o600,
    ) -> None:
        self.quarantine_dir = quarantine_dir
        self.max_payload_bytes = max_payload_bytes
        self.file_mode = file_mode & 0o600

    def ensure_dir(self) -> None:
        """Create quarantine directory with owner-only permissions (0700)."""
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.quarantine_dir, 0o700)

    def save_blob(
        self,
        *,
        raw_bytes: bytes,
        session_id: str,
        source_ip: str,
        protocol: str,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[Path, str]:
        """Write an inert JSON+base64 quarantine file with 0600 permissions.

        Returns (file_path, sha256_hex).
        """
        self.ensure_dir()
        truncated = len(raw_bytes) > self.max_payload_bytes
        capped = raw_bytes[: self.max_payload_bytes]
        digest = sha256_bytes(capped)
        safe_proto = re.sub(r"[^a-z0-9_-]", "", protocol.lower()) or "unknown"
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        uid = uuid.uuid4().hex[:8]
        filename = f"{ts}_{safe_proto}_{digest[:12]}_{uid}.json"
        dest = self.quarantine_dir / filename

        preview = sanitize_for_log(capped, max_chars=512)
        iocs = extract_iocs(sanitize_text(capped, max_chars=self.max_payload_bytes))

        envelope = {
            "inert": True,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "session_id": sanitize_for_log(session_id, 64),
            "source_ip": sanitize_for_log(source_ip, 64),
            "protocol": safe_proto,
            "sha256": digest,
            "original_size_bytes": len(raw_bytes),
            "stored_size_bytes": len(capped),
            "truncated": truncated,
            "preview": preview,
            "iocs": iocs.model_dump(),
            "metadata": metadata or {},
            "payload_b64": base64.b64encode(capped).decode("ascii"),
        }
        serialized = json.dumps(envelope, indent=2, ensure_ascii=True).encode("utf-8")

        fd = os.open(
            dest,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            self.file_mode,
        )
        try:
            os.write(fd, serialized)
        finally:
            os.close(fd)
        os.chmod(dest, self.file_mode)
        return dest, digest
