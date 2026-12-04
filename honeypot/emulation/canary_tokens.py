"""Canary token generator, registry, and attacker-traffic detector."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

from honeypot.config import CanaryConfig


@dataclass(frozen=True)
class CanaryMatch:
    """Represents a detected canary token in attacker traffic."""

    token: str
    context: str
    exact_match: bool


class CanaryTokenRegistry:
    """Tracks embedded ATHENA_CANARY_TOKEN_* strings and detects reuse."""

    def __init__(self, config: CanaryConfig | None = None) -> None:
        self.config = config or CanaryConfig()
        self._prefix = self.config.token_prefix
        self._pattern = re.compile(
            re.escape(self._prefix) + r"[A-Za-z0-9_-]{4,64}"
        )
        self._tokens: dict[str, str] = {}
        self._hit_counts: dict[str, int] = {}

        # Seed static persona canary tokens from config
        self.register(self.config.decoy_api_key, "northstar_api_key")
        self.register(self.config.decoy_db_password, "northstar_db_password")
        self.register(self.config.decoy_debug_token, "northstar_debug_token")
        for match in self._pattern.findall(self.config.decoy_internal_url):
            self.register(match, "northstar_internal_url")

    def register(self, token: str, context: str) -> str:
        """Register an existing canary token under a named context."""
        self._tokens[token] = context
        self._hit_counts.setdefault(token, 0)
        return token

    def issue_token(self, context: str, tag: str = "") -> str:
        """Generate and register a fresh unique canary token."""
        suffix = f"{tag}_{secrets.token_hex(5)}" if tag else secrets.token_hex(6)
        token = f"{self._prefix}{suffix}"
        return self.register(token, context)

    def detect(self, text: str) -> list[CanaryMatch]:
        """Scan attacker-supplied text for any registered or prefix-matched canary tokens."""
        if not text or self._prefix not in text:
            return []

        matches: list[CanaryMatch] = []
        seen: set[str] = set()

        for token, context in self._tokens.items():
            if token in text:
                seen.add(token)
                self._hit_counts[token] = self._hit_counts.get(token, 0) + 1
                matches.append(
                    CanaryMatch(token=token, context=context, exact_match=True)
                )

        for found in self._pattern.findall(text):
            if found not in seen:
                seen.add(found)
                self._hit_counts[found] = self._hit_counts.get(found, 0) + 1
                matches.append(
                    CanaryMatch(token=found, context="prefix_match", exact_match=False)
                )

        return matches

    def stats(self) -> dict[str, int]:
        """Return per-token trigger counts."""
        return dict(self._hit_counts)
