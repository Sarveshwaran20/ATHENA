from __future__ import annotations

from typing import Protocol, runtime_checkable

from .schemas import (
    AIDetectorInput,
    AIDetectorOutput,
    HoneypotInput,
    HoneypotOutput,
    LLMGuardInput,
    LLMGuardOutput,
)


@runtime_checkable
class AIDetectorProtocol(Protocol):
    """Interface that external AI detector models must implement."""

    def analyze(self, payload: AIDetectorInput) -> AIDetectorOutput | dict:
        ...


@runtime_checkable
class LLMGuardProtocol(Protocol):
    """Interface that external LLM action-guard models must implement."""

    def evaluate_action(self, payload: LLMGuardInput) -> LLMGuardOutput | dict:
        ...


@runtime_checkable
class HoneypotProtocol(Protocol):
    """Interface that external defensive honeypot models must implement."""

    def generate_decoy(self, payload: HoneypotInput) -> HoneypotOutput | dict:
        ...
