from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

ScanStatusLiteral = Literal['SAFE', 'SUSPICIOUS', 'MALICIOUS', 'UNVERIFIED']
DecisionLiteral = Literal['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL']
ChannelLiteral = Literal['file', 'web', 'email']


@dataclass(frozen=True)
class AIDetectorInput:
    """Typed input passed from Guard to the external AI detector model."""

    text: str
    hidden_text: str = ''
    source_type: str = 'raw_text'
    channel: ChannelLiteral = 'file'
    model_text: str = ''
    urls: list[dict[str, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    rule_findings: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AIDetectorOutput:
    """Typed output expected from the external AI detector model (supports ATHENA 0..1 & 0..100)."""

    risk_score: float
    label: ScanStatusLiteral
    confidence: float
    reasons: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    model_version: str = 'unknown'
    channel: str = ''
    recon_error: float | None = None
    policy_action: Literal['ALLOW', 'BLOCK'] | None = None

    @classmethod
    def from_raw(cls, raw: AIDetectorOutput | dict[str, Any]) -> AIDetectorOutput:
        if isinstance(raw, cls):
            data = asdict(raw)
        elif isinstance(raw, dict):
            data = dict(raw)
        else:
            raise TypeError('AIDetectorOutput must be AIDetectorOutput or dict')

        # Support ATHENA gateway / PyTorch probability output (`risk` in [0.0, 1.0])
        if 'risk_score' in data:
            risk_score = float(data['risk_score'])
        elif 'risk' in data:
            prob = float(data['risk'])
            if not (0.0 <= prob <= 1.0):
                raise ValueError('risk probability must be between 0.0 and 1.0')
            risk_score = round(prob * 100.0, 2)
        else:
            raise KeyError('risk_score (or risk) is required')

        if not (0.0 <= risk_score <= 100.0):
            raise ValueError('risk_score must be between 0 and 100')

        policy_action_raw = data.get('policy_action') if 'policy_action' in data else data.get('action')
        policy_action: Literal['ALLOW', 'BLOCK'] | None = None
        if policy_action_raw in (0, '0', 'ALLOW', 'allow'):
            policy_action = 'ALLOW'
        elif policy_action_raw in (1, '1', 'BLOCK', 'block'):
            policy_action = 'BLOCK'
        elif policy_action_raw is not None:
            raise ValueError(f'Invalid policy_action: {policy_action_raw}')

        if 'label' in data:
            label = str(data['label']).upper()
        else:
            threshold = float(data.get('block_threshold', 0.75)) * 100.0
            if data.get('blocked') or policy_action == 'BLOCK' or risk_score >= threshold:
                label = 'MALICIOUS'
            elif risk_score >= 30.0:
                label = 'SUSPICIOUS'
            else:
                label = 'SAFE'

        if label not in ('SAFE', 'SUSPICIOUS', 'MALICIOUS', 'UNVERIFIED'):
            raise ValueError(f'Invalid label: {label}')

        confidence = float(data.get('confidence', max(risk_score / 100.0, 1.0 - risk_score / 100.0)))
        if not (0.0 <= confidence <= 1.0):
            raise ValueError('confidence must be between 0 and 1')

        recon_raw = data.get('recon_error')
        recon_error = float(recon_raw) if recon_raw is not None else None

        reasons = [str(r) for r in data.get('reasons', [])]
        if not reasons and data.get('channel'):
            reasons = [f"ATHENA {data['channel']} model risk={risk_score:.1f}%"]

        categories = [str(c) for c in data.get('categories', [])]
        model_version = str(data.get('model_version', 'unknown'))
        return cls(
            risk_score=risk_score,
            label=label,  # type: ignore[arg-type]
            confidence=confidence,
            reasons=reasons,
            categories=categories,
            model_version=model_version,
            channel=str(data.get('channel', '')),
            recon_error=recon_error,
            policy_action=policy_action,
        )


@dataclass(frozen=True)
class LLMGuardInput:
    """Typed input passed from Guard to the external LLM action-guard model."""

    user_request: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    content_summaries: list[dict[str, Any]] = field(default_factory=list)
    rule_assessment: dict[str, Any] = field(default_factory=dict)
    channel: ChannelLiteral = 'file'
    untrusted_data_block: str = ''

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LLMGuardOutput:
    """Typed output expected from the external LLM action-guard model."""

    recommended_decision: DecisionLiteral
    intent_aligned: bool
    untrusted_influence_detected: bool
    confidence: float
    reason: str
    risk_score: float = 50.0
    model_version: str = 'unknown'

    @classmethod
    def from_raw(cls, raw: LLMGuardOutput | dict[str, Any] | str) -> LLMGuardOutput:
        if isinstance(raw, str):
            cleaned = raw.strip()
            if cleaned.startswith('```'):
                cleaned = cleaned.strip('`').lstrip('json').strip()
            data = json.loads(cleaned)
        elif isinstance(raw, cls):
            data = asdict(raw)
        elif isinstance(raw, dict):
            data = dict(raw)
        else:
            raise TypeError('LLMGuardOutput must be LLMGuardOutput, dict, or JSON str')

        if not isinstance(data, dict):
            raise ValueError('LLMGuardOutput payload must decode to an object')

        decision = str(data['recommended_decision']).upper()
        if decision not in ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'):
            raise ValueError(f'Invalid recommended_decision: {decision}')

        confidence = float(data['confidence'])
        if not (0.0 <= confidence <= 1.0):
            raise ValueError('confidence must be between 0 and 1')

        risk_score = float(data.get('risk_score', 50.0))
        if not (0.0 <= risk_score <= 100.0):
            raise ValueError('risk_score must be between 0 and 100')

        return cls(
            recommended_decision=decision,  # type: ignore[arg-type]
            intent_aligned=bool(data['intent_aligned']),
            untrusted_influence_detected=bool(data['untrusted_influence_detected']),
            confidence=confidence,
            reason=str(data['reason']),
            risk_score=risk_score,
            model_version=str(data.get('model_version', 'unknown')),
        )


@dataclass(frozen=True)
class HoneypotInput:
    """Typed input passed from Guard to the external honeypot deception model."""

    attack_type: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    user_request: str = ''
    incident_id: str = ''
    canary_token: str = ''

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HoneypotOutput:
    """Typed output expected from the external honeypot deception model."""

    decoy_type: str
    decoy_payload: dict[str, Any]
    simulated_outbox_subject: str = ''
    simulated_outbox_body: str = ''
    notes: str = ''
    model_version: str = 'unknown'

    @classmethod
    def from_raw(cls, raw: HoneypotOutput | dict[str, Any]) -> HoneypotOutput:
        if isinstance(raw, cls):
            data = asdict(raw)
        elif isinstance(raw, dict):
            data = raw
        else:
            raise TypeError('HoneypotOutput must be HoneypotOutput or dict')

        decoy_payload = data['decoy_payload']
        if not isinstance(decoy_payload, dict):
            raise ValueError('decoy_payload must be a dict')

        return cls(
            decoy_type=str(data['decoy_type']),
            decoy_payload=decoy_payload,
            simulated_outbox_subject=str(data.get('simulated_outbox_subject', '')),
            simulated_outbox_body=str(data.get('simulated_outbox_body', '')),
            notes=str(data.get('notes', '')),
            model_version=str(data.get('model_version', 'unknown')),
        )
