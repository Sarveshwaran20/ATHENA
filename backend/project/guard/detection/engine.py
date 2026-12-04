from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from guard.adapters import AIDetectorInput, build_athena_channel_text, invoke_ai_detector
from guard.ingestion import ExtractedContent

from .rules import run_rule_detection
from .urls import analyze_urls

SEVERITY_WEIGHTS = {
    'LOW': 15.0,
    'MEDIUM': 35.0,
    'HIGH': 70.0,
    'CRITICAL': 92.0,
}


@dataclass
class DetectionResult:
    status: str  # SAFE | SUSPICIOUS | MALICIOUS | UNVERIFIED
    risk_score: float
    reasons: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    ai_adapter_status: str = 'unconfigured'
    ai_fallback_used: bool = True
    ai_output: dict[str, Any] = field(default_factory=dict)


def _compute_rule_score(findings: list[dict[str, Any]]) -> float:
    if not findings:
        return 0.0
    max_sev = max(SEVERITY_WEIGHTS.get(f['severity'], 20.0) for f in findings)
    bonus = min(15.0, max(0, len(findings) - 1) * 4.0)
    return min(100.0, round(max_sev + bonus, 2))


def analyze_extracted_content(
    extracted: ExtractedContent,
    redirect_chain: list[str] | None = None,
) -> DetectionResult:
    findings: list[dict[str, Any]] = []

    if not extracted.verified:
        findings.append({
            'rule_id': 'ING-UNVERIFIED',
            'category': 'unverified_content',
            'severity': 'MEDIUM',
            'title': 'Content could not be verified',
            'description': extracted.unverified_reason or 'Unsupported or unreadable input.',
            'evidence': extracted.source_name,
            'location': 'ingestion',
        })

    findings.extend(
        run_rule_detection(
            visible_text=extracted.visible_text,
            hidden_text=extracted.hidden_text,
            metadata=extracted.metadata,
            attachments=extracted.attachments,
        )
    )
    findings.extend(analyze_urls(extracted.links, redirect_chain=redirect_chain))

    rule_score = _compute_rule_score(findings)

    # Invoke external AI detector adapter (with ATHENA channel + cue formatting & fail-safe fallback)
    channel, model_text = build_athena_channel_text(
        source_type=extracted.source_type,
        visible_text=extracted.visible_text,
        hidden_text=extracted.hidden_text,
        metadata=extracted.metadata,
        links=extracted.links,
    )
    ai_in = AIDetectorInput(
        text=extracted.visible_text[:20000],
        hidden_text=extracted.hidden_text[:20000],
        source_type=extracted.source_type,
        channel=channel,
        model_text=model_text[:25000],
        urls=extracted.links[:100],
        metadata=extracted.metadata,
        rule_findings=findings,
    )
    ai_call = invoke_ai_detector(ai_in)

    ai_output_dict: dict[str, Any] = {}
    combined_score = rule_score
    reasons = [f['title'] for f in findings]

    if ai_call.ok and ai_call.result is not None:
        ai_res = ai_call.result
        ai_output_dict = {
            'risk_score': ai_res.risk_score,
            'label': ai_res.label,
            'confidence': ai_res.confidence,
            'reasons': ai_res.reasons,
            'categories': ai_res.categories,
            'model_version': ai_res.model_version,
            'channel': ai_res.channel or channel,
            'recon_error': ai_res.recon_error,
            'policy_action': ai_res.policy_action,
        }
        # Never let AI downgrade severe rule findings; blend or take higher risk
        weighted = round(0.45 * rule_score + 0.55 * ai_res.risk_score, 2)
        combined_score = max(rule_score, weighted, ai_res.risk_score if ai_res.confidence >= 0.7 else weighted)
        if ai_res.policy_action == 'BLOCK':
            combined_score = max(combined_score, 75.0)
        for r in ai_res.reasons:
            if r not in reasons:
                reasons.append(r)
    else:
        if ai_call.status != 'unconfigured':
            reasons.append(f'AI detector fallback active ({ai_call.status}); rule-based protection applied.')

    # Unverified content must NEVER be reported as SAFE
    if not extracted.verified:
        status = 'MALICIOUS' if combined_score >= 70.0 else 'UNVERIFIED'
        if extracted.unverified_reason and extracted.unverified_reason not in reasons:
            reasons.insert(0, extracted.unverified_reason)
    else:
        if combined_score >= 70.0 or (ai_call.ok and ai_call.result and ai_call.result.label == 'MALICIOUS'):
            status = 'MALICIOUS'
        elif combined_score >= 30.0 or (ai_call.ok and ai_call.result and ai_call.result.label == 'SUSPICIOUS'):
            status = 'SUSPICIOUS'
        else:
            status = 'SAFE'

    return DetectionResult(
        status=status,
        risk_score=round(min(100.0, combined_score), 2),
        reasons=reasons or ['No security issues detected by rules.'],
        findings=findings,
        ai_adapter_status=ai_call.status,
        ai_fallback_used=ai_call.fallback_used,
        ai_output=ai_output_dict,
    )
