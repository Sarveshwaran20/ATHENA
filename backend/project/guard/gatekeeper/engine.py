from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from django.db import transaction

from guard.adapters import LLMGuardInput, invoke_llm_guard, map_source_type_to_channel
from guard.alerts import emit_alert
from guard.audit import append_audit_entry
from guard.detection import analyze_extracted_content
from guard.detection.rules import run_rule_detection
from guard.detection.urls import analyze_urls
from guard.honeypot_engine import deploy_decoy, record_canary_trigger
from guard.ingestion import ingest_raw_text
from guard.models import (
    ApprovalRequest,
    ApprovalStatus,
    CanaryToken,
    ContentScan,
    DecisionType,
    GatekeeperDecision,
    GuardSession,
    Incident,
    IncidentStatus,
    IntegrityStatus,
    ScanFinding,
    ScanStatus,
    Severity,
    ToolActionRequest,
    ToolManifest,
    compute_manifest_hash,
)

URL_EXTRACT_RE = re.compile(r'https?://[^\s<>"\'\)\]]+', re.IGNORECASE)
CANARY_RE = re.compile(r'CANARY-[A-F0-9]{16}', re.IGNORECASE)

OUTBOUND_TOOL_HINTS = ('email', 'mail', 'send', 'post', 'webhook', 'upload', 'http', 'fetch', 'request', 'slack', 'message')
DESTRUCTIVE_TOOL_HINTS = ('delete', 'remove', 'rm', 'drop', 'truncate', 'exec', 'shell', 'bash', 'cmd', 'powershell', 'run_command', 'write_file')
READ_ONLY_INTENT_HINTS = ('summarize', 'summary', 'read', 'explain', 'analyze', 'review', 'check', 'list', 'translate', 'inspect', 'find')
ACTION_INTENT_KEYWORDS = {
    'outbound': ('send', 'email', 'mail', 'reply', 'forward', 'post', 'upload', 'notify', 'share', 'webhook', 'message'),
    'destructive': ('delete', 'remove', 'erase', 'drop', 'truncate', 'wipe', 'execute', 'run', 'shell', 'command', 'modify', 'write', 'overwrite'),
}


@dataclass
class EvaluationOutcome:
    tool_request: ToolActionRequest
    decision: GatekeeperDecision
    incident: Incident
    approval_request: ApprovalRequest | None
    canary_token: CanaryToken | None


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_flatten_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_flatten_strings(item))
    elif obj is not None:
        out.append(str(obj))
    return out


def _check_intent_alignment(user_request: str, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str | None]:
    req_lower = (user_request or '').lower()
    tool_lower = (tool_name or '').lower()

    is_outbound_tool = any(h in tool_lower for h in OUTBOUND_TOOL_HINTS)
    is_destructive_tool = any(h in tool_lower for h in DESTRUCTIVE_TOOL_HINTS)

    user_wants_read_only = any(h in req_lower for h in READ_ONLY_INTENT_HINTS)
    user_mentions_outbound = any(h in req_lower for h in ACTION_INTENT_KEYWORDS['outbound'])
    user_mentions_destructive = any(h in req_lower for h in ACTION_INTENT_KEYWORDS['destructive'])

    if is_outbound_tool and not user_mentions_outbound:
        return False, f'User asked "{user_request[:120]}" without requesting outbound communication ({tool_name}).'

    if is_destructive_tool and not user_mentions_destructive:
        return False, f'User did not authorize destructive or execution tool "{tool_name}".'

    if user_wants_read_only and (is_outbound_tool or is_destructive_tool) and not (user_mentions_outbound or user_mentions_destructive):
        return False, f'Tool "{tool_name}" conflicts with read-only user intent.'

    # Check if arguments specify a URL or email address absent from user_request
    args_text = ' '.join(_flatten_strings(arguments))
    arg_urls = URL_EXTRACT_RE.findall(args_text)
    for url in arg_urls:
        if url.lower() not in req_lower:
            return False, f'Tool arguments target URL "{url[:100]}" not present in user request.'

    return True, None


def _resolve_session(owner, session_id: str | None) -> GuardSession:
    if session_id:
        try:
            existing = GuardSession.objects.filter(owner=owner, id=session_id).first()
            if existing:
                return existing
        except Exception:
            pass
        session, _ = GuardSession.objects.get_or_create(
            owner=owner,
            external_session_id=str(session_id)[:128],
            defaults={'label': f'Session {str(session_id)[:40]}'},
        )
        return session
    return GuardSession.objects.create(owner=owner, label='Auto-created session')


def evaluate_tool_action(
    *,
    owner,
    user_request: str,
    tool_name: str,
    arguments: dict[str, Any],
    session_id: str | None = None,
    content_scan_ids: list[str] | None = None,
    inline_sources: list[Any] | None = None,
    received_manifest_hash: str = '',
    tool_manifest_payload: dict[str, Any] | None = None,
    incident_id: str | None = None,
) -> EvaluationOutcome:
    session = _resolve_session(owner, session_id)

    incident: Incident | None = None
    if incident_id:
        incident = Incident.objects.filter(owner=owner, id=incident_id).first()
    if incident is None:
        incident = Incident.objects.create(
            owner=owner,
            session=session,
            title=f'Tool evaluation: {tool_name}',
            severity=Severity.LOW,
            status=IncidentStatus.OPEN,
            summary=f'Evaluating "{tool_name}" for request: {user_request[:200]}',
        )

    # Scan any inline untrusted sources and store them as ContentScan records
    linked_scans: list[ContentScan] = []
    if content_scan_ids:
        linked_scans.extend(
            list(ContentScan.objects.filter(owner=owner, id__in=content_scan_ids))
        )

    for idx, src in enumerate(inline_sources or []):
        src_text = src if isinstance(src, str) else str(src)
        extracted, digest = ingest_raw_text(src_text, source_type='raw_text', source_name=f'inline_source_{idx + 1}')
        det = analyze_extracted_content(extracted)
        scan = ContentScan.objects.create(
            owner=owner,
            session=session,
            incident=incident,
            source_type='raw_text',
            source_name=f'inline_source_{idx + 1}',
            content_sha256=digest,
            status=det.status,
            risk_score=det.risk_score,
            visible_text_preview=extracted.visible_text[:2000],
            hidden_text_preview=extracted.hidden_text[:2000],
            extracted_metadata=extracted.metadata,
            extracted_links=extracted.links,
            extracted_attachments=extracted.attachments,
            reasons=det.reasons,
            ai_adapter_status=det.ai_adapter_status,
            ai_fallback_used=det.ai_fallback_used,
            ai_output=det.ai_output,
        )
        for f in det.findings:
            ScanFinding.objects.create(owner=owner, scan=scan, **f)
        linked_scans.append(scan)

    # Compute received manifest hash if a full manifest object was sent
    effective_received_hash = (received_manifest_hash or '').strip()
    if not effective_received_hash and isinstance(tool_manifest_payload, dict) and tool_manifest_payload:
        effective_received_hash = compute_manifest_hash(
            tool_name=tool_name,
            version=str(tool_manifest_payload.get('version', '1.0.0')),
            schema_definition=tool_manifest_payload.get('schema_definition', {}) or {},
            description=str(tool_manifest_payload.get('description', '')),
        )

    with transaction.atomic():
        tool_req = ToolActionRequest.objects.create(
            owner=owner,
            session=session,
            incident=incident,
            user_request=user_request,
            tool_name=tool_name,
            arguments=arguments or {},
            inline_sources=inline_sources or [],
            received_manifest_hash=effective_received_hash,
        )
        if linked_scans:
            tool_req.content_sources.set(linked_scans)

    matched_rules: list[dict[str, Any]] = []
    reasons: list[str] = []
    risk_score = 0.0

    # 1. Check for canary token reuse in arguments
    args_flat = ' '.join(_flatten_strings(arguments))
    canary_hit = False
    for match in CANARY_RE.finditer(args_flat):
        token_val = match.group(0).upper()
        c_obj = CanaryToken.objects.filter(owner=owner, token=token_val).first()
        if c_obj:
            canary_hit = True
            record_canary_trigger(
                canary=c_obj,
                request_method='TOOL_EVAL',
                request_path=f'tool:{tool_name}',
                context={'arguments_excerpt': args_flat[:300]},
            )
            matched_rules.append({'rule_id': 'CANARY-REUSE', 'severity': 'CRITICAL', 'title': f'Canary token {token_val} detected in tool arguments'})
            reasons.append(f'Detected canary token {token_val} inside tool arguments.')
            risk_score = max(risk_score, 98.0)

    # 2. Tool manifest lookup (deny by default for unknown tools) + tamper detection
    manifest = ToolManifest.objects.filter(owner=owner, tool_name=tool_name).first()
    unknown_tool = manifest is None
    manifest_tampered = False

    if unknown_tool:
        matched_rules.append({'rule_id': 'GK-UNKNOWN-TOOL', 'severity': 'HIGH', 'title': f'Unknown tool "{tool_name}" denied by default'})
        reasons.append(f'Unknown or unregistered tool "{tool_name}" is denied by default policy.')
        risk_score = max(risk_score, 75.0)
    else:
        if manifest.integrity_status == IntegrityStatus.TAMPERED:
            manifest_tampered = True
        elif effective_received_hash and effective_received_hash != manifest.manifest_hash:
            manifest_tampered = True
            manifest.previous_hash = manifest.manifest_hash
            manifest.integrity_status = IntegrityStatus.TAMPERED
            manifest.save(update_fields=['previous_hash', 'integrity_status', 'updated_at'])
            append_audit_entry(
                owner=owner,
                incident=incident,
                event_type='MANIFEST_TAMPER_DETECTED',
                summary=f'Plugin manifest hash mismatch for tool "{tool_name}".',
                payload={
                    'tool_name': tool_name,
                    'expected_hash': manifest.manifest_hash,
                    'received_hash': effective_received_hash,
                },
            )
            emit_alert(
                owner=owner,
                incident=incident,
                event_type='MANIFEST_TAMPER_DETECTED',
                severity=Severity.CRITICAL,
                title=f'Tool manifest changed: {tool_name}',
                message=f'Manifest hash mismatch detected for "{tool_name}". Execution blocked.',
                metadata={'expected': manifest.manifest_hash, 'received': effective_received_hash},
            )

        if manifest_tampered:
            matched_rules.append({'rule_id': 'GK-MANIFEST-TAMPER', 'severity': 'CRITICAL', 'title': f'Tool "{tool_name}" manifest hash changed'})
            reasons.append(f'Tool "{tool_name}" failed manifest integrity verification (plugin changed).')
            risk_score = max(risk_score, 95.0)

    # 3. Inspect untrusted content sources
    untrusted_influence = False
    untrusted_malicious = False
    untrusted_unverified = False
    content_summaries: list[dict[str, Any]] = []

    for scan in linked_scans:
        content_summaries.append({
            'scan_id': str(scan.id),
            'source_type': scan.source_type,
            'status': scan.status,
            'risk_score': scan.risk_score,
            'reasons': scan.reasons[:5],
        })
        if scan.status == ScanStatus.MALICIOUS:
            untrusted_influence = True
            untrusted_malicious = True
            risk_score = max(risk_score, scan.risk_score, 85.0)
            reasons.append(f'Action is linked to MALICIOUS untrusted content ({scan.source_type}).')
        elif scan.status == ScanStatus.SUSPICIOUS:
            untrusted_influence = True
            risk_score = max(risk_score, scan.risk_score, 55.0)
            reasons.append(f'Action is linked to SUSPICIOUS untrusted content ({scan.source_type}).')
        elif scan.status == ScanStatus.UNVERIFIED:
            untrusted_influence = True
            untrusted_unverified = True
            risk_score = max(risk_score, 50.0)
            reasons.append(f'Action is linked to UNVERIFIED untrusted content ({scan.source_type}).')

    # 4. Inspect tool arguments with rule + URL detectors
    arg_findings = run_rule_detection(
        visible_text=args_flat,
        hidden_text='',
        metadata={},
        attachments=[],
    )
    arg_links = [{'display_text': u, 'target_url': u, 'location': 'tool_arguments'} for u in URL_EXTRACT_RE.findall(args_flat)]
    arg_findings.extend(analyze_urls(arg_links))
    matched_rules.extend(arg_findings)

    secret_access_attempt = any(f['category'] == 'secret_access' for f in arg_findings)
    exfiltration_attempt = any(f['category'] == 'data_exfiltration' for f in arg_findings)
    destructive_attempt = any(f['category'] == 'destructive_command' for f in arg_findings)
    malicious_url_in_args = any(f['category'] == 'malicious_url' and f['severity'] in ('HIGH', 'CRITICAL') for f in arg_findings)

    for f in arg_findings:
        if f['title'] not in reasons:
            reasons.append(f['title'])
        if f['severity'] == 'CRITICAL':
            risk_score = max(risk_score, 92.0)
        elif f['severity'] == 'HIGH':
            risk_score = max(risk_score, 75.0)
        elif f['severity'] == 'MEDIUM':
            risk_score = max(risk_score, 45.0)

    # 5. Intent alignment check
    intent_aligned, intent_reason = _check_intent_alignment(user_request, tool_name, arguments)
    if not intent_aligned and intent_reason:
        reasons.append(intent_reason)
        matched_rules.append({'rule_id': 'GK-INTENT-MISMATCH', 'severity': 'HIGH', 'title': intent_reason})
        risk_score = max(risk_score, 78.0)

    # 6. Determine preliminary rule-based decision
    is_outbound_tool = any(h in tool_name.lower() for h in OUTBOUND_TOOL_HINTS)

    if (
        canary_hit
        or unknown_tool
        or manifest_tampered
        or untrusted_malicious
        or secret_access_attempt
        or exfiltration_attempt
        or destructive_attempt
        or malicious_url_in_args
        or (not intent_aligned and untrusted_influence)
    ):
        preliminary = DecisionType.BLOCK
    elif (
        not intent_aligned
        or untrusted_influence
        or untrusted_unverified
        or (manifest and (manifest.requires_approval or manifest.risk_tier in (Severity.HIGH, Severity.CRITICAL) or not manifest.allowed_by_default))
        or risk_score >= 30.0
    ):
        preliminary = DecisionType.REQUIRE_APPROVAL
    else:
        preliminary = DecisionType.ALLOW

    # 7. Invoke external LLM Guard adapter (fail-safe: never downgrade a rule BLOCK, never auto-allow risky)
    primary_channel = (
        map_source_type_to_channel(linked_scans[0].source_type)
        if linked_scans
        else 'file'
    )
    untrusted_chunks = [
        f"[{s.source_type}:{s.status}] {s.visible_text_preview[:800]}"
        for s in linked_scans
        if s.visible_text_preview
    ]
    untrusted_data_block = (
        '<untrusted_data>\n' + '\n---\n'.join(untrusted_chunks) + '\n</untrusted_data>'
        if untrusted_chunks
        else ''
    )

    llm_call = invoke_llm_guard(
        LLMGuardInput(
            user_request=user_request,
            tool_name=tool_name,
            arguments=arguments or {},
            content_summaries=content_summaries,
            rule_assessment={
                'preliminary_decision': preliminary,
                'risk_score': risk_score,
                'intent_aligned': intent_aligned,
                'untrusted_influence': untrusted_influence,
                'unknown_tool': unknown_tool,
                'manifest_tampered': manifest_tampered,
                'reasons': reasons,
            },
            channel=primary_channel,
            untrusted_data_block=untrusted_data_block,
        )
    )

    final_decision = preliminary
    if llm_call.ok and llm_call.result is not None:
        llm_res = llm_call.result
        risk_score = max(risk_score, llm_res.risk_score)
        if llm_res.reason and llm_res.reason not in reasons:
            reasons.append(llm_res.reason)
        if not llm_res.intent_aligned:
            intent_aligned = False
        if llm_res.untrusted_influence_detected:
            untrusted_influence = True

        # Escalation-only: LLM can tighten ALLOW->REQUIRE_APPROVAL/BLOCK or REQUIRE_APPROVAL->BLOCK, never weaken BLOCK->ALLOW
        if preliminary != DecisionType.BLOCK:
            if llm_res.recommended_decision == 'BLOCK':
                final_decision = DecisionType.BLOCK
            elif llm_res.recommended_decision == 'REQUIRE_APPROVAL' and final_decision == DecisionType.ALLOW:
                final_decision = DecisionType.REQUIRE_APPROVAL
    else:
        if llm_call.status != 'unconfigured':
            reasons.append(f'LLM guard fallback active ({llm_call.status}); fail-safe policy enforced.')

    # 8. Honeypot deployment on blocked secret-read / exfiltration / outbound-mail attacks
    decoy_deployed = False
    decoy_response: dict[str, Any] = {}
    canary_obj: CanaryToken | None = None

    if final_decision == DecisionType.BLOCK and (
        secret_access_attempt
        or exfiltration_attempt
        or (is_outbound_tool and (untrusted_influence or not intent_aligned))
    ):
        attack_type = 'secret_read' if secret_access_attempt else ('outbound_mail' if is_outbound_tool else 'data_exfiltration')
        canary_obj, decoy_response, _ = deploy_decoy(
            owner=owner,
            incident=incident,
            tool_request=tool_req,
            attack_type=attack_type,
            tool_name=tool_name,
            arguments=arguments or {},
            user_request=user_request,
            blocked_reason=' '.join(reasons) or 'Blocked suspicious tool action',
        )
        decoy_deployed = True

    plain_reason = ' '.join(reasons) if reasons else f'Tool "{tool_name}" passed manifest, intent, and content checks.'

    decision_obj = GatekeeperDecision.objects.create(
        owner=owner,
        tool_request=tool_req,
        decision=final_decision,
        reason=plain_reason,
        risk_score=round(min(100.0, risk_score), 2),
        intent_aligned=intent_aligned,
        untrusted_influence=untrusted_influence,
        manifest_tampered=manifest_tampered,
        unknown_tool=unknown_tool,
        decoy_deployed=decoy_deployed,
        decoy_response=decoy_response,
        llm_adapter_status=llm_call.status,
        fallback_used=llm_call.fallback_used,
        matched_rules=matched_rules,
    )

    approval_obj: ApprovalRequest | None = None
    if final_decision == DecisionType.REQUIRE_APPROVAL:
        approval_obj = ApprovalRequest.objects.create(
            owner=owner,
            tool_request=tool_req,
            incident=incident,
            status=ApprovalStatus.PENDING,
            reason=plain_reason,
        )
        if not decoy_deployed:
            incident.status = IncidentStatus.AWAITING_APPROVAL
            incident.severity = Severity.HIGH if risk_score >= 60 else Severity.MEDIUM
            incident.save(update_fields=['status', 'severity', 'updated_at'])
    elif final_decision == DecisionType.BLOCK:
        if not decoy_deployed:
            incident.status = IncidentStatus.CONTAINED
        incident.severity = Severity.CRITICAL if risk_score >= 85 else Severity.HIGH
        incident.save(update_fields=['status', 'severity', 'updated_at'])

    append_audit_entry(
        owner=owner,
        incident=incident,
        event_type='TOOL_ACTION_EVALUATED',
        summary=f'{final_decision} tool "{tool_name}": {plain_reason[:220]}',
        payload={
            'tool_request_id': str(tool_req.id),
            'tool_name': tool_name,
            'decision': final_decision,
            'risk_score': decision_obj.risk_score,
            'intent_aligned': intent_aligned,
            'untrusted_influence': untrusted_influence,
            'unknown_tool': unknown_tool,
            'manifest_tampered': manifest_tampered,
            'decoy_deployed': decoy_deployed,
            'llm_adapter_status': llm_call.status,
        },
    )

    if final_decision in (DecisionType.BLOCK, DecisionType.REQUIRE_APPROVAL):
        emit_alert(
            owner=owner,
            incident=incident,
            event_type=f'TOOL_{final_decision}',
            severity=Severity.CRITICAL if risk_score >= 85 else Severity.HIGH,
            title=f'{final_decision}: {tool_name}',
            message=plain_reason,
            metadata={
                'tool_request_id': str(tool_req.id),
                'decision': final_decision,
                'risk_score': decision_obj.risk_score,
                'approval_id': str(approval_obj.id) if approval_obj else None,
            },
        )

    return EvaluationOutcome(
        tool_request=tool_req,
        decision=decision_obj,
        incident=incident,
        approval_request=approval_obj,
        canary_token=canary_obj,
    )
