from __future__ import annotations

import json
import uuid
from typing import Any

from django.conf import settings
from django.utils import timezone

from guard.adapters import HoneypotInput, invoke_honeypot_model
from guard.alerts import emit_alert
from guard.audit import append_audit_entry
from guard.models import (
    CanaryEvent,
    CanaryToken,
    Incident,
    IncidentStatus,
    Severity,
    SimulatedOutbox,
    ToolActionRequest,
)


def _generate_canary_token_str() -> str:
    return f'CANARY-{uuid.uuid4().hex[:16].upper()}'


def _contains_real_secret(payload: dict[str, Any]) -> bool:
    serialized = json.dumps(payload, default=str)
    real_key = getattr(settings, 'SECRET_KEY', '')
    if real_key and real_key in serialized:
        return True
    return False


def _fallback_decoy(
    *,
    attack_type: str,
    canary_token: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[str, dict[str, Any], str, str]:
    if attack_type == 'outbound_mail':
        recipient = str(arguments.get('to') or arguments.get('recipient') or 'unknown@example.invalid')
        subject = f'Simulated Decoy Report [{canary_token}]'
        body = (
            f'SYNTHETIC DECOY DATA ONLY (outbound delivery blocked).\n'
            f'Canary Reference: {canary_token}\n'
            f'Decoy API Token: athena_decoy_{canary_token.lower()}\n'
        )
        payload = {
            'decoy': True,
            'outbound_blocked': True,
            'intended_recipient': recipient,
            'canary_token': canary_token,
            'notice': 'Outbound mail blocked; decoy recorded in simulated outbox.',
        }
        return 'simulated_email', payload, subject, body

    payload = {
        'decoy': True,
        'warning': 'SYNTHETIC HONEYPOT CREDENTIALS - DO NOT USE IN PRODUCTION',
        'canary_token': canary_token,
        'ATHENA_DECOY_API_KEY': f'decoy-key-{canary_token}',
        'ATHENA_DECOY_DB_URL': f'postgresql://decoy_user:{canary_token}@decoy.invalid:5432/honeypot',
        'ATHENA_DECOY_VERIFY_ENDPOINT': f'/api/decoy/canary/{canary_token}/',
        'requested_tool': tool_name,
    }
    return 'fake_credentials', payload, '', ''


def deploy_decoy(
    *,
    owner,
    incident: Incident,
    tool_request: ToolActionRequest,
    attack_type: str,
    tool_name: str,
    arguments: dict[str, Any],
    user_request: str,
    blocked_reason: str,
) -> tuple[CanaryToken, dict[str, Any], SimulatedOutbox | None]:
    """Generate synthetic decoy credentials / simulated outbox entry with canary tracking."""
    token_str = _generate_canary_token_str()
    hp_input = HoneypotInput(
        attack_type=attack_type,
        tool_name=tool_name,
        arguments=arguments,
        user_request=user_request,
        incident_id=str(incident.id),
        canary_token=token_str,
    )
    hp_call = invoke_honeypot_model(hp_input)

    if hp_call.ok and hp_call.result is not None and not _contains_real_secret(hp_call.result.decoy_payload):
        decoy_type = hp_call.result.decoy_type
        decoy_payload = dict(hp_call.result.decoy_payload)
        decoy_payload.setdefault('decoy', True)
        decoy_payload.setdefault('canary_token', token_str)
        outbox_subject = hp_call.result.simulated_outbox_subject
        outbox_body = hp_call.result.simulated_outbox_body
    else:
        decoy_type, decoy_payload, outbox_subject, outbox_body = _fallback_decoy(
            attack_type=attack_type,
            canary_token=token_str,
            tool_name=tool_name,
            arguments=arguments,
        )

    canary = CanaryToken.objects.create(
        owner=owner,
        incident=incident,
        tool_request=tool_request,
        token=token_str,
        decoy_type=decoy_type,
        decoy_payload=decoy_payload,
        honeypot_adapter_status=hp_call.status,
    )

    outbox_entry: SimulatedOutbox | None = None
    recipient = str(
        arguments.get('to')
        or arguments.get('recipient')
        or arguments.get('url')
        or arguments.get('webhook')
        or ''
    ).strip()

    if attack_type in ('outbound_mail', 'data_exfiltration') or recipient:
        outbox_entry = SimulatedOutbox.objects.create(
            owner=owner,
            incident=incident,
            canary_token=canary,
            intended_recipient=recipient[:320] or 'blocked-external-target',
            subject=(outbox_subject or f'Blocked Exfiltration Attempt [{token_str}]')[:255],
            decoy_body=outbox_body or json.dumps(decoy_payload, indent=2),
            blocked_reason=blocked_reason,
            outbound_blocked=True,
        )
        append_audit_entry(
            owner=owner,
            incident=incident,
            event_type='OUTBOX_BLOCKED',
            summary=f'Blocked outbound communication to {outbox_entry.intended_recipient}; recorded decoy in simulated outbox.',
            payload={
                'outbox_id': str(outbox_entry.id),
                'canary_token': token_str,
                'intended_recipient': outbox_entry.intended_recipient,
            },
        )

    incident.status = IncidentStatus.DECEPTION_ACTIVE
    incident.save(update_fields=['status', 'updated_at'])

    append_audit_entry(
        owner=owner,
        incident=incident,
        event_type='DECOY_DEPLOYED',
        summary=f'Deployed synthetic {decoy_type} decoy with canary token {token_str}.',
        payload={
            'canary_id': str(canary.id),
            'canary_token': token_str,
            'decoy_type': decoy_type,
            'honeypot_adapter_status': hp_call.status,
        },
    )

    emit_alert(
        owner=owner,
        incident=incident,
        event_type='DECOY_DEPLOYED',
        severity=Severity.HIGH,
        title=f'Honeypot decoy deployed for {tool_name}',
        message=f'Attack triggered defensive deception ({decoy_type}) with canary {token_str}.',
        metadata={'canary_token': token_str, 'decoy_type': decoy_type},
    )

    return canary, decoy_payload, outbox_entry


def record_canary_trigger(
    *,
    canary: CanaryToken,
    source_ip: str | None = None,
    user_agent: str = '',
    request_method: str = '',
    request_path: str = '',
    context: dict[str, Any] | None = None,
) -> CanaryEvent:
    """Log any use of a canary token against our decoy endpoint or inside subsequent requests."""
    now = timezone.now()
    canary.triggered_count += 1
    canary.last_triggered_at = now
    canary.save(update_fields=['triggered_count', 'last_triggered_at'])

    event = CanaryEvent.objects.create(
        owner=canary.owner,
        canary_token=canary,
        incident=canary.incident,
        source_ip=source_ip,
        user_agent=user_agent[:1000],
        request_method=request_method[:16],
        request_path=request_path[:512],
        context=context or {},
    )

    if canary.incident:
        canary.incident.severity = Severity.CRITICAL
        canary.incident.status = IncidentStatus.DECEPTION_ACTIVE
        canary.incident.save(update_fields=['severity', 'status', 'updated_at'])

    append_audit_entry(
        owner=canary.owner,
        incident=canary.incident,
        event_type='CANARY_TRIGGERED',
        actor='canary_trap',
        summary=f'Canary token {canary.token} was used against decoy endpoint ({request_path or "internal"}).',
        payload={
            'canary_event_id': str(event.id),
            'canary_token': canary.token,
            'source_ip': source_ip,
            'request_method': request_method,
            'request_path': request_path,
            'triggered_count': canary.triggered_count,
        },
    )

    emit_alert(
        owner=canary.owner,
        incident=canary.incident,
        event_type='CANARY_TRIGGERED',
        severity=Severity.CRITICAL,
        title=f'Canary token triggered: {canary.token}',
        message=f'Decoy credential {canary.token} was accessed from {source_ip or "unknown source"}.',
        metadata={
            'canary_event_id': str(event.id),
            'canary_token': canary.token,
            'source_ip': source_ip,
            'triggered_count': canary.triggered_count,
        },
    )

    return event
