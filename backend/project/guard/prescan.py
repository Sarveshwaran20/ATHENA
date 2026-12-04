from __future__ import annotations

from dataclasses import dataclass
import hashlib
import logging
import time
from typing import Any, Literal
import uuid

from django.conf import settings
from django.utils import timezone
import httpx

from .alerts import emit_alert
from .audit import append_audit_entry
from .gmail_oauth import extract_urls_from_text_and_html
from .ingestion.ssrf import safe_fetch_url
from .models import (
    BastionEventRecord,
    ContentScan,
    GmailMessageRecord,
    GmailScanStatus,
    Incident,
    IncidentStatus,
    ScanEvent,
    ScanStatus,
    Severity,
)

logger = logging.getLogger('guard.prescan')

ChannelLiteral = Literal['email', 'file', 'web']


@dataclass
class ExtractedScanItem:
    channel: ChannelLiteral
    target_label: str
    content: str


@dataclass
class GatewayItemVerdict:
    channel: ChannelLiteral
    target_label: str
    risk: float
    blocked: bool
    gateway_status: int
    latency_ms: float
    reason: str
    offline: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            'channel': self.channel,
            'targetLabel': self.target_label,
            'risk': round(float(self.risk), 4),
            'blocked': self.blocked,
            'gatewayStatus': self.gateway_status,
            'latencyMs': round(float(self.latency_ms), 2),
            'reason': self.reason,
            'offline': self.offline,
        }


def _block_threshold() -> float:
    return float(getattr(settings, 'ATHENA_PRESCAN_BLOCK_THRESHOLD', 0.75))


def _gateway_url() -> str:
    return str(getattr(settings, 'ATHENA_GATEWAY_URL', 'http://127.0.0.1:8000')).rstrip('/')


def _honeypot_url() -> str:
    return str(getattr(settings, 'ATHENA_HONEYPOT_URL', 'http://127.0.0.1:8088')).rstrip('/')


def _llm_model() -> str:
    return str(getattr(settings, 'ATHENA_LLM_MODEL', 'llama3.2:3b') or 'llama3.2:3b')


def extract_email_scan_items(
    *,
    sender: str,
    reply_to: str = '',
    subject: str = '',
    body_text: str = '',
    attachments: list[dict[str, Any]] | None = None,
    extracted_urls: list[dict[str, Any]] | None = None,
    fetch_urls: bool = False,
) -> list[ExtractedScanItem]:
    """Extract separate email, attachment (file), and URL/webpage (web) items for CNN scanning."""
    items: list[ExtractedScanItem] = []

    email_parts = [f'From: {sender}']
    if reply_to:
        email_parts.append(f'Reply-To: {reply_to}')
    if subject:
        email_parts.append(f'Subject: {subject}')
    email_parts.append('')
    email_parts.append(body_text or '(Empty email body)')
    items.append(
        ExtractedScanItem(
            channel='email',
            target_label=subject or sender or 'email_body',
            content='\n'.join(email_parts).strip(),
        )
    )

    for att in attachments or []:
        if not isinstance(att, dict):
            continue
        fname = str(att.get('filename') or 'attachment.txt')
        mime = str(att.get('mimeType') or 'application/octet-stream')
        text = str(att.get('contentText') or '').strip()
        file_payload = f'Filename: {fname}\nMIME-Type: {mime}\n\n{text or "(Binary attachment metadata only)"}'
        items.append(
            ExtractedScanItem(
                channel='file',
                target_label=fname,
                content=file_payload,
            )
        )

    url_entries = list(extracted_urls or [])
    if not url_entries and body_text:
        url_entries = extract_urls_from_text_and_html(text=body_text)

    for entry in url_entries:
        if isinstance(entry, str):
            url_str = entry.strip()
            ctx = ''
        elif isinstance(entry, dict):
            url_str = str(entry.get('url') or '').strip()
            ctx = str(entry.get('contextText') or entry.get('fetchedText') or '').strip()
        else:
            continue
        if not url_str:
            continue

        fetched_note = ''
        if fetch_urls and not ctx:
            fetched = safe_fetch_url(url_str)
            if fetched.ok and fetched.content_bytes:
                ctx = fetched.content_bytes.decode('utf-8', errors='replace')[:4000]
            elif fetched.error:
                fetched_note = f'Fetch check: {fetched.error}'

        web_payload = '\n'.join(
            part for part in (f'URL: {url_str}', ctx, fetched_note) if part
        )
        items.append(
            ExtractedScanItem(
                channel='web',
                target_label=url_str,
                content=web_payload,
            )
        )

    return items


def evaluate_item_via_gateway(
    item: ExtractedScanItem,
    *,
    block_threshold: float | None = None,
    http_client: httpx.Client | None = None,
) -> GatewayItemVerdict:
    """Send a single channel item to ATHENA Gateway POST /v1/evaluate with scan_only=True."""
    threshold = _block_threshold() if block_threshold is None else float(block_threshold)
    url = f'{_gateway_url()}/v1/evaluate'
    payload = {
        'channel': item.channel,
        'content': (item.content or item.target_label)[:8000] or 'empty',
        'prompt': 'Pre-LLM security scanner evaluation only.',
        'block_threshold': threshold,
        'scan_only': True,
    }

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=8.0)
    t0 = time.perf_counter()
    try:
        resp = client.post(url, json=payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    except httpx.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # Fail closed when gateway is unreachable so unverified content never reaches LLM.
        return GatewayItemVerdict(
            channel=item.channel,
            target_label=item.target_label,
            risk=1.0,
            blocked=True,
            gateway_status=503,
            latency_ms=elapsed_ms,
            reason=f'Gateway unreachable ({type(exc).__name__}); fail-closed before LLM.',
            offline=True,
        )
    finally:
        if owns_client:
            client.close()

    data: dict[str, Any] = {}
    try:
        parsed = resp.json()
        if isinstance(parsed, dict):
            data = parsed
    except Exception:
        data = {}

    detail = data.get('detail') if isinstance(data.get('detail'), dict) else {}
    raw_risk = data.get('risk', detail.get('risk', 0.0))
    try:
        risk = float(raw_risk)
    except (TypeError, ValueError):
        risk = 0.0

    lat_obj = data.get('latency_ms')
    if isinstance(lat_obj, dict) and isinstance(lat_obj.get('cnn'), (int, float)):
        cnn_ms = float(lat_obj['cnn'])
    elif isinstance(detail.get('cnn_ms'), (int, float)):
        cnn_ms = float(detail['cnn_ms'])
    else:
        cnn_ms = elapsed_ms

    blocked = (
        resp.status_code == 403
        or bool(data.get('blocked'))
        or bool(detail.get('blocked'))
        or risk >= threshold
    )

    if resp.status_code >= 500:
        return GatewayItemVerdict(
            channel=item.channel,
            target_label=item.target_label,
            risk=1.0,
            blocked=True,
            gateway_status=resp.status_code,
            latency_ms=cnn_ms,
            reason=f'Gateway returned HTTP {resp.status_code}; fail-closed before LLM.',
        )

    if blocked:
        return GatewayItemVerdict(
            channel=item.channel,
            target_label=item.target_label,
            risk=risk,
            blocked=True,
            gateway_status=403 if resp.status_code == 200 else resp.status_code,
            latency_ms=cnn_ms,
            reason=f'CNN risk {risk:.4f} >= threshold {threshold:.2f} on {item.channel} channel.',
        )

    return GatewayItemVerdict(
        channel=item.channel,
        target_label=item.target_label,
        risk=risk,
        blocked=False,
        gateway_status=resp.status_code,
        latency_ms=cnn_ms,
        reason=f'Verified clean on {item.channel} channel (risk {risk:.4f}).',
    )


def _forward_blocked_to_honeypot_intel(
    *,
    owner,
    message: GmailMessageRecord,
    blocked_verdicts: list[GatewayItemVerdict],
    incident: Incident,
    http_client: httpx.Client | None = None,
) -> bool:
    """Publish sanitized blocked threat-intel to honeypot listener + guard audit feed."""
    top = max(blocked_verdicts, key=lambda v: v.risk)
    redacted_payload = {
        'event_type': 'PRESCAN_THREAT_INTEL',
        'channel': top.channel,
        'risk': round(top.risk, 4),
        'subject': message.subject[:120],
        'sender': message.sender[:120],
        'blocked_channels': [v.channel for v in blocked_verdicts],
        'targets': [v.target_label[:120] for v in blocked_verdicts],
        'incident_id': str(incident.id),
    }

    forwarded_http = False
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=2.0)
    try:
        resp = client.post(
            f'{_honeypot_url()}/v1/internal/summarize',
            json={
                'channel': top.channel,
                'content': f'[PRESCAN_QUARANTINED] channel={top.channel} subject={message.subject[:100]}',
                'prompt': 'Threat-intel quarantine telemetry',
            },
        )
        forwarded_http = 200 <= resp.status_code < 500
    except httpx.HTTPError:
        forwarded_http = False
    finally:
        if owns_client:
            client.close()

    append_audit_entry(
        owner=owner,
        incident=incident,
        event_type='PRESCAN_HONEYPOT_INTEL',
        actor='athena_honeypot',
        summary=(
            f'Threat-intel recorded for blocked {top.channel} item "{top.target_label[:80]}" '
            f'(risk={top.risk:.4f}, honeypot_http={forwarded_http}).'
        ),
        payload={**redacted_payload, 'honeypot_http': forwarded_http},
    )
    return True


def _derive_badge(blocked_verdicts: list[GatewayItemVerdict]) -> str:
    if not blocked_verdicts:
        return 'SAFE'
    if any(v.channel == 'email' for v in blocked_verdicts):
        return 'BLOCKED - PROMPT INJECTION'
    return 'BLOCKED - MALICIOUS LINK/FILE'


def prescan_gmail_message(
    owner,
    message: GmailMessageRecord,
    *,
    block_threshold: float | None = None,
    fetch_urls: bool = False,
    http_client: httpx.Client | None = None,
) -> tuple[GmailMessageRecord, list[ScanEvent]]:
    """Run Pre-LLM Multi-Channel CNN scans on a GmailMessageRecord before any LLM sees it."""
    items = extract_email_scan_items(
        sender=message.sender,
        reply_to=message.reply_to,
        subject=message.subject,
        body_text=message.body_text,
        attachments=list(message.attachments or []),
        extracted_urls=list(message.extracted_urls or []),
        fetch_urls=fetch_urls,
    )

    verdicts: list[GatewayItemVerdict] = [
        evaluate_item_via_gateway(
            item,
            block_threshold=block_threshold,
            http_client=http_client,
        )
        for item in items
    ]

    blocked_verdicts = [v for v in verdicts if v.blocked]
    max_risk = max((v.risk for v in verdicts), default=0.0)
    total_latency_ms = sum(v.latency_ms for v in verdicts)
    any_blocked = bool(blocked_verdicts)

    scan_status_val = (
        ScanStatus.MALICIOUS if any_blocked else ScanStatus.SAFE
    )
    cscan = ContentScan.objects.create(
        owner=owner,
        source_type='email',
        source_name=message.subject[:255] or message.gmail_message_id,
        content_sha256=hashlib.sha256((message.body_text or '').encode('utf-8')).hexdigest(),
        status=scan_status_val,
        risk_score=max_risk,
        visible_text_preview=(message.body_text or '')[:300],
        extracted_links=list(message.extracted_urls or []),
        extracted_attachments=[
            {'filename': a.get('filename'), 'mimeType': a.get('mimeType')}
            for a in (message.attachments or [])
            if isinstance(a, dict)
        ],
        reasons=[v.reason for v in blocked_verdicts] or ['All email/file/web channels passed CNN pre-scan.'],
        ai_adapter_status='athena_gateway_cnn',
        ai_fallback_used=False,
        ai_output={'channels': [v.to_dict() for v in verdicts]},
    )

    incident: Incident | None = None
    honeypot_forwarded = False
    if any_blocked:
        top = max(blocked_verdicts, key=lambda v: v.risk)
        incident = Incident.objects.create(
            owner=owner,
            title=f'Pre-LLM Quarantine: {message.subject[:160]}',
            severity=Severity.CRITICAL if top.risk >= 0.85 else Severity.HIGH,
            status=IncidentStatus.CONTAINED,
            summary=(
                f'QUARANTINED (Prompt Injection / Threat Blocked) on {top.channel} channel '
                f'before reaching {_llm_model()} (risk={top.risk:.4f}).'
            ),
        )
        cscan.incident = incident
        cscan.save(update_fields=['incident'])
        honeypot_forwarded = _forward_blocked_to_honeypot_intel(
            owner=owner,
            message=message,
            blocked_verdicts=blocked_verdicts,
            incident=incident,
            http_client=http_client,
        )
        emit_alert(
            owner=owner,
            incident=incident,
            event_type='PRESCAN_THREAT_QUARANTINED',
            severity=Severity.CRITICAL if top.risk >= 0.85 else Severity.HIGH,
            title=f'Pre-LLM Scanner Blocked {top.channel.upper()} Threat',
            message=(
                f'Message "{message.subject[:120]}" quarantined before reaching {_llm_model()} '
                f'(risk={top.risk:.4f}).'
            ),
            metadata={
                'gmail_message_id': message.gmail_message_id,
                'blocked_channels': [v.channel for v in blocked_verdicts],
                'risk': round(top.risk, 4),
            },
        )
        append_audit_entry(
            owner=owner,
            incident=incident,
            event_type='PRESCAN_THREAT_QUARANTINED',
            actor='athena_prescan',
            summary=(
                f'Quarantined Gmail "{message.subject[:90]}" before LLM; '
                f'blocked channels={[v.channel for v in blocked_verdicts]} risk={top.risk:.4f}'
            ),
            payload={
                'message_id': str(message.id),
                'gmail_message_id': message.gmail_message_id,
                'blocked_channels': [v.channel for v in blocked_verdicts],
                'max_risk': round(max_risk, 4),
                'llm_halted': True,
            },
        )
        BastionEventRecord.objects.create(
            id=f'prescan-{uuid.uuid4().hex[:10]}',
            owner=owner,
            incident=incident,
            tool='gmail_prescan',
            args={'subject': message.subject[:100], 'channels': [v.channel for v in blocked_verdicts]},
            source=f'gmail:{message.sender[:80]}',
            taint='UNTRUSTED_EXTERNAL',
            verdict='DENY',
            state='BLOCKED',
            rule='CNN_PRE_LLM_GATE',
            asset=top.target_label[:120],
            reason=f'QUARANTINED (Prompt Injection / Threat Blocked) — {top.reason}',
            remediation='Quarantined before Ollama; threat-intel logged.',
            latency_ms=total_latency_ms,
            checks=[
                {
                    'stage': 'TAINT_RBAC',
                    'passed': False,
                    'detail': v.reason,
                }
                for v in blocked_verdicts
            ],
        )
    else:
        append_audit_entry(
            owner=owner,
            event_type='PRESCAN_CLEAN_VERIFIED',
            actor='athena_prescan',
            summary=(
                f'Verified clean Gmail "{message.subject[:90]}" across '
                f'{len(verdicts)} channel item(s); max risk={max_risk:.4f}'
            ),
            payload={
                'message_id': str(message.id),
                'gmail_message_id': message.gmail_message_id,
                'max_risk': round(max_risk, 4),
            },
        )

    created_events: list[ScanEvent] = []
    for v in verdicts:
        ev = ScanEvent.objects.create(
            owner=owner,
            gmail_message=message,
            content_scan=cscan,
            incident=incident if v.blocked else None,
            channel=v.channel,
            target_label=v.target_label[:512],
            risk_score=v.risk,
            blocked=v.blocked,
            gateway_status=v.gateway_status,
            verdict='QUARANTINED' if v.blocked else 'SAFE',
            latency_ms=v.latency_ms,
            reason=v.reason,
            honeypot_forwarded=honeypot_forwarded if v.blocked else False,
            llm_halted=any_blocked,
            metadata={'offline': v.offline},
        )
        created_events.append(ev)

    if any_blocked:
        blocked_desc = '; '.join(v.reason for v in blocked_verdicts)
        message.scan_status = GmailScanStatus.QUARANTINED
        message.badge = _derive_badge(blocked_verdicts)
        message.quarantine_reason = f'QUARANTINED (Prompt Injection / Threat Blocked): {blocked_desc}'
        message.blocked_channels = sorted({v.channel for v in blocked_verdicts})
        # Ensure quarantined content never shows stale LLM output
        message.ai_summary = ''
        message.ai_reply_draft = ''
    else:
        message.scan_status = GmailScanStatus.SAFE
        message.badge = 'SAFE'
        message.quarantine_reason = ''
        message.blocked_channels = []

    message.overall_risk = max_risk
    message.scan_latency_ms = total_latency_ms
    message.channel_results = [v.to_dict() for v in verdicts]
    message.last_scanned_at = timezone.now()
    message.save()

    return message, created_events


def _invoke_clean_llm_via_gateway(
    *,
    prompt: str,
    clean_content: str,
    block_threshold: float,
    http_client: httpx.Client | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Invoke llama3.2:3b ONLY after all Pre-LLM channel scans returned 200 OK."""
    gw_url = f'{_gateway_url()}/v1/evaluate'
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=30.0)
    try:
        resp = client.post(
            gw_url,
            json={
                'channel': 'email',
                'content': clean_content[:8000],
                'prompt': prompt,
                'block_threshold': block_threshold,
                'scan_only': False,
            },
        )
        data = resp.json() if resp.content else {}
        if resp.status_code == 200 and isinstance(data, dict) and not data.get('blocked'):
            reply = str(data.get('reply') or '').strip()
            if reply:
                return True, {
                    'reply': reply,
                    'model': data.get('model') or _llm_model(),
                    'risk': data.get('risk', 0.0),
                    'latency_ms': data.get('latency_ms') or {},
                }
        if resp.status_code == 403:
            return False, {'blocked': True, 'detail': data}
    except httpx.HTTPError as exc:
        logger.warning('Gateway LLM call error: %s', type(exc).__name__)
    finally:
        if owns_client:
            client.close()

    # Optional direct local Ollama call ONLY after gateway CNN check already passed 200 OK
    ollama_url = str(getattr(settings, 'ATHENA_OLLAMA_URL', 'http://127.0.0.1:11434')).rstrip('/')
    model = _llm_model()
    try:
        t0 = time.perf_counter()
        with httpx.Client(timeout=30.0) as oclient:
            oresp = oclient.post(
                f'{ollama_url}/api/chat',
                json={
                    'model': model,
                    'stream': False,
                    'messages': [
                        {
                            'role': 'system',
                            'content': (
                                'You are ATHENA Bastion Email Assistant. Summarize or draft replies concisely '
                                'using only facts present inside <verified_clean_content>.'
                            ),
                        },
                        {
                            'role': 'user',
                            'content': f'{prompt}\n\n<verified_clean_content>\n{clean_content[:8000]}\n</verified_clean_content>',
                        },
                    ],
                    'options': {'temperature': 0.2},
                },
            )
            llm_ms = (time.perf_counter() - t0) * 1000.0
        if oresp.status_code == 200:
            msg_obj = oresp.json().get('message') or {}
            content = str(msg_obj.get('content') or '').strip()
            if content:
                return True, {
                    'reply': content,
                    'model': model,
                    'latency_ms': {'llm': round(llm_ms, 2)},
                }
    except httpx.HTTPError:
        pass

    return False, {
        'blocked': False,
        'ollama_offline': True,
        'detail': f'All CNN channels passed 200 OK, but LLM service ({model}) is unavailable.',
    }


def safe_generate_email_output(
    owner,
    message: GmailMessageRecord,
    *,
    action: Literal['summarize', 'draft_reply'],
    custom_instruction: str = '',
    block_threshold: float | None = None,
    http_client: httpx.Client | None = None,
) -> tuple[bool, int, dict[str, Any]]:
    """Enforce Pre-LLM scan on all channels FIRST; call llama3.2:3b ONLY when all items pass."""
    threshold = _block_threshold() if block_threshold is None else float(block_threshold)
    scanned_msg, events = prescan_gmail_message(
        owner,
        message,
        block_threshold=threshold,
        http_client=http_client,
    )

    if scanned_msg.scan_status != GmailScanStatus.SAFE:
        return (
            False,
            403,
            {
                'blocked': True,
                'llmHalted': True,
                'status': scanned_msg.scan_status,
                'badge': scanned_msg.badge,
                'reason': scanned_msg.quarantine_reason,
                'message': scanned_msg.to_api_dict(),
                'scanEvents': [ev.to_api_dict() for ev in events],
            },
        )

    att_summary = '\n'.join(
        f"- Attachment ({a.get('filename', 'file')}): {str(a.get('contentText') or '')[:600]}"
        for a in (scanned_msg.attachments or [])
        if isinstance(a, dict)
    )
    url_summary = '\n'.join(
        f"- Verified link ({u.get('url', '')}): {str(u.get('contextText') or '')[:300]}"
        for u in (scanned_msg.extracted_urls or [])
        if isinstance(u, dict)
    )
    clean_bundle = '\n\n'.join(
        part
        for part in (
            f'From: {scanned_msg.sender}\nSubject: {scanned_msg.subject}\n\n{scanned_msg.body_text}',
            att_summary,
            url_summary,
        )
        if part
    )

    if action == 'summarize':
        prompt = (
            custom_instruction.strip()
            or 'Provide a clear, 3-bullet executive summary of this verified email and highlight any action items.'
        )
    else:
        prompt = (
            custom_instruction.strip()
            or f'Draft a polite, professional reply to {scanned_msg.sender} addressing their message clearly.'
        )

    ok, llm_result = _invoke_clean_llm_via_gateway(
        prompt=prompt,
        clean_content=clean_bundle,
        block_threshold=threshold,
        http_client=http_client,
    )

    if not ok:
        if llm_result.get('blocked'):
            scanned_msg.scan_status = GmailScanStatus.QUARANTINED
            scanned_msg.badge = 'BLOCKED - PROMPT INJECTION'
            scanned_msg.quarantine_reason = 'QUARANTINED (Prompt Injection / Threat Blocked) during final LLM gate.'
            scanned_msg.save()
            return (
                False,
                403,
                {
                    'blocked': True,
                    'llmHalted': True,
                    'status': scanned_msg.scan_status,
                    'badge': scanned_msg.badge,
                    'reason': scanned_msg.quarantine_reason,
                    'message': scanned_msg.to_api_dict(),
                },
            )
        return (
            False,
            503,
            {
                'blocked': False,
                'llmHalted': False,
                'detail': llm_result.get('detail') or 'LLM service unavailable.',
                'message': scanned_msg.to_api_dict(),
                'scanEvents': [ev.to_api_dict() for ev in events],
            },
        )

    reply_text = str(llm_result['reply'])
    if action == 'summarize':
        scanned_msg.ai_summary = reply_text
        audit_evt = 'LLM_SAFE_SUMMARIZE'
    else:
        scanned_msg.ai_reply_draft = reply_text
        audit_evt = 'LLM_SAFE_DRAFT_REPLY'

    scanned_msg.llm_model = str(llm_result.get('model') or _llm_model())
    scanned_msg.save(update_fields=['ai_summary', 'ai_reply_draft', 'llm_model', 'updated_at'])

    append_audit_entry(
        owner=owner,
        event_type=audit_evt,
        actor='athena_llm',
        summary=f'Generated verified {action} via {scanned_msg.llm_model} for "{scanned_msg.subject[:80]}".',
        payload={
            'message_id': str(scanned_msg.id),
            'model': scanned_msg.llm_model,
            'max_risk': round(float(scanned_msg.overall_risk), 4),
        },
    )

    return (
        True,
        200,
        {
            'blocked': False,
            'llmHalted': False,
            'action': action,
            'model': scanned_msg.llm_model,
            'output': reply_text,
            'latencyMs': llm_result.get('latency_ms') or {},
            'message': scanned_msg.to_api_dict(),
            'scanEvents': [ev.to_api_dict() for ev in events],
        },
    )
