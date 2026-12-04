from __future__ import annotations

from typing import Any

from django.db import transaction
from django.utils import timezone

from .models import AuditLogEntry, Incident

GENESIS_HASH = '0' * 64


def append_audit_entry(
    *,
    owner,
    event_type: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    incident: Incident | None = None,
    actor: str | None = None,
) -> AuditLogEntry:
    """Append a hash-chained immutable entry to the audit log."""
    actor_name = actor or (getattr(owner, 'username', None) or 'system')
    incident_snap = str(incident.id) if incident else ''
    payload_data = payload or {}
    now = timezone.now().replace(microsecond=0)

    with transaction.atomic():
        last = (
            AuditLogEntry.objects.select_for_update()
            .order_by('-sequence_number')
            .first()
        )
        seq = (last.sequence_number + 1) if last else 1
        prev_hash = last.entry_hash if last else GENESIS_HASH
        entry_hash = AuditLogEntry.compute_hash(
            sequence_number=seq,
            prev_hash=prev_hash,
            event_type=event_type,
            actor=actor_name,
            incident_id_snapshot=incident_snap,
            summary=summary,
            payload=payload_data,
            created_at_iso=now.isoformat(),
        )
        return AuditLogEntry.objects.create(
            sequence_number=seq,
            owner=owner,
            incident=incident,
            incident_id_snapshot=incident_snap,
            event_type=event_type,
            actor=actor_name,
            summary=summary,
            payload=payload_data,
            created_at=now,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )


def verify_audit_chain() -> dict[str, Any]:
    """Verify the entire append-only audit log hash chain from genesis."""
    entries = AuditLogEntry.objects.order_by('sequence_number')
    expected_prev = GENESIS_HASH
    expected_seq = 1
    checked = 0

    for entry in entries:
        checked += 1
        if entry.sequence_number != expected_seq:
            return {
                'valid': False,
                'entries_checked': checked,
                'broken_at_sequence': entry.sequence_number,
                'reason': f'Expected sequence {expected_seq}, got {entry.sequence_number}',
            }
        if entry.prev_hash != expected_prev:
            return {
                'valid': False,
                'entries_checked': checked,
                'broken_at_sequence': entry.sequence_number,
                'reason': 'Previous hash mismatch',
            }
        recomputed = AuditLogEntry.compute_hash(
            sequence_number=entry.sequence_number,
            prev_hash=entry.prev_hash,
            event_type=entry.event_type,
            actor=entry.actor,
            incident_id_snapshot=entry.incident_id_snapshot,
            summary=entry.summary,
            payload=entry.payload,
            created_at_iso=entry.created_at.isoformat(),
        )
        if recomputed != entry.entry_hash:
            return {
                'valid': False,
                'entries_checked': checked,
                'broken_at_sequence': entry.sequence_number,
                'reason': 'Entry hash mismatch (record tampered)',
            }
        expected_prev = entry.entry_hash
        expected_seq += 1

    return {
        'valid': True,
        'entries_checked': checked,
        'latest_hash': expected_prev,
    }
