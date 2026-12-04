from __future__ import annotations

import json
import time
from typing import Any, Iterator

from django.db.models import QuerySet

from .models import Incident, SecurityAlert, Severity


def emit_alert(
    *,
    owner,
    event_type: str,
    severity: str,
    title: str,
    message: str,
    incident: Incident | None = None,
    metadata: dict[str, Any] | None = None,
) -> SecurityAlert:
    """Persist a SecurityAlert for REST listing and live SSE streaming."""
    return SecurityAlert.objects.create(
        owner=owner,
        incident=incident,
        event_type=event_type,
        severity=severity or Severity.MEDIUM,
        title=title[:255],
        message=message,
        metadata=metadata or {},
    )


def format_sse_event(alert: SecurityAlert) -> str:
    payload = {
        'id': alert.id,
        'incident_id': str(alert.incident_id) if alert.incident_id else None,
        'event_type': alert.event_type,
        'severity': alert.severity,
        'title': alert.title,
        'message': alert.message,
        'metadata': alert.metadata,
        'acknowledged': alert.acknowledged,
        'created_at': alert.created_at.isoformat(),
    }
    return f'id: {alert.id}\nevent: {alert.event_type}\ndata: {json.dumps(payload)}\n\n'


def stream_alerts_sse(
    *,
    owner,
    last_event_id: int = 0,
    once: bool = False,
    max_duration_seconds: float = 25.0,
    poll_interval_seconds: float = 0.75,
) -> Iterator[str]:
    """Yield Server-Sent Events for alerts owned by the authenticated user."""
    cursor = last_event_id
    started = time.monotonic()

    # Initial comment confirms stream connection immediately
    yield ': connected\n\n'

    while True:
        qs: QuerySet[SecurityAlert] = SecurityAlert.objects.filter(
            owner=owner,
            id__gt=cursor,
        ).order_by('id')

        sent_any = False
        for alert in qs:
            cursor = alert.id
            sent_any = True
            yield format_sse_event(alert)

        if once:
            break

        if time.monotonic() - started >= max_duration_seconds:
            yield ': stream-timeout-reconnect\n\n'
            break

        if not sent_any:
            yield ': heartbeat\n\n'

        time.sleep(poll_interval_seconds)
