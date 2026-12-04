from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid

from django.conf import settings
from django.contrib.auth import get_user_model
from django.http import HttpResponse, StreamingHttpResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .audit import append_audit_entry
from .bastion import (
    build_snapshot,
    ensure_bastion_initialized,
    execute_bastion_remediation,
    get_pinned_hashes,
    reset_bastion_session,
    resolve_bastion_approval,
    stream_chat_events,
    _sync_manifest_with_rbac,
)
from .models import BastionEventRecord, Severity, ToolManifest

User = get_user_model()

VALID_VERDICTS = {'ALLOW', 'DENY', 'ASK'}
VALID_POLICY_TOOLS = {'read_doc', 'summarize_text', 'read_env', 'send_email'}


class BastionBootstrapView(APIView):
    """Issues a workspace operator API token for the ATHENA Bastion frontend when enabled."""

    permission_classes = [AllowAny]
    throttle_scope = 'auth'
    serializer_class = None

    @extend_schema(
        summary='Bootstrap operator session token for frontend UI',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def post(self, request):
        if not getattr(settings, 'GUARD_ALLOW_PUBLIC_BOOTSTRAP', False):
            return Response(
                {'detail': 'Public bootstrap is disabled. Authenticate via /api/auth/token/.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        if request.user and request.user.is_authenticated:
            user = request.user
        else:
            user, created = User.objects.get_or_create(username='athena_operator')
            if created:
                user.set_unusable_password()
                user.save(update_fields=['password'])

        ensure_bastion_initialized(user)
        token, _ = Token.objects.get_or_create(user=user)
        return Response({'username': user.username, 'token': token.key})


class BastionSnapshotView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='Get full ATHENA Bastion firewall snapshot', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        return Response(build_snapshot(request.user))


class BastionChatView(APIView):
    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    throttle_scope = 'evaluate'
    serializer_class = None

    @extend_schema(
        summary='Stream Bastion firewall checks and assistant response (SSE)',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.STR},
    )
    def post(self, request):
        uploaded_file = request.FILES.get('file')
        source_url = str(request.data.get('sourceUrl') or request.data.get('source_url') or '').strip()
        attachment_text = request.data.get('attachmentText') or request.data.get('attachment_text')
        if attachment_text is not None:
            attachment_text = str(attachment_text)

        prompt = str(request.data.get('prompt') or '').strip()
        if not prompt:
            if uploaded_file is not None or source_url or attachment_text:
                prompt = 'Inspect and summarize the attached content.'
            else:
                return Response({'detail': 'prompt is required.'}, status=status.HTTP_400_BAD_REQUEST)

        attachment = request.data.get('attachment')
        if attachment is not None:
            attachment = str(attachment)
        elif uploaded_file is not None:
            attachment = uploaded_file.name
        elif source_url:
            attachment = source_url

        raw_opts = request.data.get('opts') or {}
        if isinstance(raw_opts, str):
            try:
                raw_opts = json.loads(raw_opts)
            except ValueError:
                raw_opts = {}
        opts = raw_opts if isinstance(raw_opts, dict) else {}

        response = StreamingHttpResponse(
            stream_chat_events(
                owner=request.user,
                prompt=prompt,
                attachment=attachment,
                opts=opts,
                uploaded_file=uploaded_file,
                source_url=source_url or None,
                attachment_text=attachment_text,
            ),
            content_type='text/event-stream',
        )
        response['Cache-Control'] = 'no-cache'
        response['X-Accel-Buffering'] = 'no'
        return response


class BastionTamperDemoView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_scope = 'evaluate'
    serializer_class = None

    @extend_schema(
        summary='Stream MCP schema rug-pull tamper demo (SSE)',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.STR},
    )
    def post(self, request):
        response = StreamingHttpResponse(
            stream_chat_events(
                owner=request.user,
                prompt='Simulate MCP tool schema tamper',
                attachment=None,
                opts={'scenarioHint': 'mcp_tamper'},
            ),
            content_type='text/event-stream',
        )
        response['Cache-Control'] = 'no-cache'
        response['X-Accel-Buffering'] = 'no'
        return response


class BastionApprovalView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(
        summary='Approve or reject a pending HITL Bastion event',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def post(self, request, event_id: str):
        decision = str(request.data.get('decision') or '').lower()
        if decision not in ('approve', 'reject'):
            return Response(
                {'detail': 'decision must be "approve" or "reject".'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            result = resolve_bastion_approval(request.user, event_id, decision)
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_404_NOT_FOUND)
        return Response(result)


class BastionRemediationView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(
        summary='Execute secret rotation or manifest re-pinning remediation',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def post(self, request, entry_id: str):
        try:
            updated = execute_bastion_remediation(request.user, entry_id)
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_404_NOT_FOUND)
        return Response(updated)


class BastionPolicyView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='Get RBAC policy and canary tripwires', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        cfg = ensure_bastion_initialized(request.user)
        return Response({'rbac': cfg.rbac_policy, 'canaries': cfg.canary_rules})

    @extend_schema(
        summary='Update RBAC policy and/or canary tripwires',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def patch(self, request):
        cfg = ensure_bastion_initialized(request.user)
        rbac_patch = request.data.get('rbac')
        canaries_patch = request.data.get('canaries')

        if rbac_patch is not None:
            if not isinstance(rbac_patch, dict):
                return Response({'detail': 'rbac must be an object.'}, status=status.HTTP_400_BAD_REQUEST)
            next_rbac = dict(cfg.rbac_policy or {})
            for tool, verdict in rbac_patch.items():
                if tool not in VALID_POLICY_TOOLS or verdict not in VALID_VERDICTS:
                    return Response(
                        {'detail': f'Invalid policy entry for {tool}: {verdict}'},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                next_rbac[tool] = verdict
                manifest = ToolManifest.objects.filter(owner=request.user, tool_name=tool).first()
                if manifest:
                    _sync_manifest_with_rbac(manifest, verdict)
            cfg.rbac_policy = next_rbac

        if canaries_patch is not None:
            if not isinstance(canaries_patch, list):
                return Response({'detail': 'canaries must be a list.'}, status=status.HTTP_400_BAD_REQUEST)
            cfg.canary_rules = [
                {
                    'id': str(c.get('id') or uuid.uuid4().hex[:8]),
                    'pattern': str(c.get('pattern') or ''),
                    'label': str(c.get('label') or ''),
                    'description': str(c.get('description') or ''),
                    'enabled': bool(c.get('enabled', True)),
                }
                for c in canaries_patch
                if isinstance(c, dict)
            ]

        cfg.save(update_fields=['rbac_policy', 'canary_rules', 'updated_at'])
        append_audit_entry(
            owner=request.user,
            event_type='POLICY_UPDATED',
            summary='Updated Bastion RBAC policy or canary tripwire rules.',
            payload={'rbac': cfg.rbac_policy, 'canaries': cfg.canary_rules},
        )
        return Response({'rbac': cfg.rbac_policy, 'canaries': cfg.canary_rules})


class BastionMcpHashesView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='List pinned MCP tool SHA-256 hashes', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        return Response(get_pinned_hashes(request.user))


class BastionAuditView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='List Bastion audit log entries', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        ensure_bastion_initialized(request.user)
        events = BastionEventRecord.objects.filter(owner=request.user, hidden=False).order_by('-ts', '-created_at')[:100]
        return Response([e.to_audit_entry_dict() for e in events])

    @extend_schema(summary='Clear Bastion audit feed (preserves immutable hash chain)', responses={204: None})
    def delete(self, request):
        BastionEventRecord.objects.filter(owner=request.user, hidden=False).update(hidden=True)
        append_audit_entry(
            owner=request.user,
            event_type='AUDIT_VIEW_CLEARED',
            summary='Cleared Bastion UI audit feed (hash-chained audit log preserved).',
            payload={},
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


class BastionAuditExportView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='Export Bastion audit log as JSONL', responses={200: OpenApiTypes.STR})
    def get(self, request):
        ensure_bastion_initialized(request.user)
        events = BastionEventRecord.objects.filter(owner=request.user, hidden=False).order_by('ts', 'created_at')
        import json
        lines = [json.dumps(e.to_audit_entry_dict()) for e in events]
        content = '\n'.join(lines)
        return HttpResponse(content, content_type='application/x-ndjson; charset=utf-8')


class BastionSubsystemsView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(
        summary='Update Bastion subsystem toggles',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def put(self, request):
        cfg = ensure_bastion_initialized(request.user)
        for field, key in (
            ('core_engine', 'coreEngine'),
            ('smart_sync', 'smartSync'),
            ('shield_guard', 'shieldGuard'),
        ):
            if key in request.data:
                setattr(cfg, field, bool(request.data[key]))
        cfg.save(update_fields=['core_engine', 'smart_sync', 'shield_guard', 'updated_at'])
        return Response({
            'coreEngine': cfg.core_engine,
            'smartSync': cfg.smart_sync,
            'shieldGuard': cfg.shield_guard,
        })


class BastionShieldView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(
        summary='Toggle Master Bastion Shield ON/OFF',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def put(self, request):
        cfg = ensure_bastion_initialized(request.user)
        if 'enabled' not in request.data:
            return Response({'detail': 'enabled boolean is required.'}, status=status.HTTP_400_BAD_REQUEST)
        cfg.shield_enabled = bool(request.data['enabled'])
        cfg.save(update_fields=['shield_enabled', 'updated_at'])
        append_audit_entry(
            owner=request.user,
            event_type='SHIELD_TOGGLED',
            summary=f'Master Bastion Shield turned {"ON" if cfg.shield_enabled else "OFF"}.',
            payload={'enabled': cfg.shield_enabled},
        )
        return Response({'enabled': cfg.shield_enabled})


class BastionSessionResetView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(
        summary='Reset Bastion session taint and MCP hashes',
        request=OpenApiTypes.OBJECT,
        responses={200: OpenApiTypes.OBJECT},
    )
    def post(self, request):
        return Response(reset_bastion_session(request.user))


def _verify_broker_hmac(request) -> bool:
    secret = os.environ.get('ATHENA_BROKER_SHARED_SECRET', '').strip()
    sig = request.META.get('HTTP_X_ATHENA_BROKER_SIG', '').strip()
    ts_raw = request.META.get('HTTP_X_ATHENA_BROKER_TIMESTAMP', '').strip()
    req_id = request.META.get('HTTP_X_ATHENA_REQUEST_ID', '').strip()
    if not secret or not sig or not ts_raw or not req_id:
        return False
    try:
        ts = int(ts_raw)
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > 300:
        return False
    expected = hmac.new(secret.encode('utf-8'), f'{ts_raw}:{req_id}'.encode('utf-8'), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


def _resolve_telemetry_actor(request):
    if request.user and request.user.is_authenticated:
        return request.user
    remote_addr = (request.META.get('REMOTE_ADDR') or '').strip()
    is_loopback = remote_addr in ('127.0.0.1', '::1', 'localhost')
    if _verify_broker_hmac(request) or (getattr(settings, 'DEBUG', False) and is_loopback):
        user, created = User.objects.get_or_create(username='athena_operator')
        if created:
            user.set_unusable_password()
            user.save(update_fields=['password'])
        return user
    return None


class BrokerTelemetryEventsView(APIView):
    """Ingests structured routing & audit events from athena_broker (/api/events/)."""

    permission_classes = [AllowAny]
    serializer_class = None

    @extend_schema(
        summary='Ingest broker audit event',
        request=OpenApiTypes.OBJECT,
        responses={201: OpenApiTypes.OBJECT},
    )
    def post(self, request):
        owner = _resolve_telemetry_actor(request)
        if owner is None:
            return Response({'detail': 'Authentication or valid broker HMAC required.'}, status=status.HTTP_401_UNAUTHORIZED)

        data = request.data if isinstance(request.data, dict) else {}
        event_type = str(data.get('event_type') or 'BROKER_EVENT')[:64]
        req_id = str(data.get('request_id') or '')[:64]
        decision = str(data.get('decision') or 'allow')[:32]
        entry = append_audit_entry(
            owner=owner,
            event_type=event_type.upper(),
            actor='athena_broker',
            summary=f'Broker event {event_type} ({decision}) req={req_id}',
            payload=data,
        )
        return Response({'status': 'recorded', 'audit_id': str(entry.id)}, status=status.HTTP_201_CREATED)


class HoneypotTelemetryEventsView(APIView):
    """Ingests deflection & decoy telemetry events from broker/honeypot (/api/honeypot/events/)."""

    permission_classes = [AllowAny]
    serializer_class = None

    @extend_schema(
        summary='Ingest honeypot or broker-deflection telemetry event',
        request=OpenApiTypes.OBJECT,
        responses={201: OpenApiTypes.OBJECT},
    )
    def post(self, request):
        owner = _resolve_telemetry_actor(request)
        if owner is None:
            return Response({'detail': 'Authentication or valid broker HMAC required.'}, status=status.HTTP_401_UNAUTHORIZED)

        from .alerts import emit_alert

        data = request.data if isinstance(request.data, dict) else {}
        event_type = str(data.get('event_type') or 'HONEYPOT_EVENT')[:64]
        source_ip = str(data.get('source_ip') or data.get('client_ip') or 'unknown')[:64]
        canary = bool(data.get('canary_triggered', False))
        mitre_id = str(data.get('mitre_id') or '')
        reason = str(data.get('reason') or data.get('protocol') or event_type)[:200]

        entry = append_audit_entry(
            owner=owner,
            event_type=event_type.upper(),
            actor='athena_honeypot',
            summary=f'Honeypot telemetry [{event_type}] src={source_ip} reason={reason}',
            payload=data,
        )
        emit_alert(
            owner=owner,
            event_type=event_type.upper(),
            severity=Severity.CRITICAL if canary else Severity.HIGH,
            title=f'Honeypot telemetry: {event_type}',
            message=f'Source {source_ip} ({reason})' + (f' [MITRE {mitre_id}]' if mitre_id else ''),
            metadata={'audit_id': str(entry.id), 'canary_triggered': canary, 'mitre_id': mitre_id},
        )
        return Response({'status': 'recorded', 'audit_id': str(entry.id)}, status=status.HTTP_201_CREATED)
