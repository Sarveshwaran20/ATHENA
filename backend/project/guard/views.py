from __future__ import annotations

from django.http import StreamingHttpResponse
from django.utils import timezone
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import generics, status, viewsets
from rest_framework.authtoken.models import Token
from rest_framework.decorators import action
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .adapters import get_adapters_health
from .alerts import emit_alert, stream_alerts_sse
from .audit import append_audit_entry, verify_audit_chain
from .detection import analyze_extracted_content
from .gatekeeper import evaluate_tool_action
from .honeypot_engine import record_canary_trigger
from .ingestion import ingest_raw_text, ingest_uploaded_file, ingest_url
from .models import (
    ApprovalRequest,
    ApprovalStatus,
    AuditLogEntry,
    CanaryToken,
    ContentScan,
    GuardSession,
    Incident,
    IncidentStatus,
    IntegrityStatus,
    ScanFinding,
    ScanStatus,
    SecurityAlert,
    Severity,
    SimulatedOutbox,
    ToolActionRequest,
    ToolManifest,
    compute_manifest_hash,
)
from .permissions import IsOwner
from .serializers import (
    ApprovalDecisionInputSerializer,
    ApprovalRequestSerializer,
    AuditLogEntrySerializer,
    CanaryTokenSerializer,
    ContentScanCreateSerializer,
    ContentScanSerializer,
    DecoyVerifyInputSerializer,
    IncidentSerializer,
    SecurityAlertSerializer,
    SimulatedOutboxSerializer,
    ToolActionEvaluateSerializer,
    ToolActionRequestSerializer,
    ToolManifestSerializer,
    UserRegisterSerializer,
)


def _get_client_ip(request) -> str | None:
    xff = request.META.get('HTTP_X_FORWARDED_FOR')
    if xff:
        return xff.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


class HealthView(APIView):
    permission_classes = [AllowAny]

    @extend_schema(summary='Service and AI/LLM/Honeypot adapter health check', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        raw_health = get_adapters_health()
        safe_health = {
            slot: {
                'loaded': info['loaded'],
                'status': info['status'],
                'fallback_mode': info['fallback_mode'],
            }
            for slot, info in raw_health.items()
        }
        return Response({'status': 'ok', 'adapters': safe_health})


class RegisterView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'

    @extend_schema(
        request=UserRegisterSerializer,
        responses={201: OpenApiTypes.OBJECT},
        summary='Register user and obtain API token',
    )
    def post(self, request):
        serializer = UserRegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        token, _ = Token.objects.get_or_create(user=user)
        return Response(
            {'username': user.username, 'token': token.key},
            status=status.HTTP_201_CREATED,
        )


class ToolManifestViewSet(viewsets.ModelViewSet):
    serializer_class = ToolManifestSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return ToolManifest.objects.none()
        return ToolManifest.objects.filter(owner=self.request.user)

    def perform_create(self, serializer):
        tool = serializer.save(owner=self.request.user)
        append_audit_entry(
            owner=self.request.user,
            event_type='TOOL_REGISTERED',
            summary=f'Registered tool manifest "{tool.tool_name}@{tool.version}".',
            payload={'tool_name': tool.tool_name, 'manifest_hash': tool.manifest_hash},
        )

    def perform_update(self, serializer):
        instance: ToolManifest = self.get_object()
        old_hash = instance.manifest_hash
        updated = serializer.save()
        new_hash = compute_manifest_hash(
            updated.tool_name,
            updated.version,
            updated.schema_definition,
            updated.description,
        )
        updated.previous_hash = old_hash
        updated.manifest_hash = new_hash
        updated.integrity_status = IntegrityStatus.TRUSTED
        updated.save(update_fields=['previous_hash', 'manifest_hash', 'integrity_status', 'updated_at'])
        append_audit_entry(
            owner=self.request.user,
            event_type='TOOL_MANIFEST_UPDATED',
            summary=f'Explicitly updated baseline manifest for "{updated.tool_name}".',
            payload={'tool_name': updated.tool_name, 'old_hash': old_hash, 'new_hash': new_hash},
        )


class ContentScanViewSet(viewsets.GenericViewSet, generics.ListAPIView, generics.RetrieveAPIView):
    serializer_class = ContentScanSerializer
    permission_classes = [IsAuthenticated, IsOwner]
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    throttle_scope = 'scan'

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return ContentScan.objects.none()
        return ContentScan.objects.filter(owner=self.request.user).prefetch_related('findings')

    @extend_schema(request=ContentScanCreateSerializer, responses=ContentScanSerializer)
    def create(self, request):
        serializer = ContentScanCreateSerializer(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        session = None
        if data.get('session_id'):
            session, _ = GuardSession.objects.get_or_create(
                owner=request.user,
                external_session_id=data['session_id'][:128],
                defaults={'label': f"Session {data['session_id'][:40]}"},
            )

        incident = None
        if data.get('incident_id'):
            incident = Incident.objects.filter(owner=request.user, id=data['incident_id']).first()

        redirect_chain: list[str] = []
        source_url = ''

        if 'file' in data and data['file'] is not None:
            extracted, digest = ingest_uploaded_file(data['file'], declared_type=data.get('source_type', ''))
        elif data.get('url'):
            source_url = data['url']
            extracted, digest, redirect_chain = ingest_url(source_url)
        else:
            extracted, digest = ingest_raw_text(
                data['text'],
                source_type=data.get('source_type') or 'raw_text',
                source_name=data.get('source_name') or 'raw_input',
            )

        detection = analyze_extracted_content(extracted, redirect_chain=redirect_chain)

        if incident is None and detection.status in (ScanStatus.SUSPICIOUS, ScanStatus.MALICIOUS, ScanStatus.UNVERIFIED):
            sev = Severity.CRITICAL if detection.risk_score >= 85 else (
                Severity.HIGH if detection.risk_score >= 65 else Severity.MEDIUM
            )
            incident = Incident.objects.create(
                owner=request.user,
                session=session,
                title=f'Content scan flagged {detection.status}: {extracted.source_name or extracted.source_type}',
                severity=sev,
                status=IncidentStatus.OPEN,
                summary='; '.join(detection.reasons[:4]),
            )

        scan = ContentScan.objects.create(
            owner=request.user,
            session=session,
            incident=incident,
            source_type=extracted.source_type,
            source_name=extracted.source_name[:512],
            source_url=source_url[:2048],
            content_sha256=digest,
            status=detection.status,
            risk_score=detection.risk_score,
            visible_text_preview=extracted.visible_text[:4000],
            hidden_text_preview=extracted.hidden_text[:4000],
            extracted_metadata=extracted.metadata,
            extracted_links=extracted.links[:200],
            extracted_attachments=extracted.attachments[:50],
            reasons=detection.reasons,
            ai_adapter_status=detection.ai_adapter_status,
            ai_fallback_used=detection.ai_fallback_used,
            ai_output=detection.ai_output,
        )

        for finding in detection.findings:
            ScanFinding.objects.create(owner=request.user, scan=scan, **finding)

        append_audit_entry(
            owner=request.user,
            incident=incident,
            event_type='CONTENT_SCANNED',
            summary=f'Scanned {scan.source_type} ({scan.source_name}) -> {scan.status} (risk={scan.risk_score})',
            payload={
                'scan_id': str(scan.id),
                'source_type': scan.source_type,
                'status': scan.status,
                'risk_score': scan.risk_score,
                'finding_count': len(detection.findings),
                'ai_adapter_status': scan.ai_adapter_status,
            },
        )

        if scan.status in (ScanStatus.SUSPICIOUS, ScanStatus.MALICIOUS, ScanStatus.UNVERIFIED):
            emit_alert(
                owner=request.user,
                incident=incident,
                event_type='CONTENT_THREAT_DETECTED',
                severity=Severity.CRITICAL if scan.risk_score >= 85 else (
                    Severity.HIGH if scan.risk_score >= 65 else Severity.MEDIUM
                ),
                title=f'{scan.status} content detected ({scan.source_type})',
                message='; '.join(detection.reasons[:3]),
                metadata={'scan_id': str(scan.id), 'risk_score': scan.risk_score, 'status': scan.status},
            )

        out = ContentScanSerializer(scan, context={'request': request})
        return Response(out.data, status=status.HTTP_201_CREATED)


class ToolActionViewSet(viewsets.GenericViewSet, generics.ListAPIView, generics.RetrieveAPIView):
    serializer_class = ToolActionRequestSerializer
    permission_classes = [IsAuthenticated, IsOwner]
    throttle_scope = 'evaluate'

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return ToolActionRequest.objects.none()
        return (
            ToolActionRequest.objects.filter(owner=self.request.user)
            .select_related('decision', 'approval_request', 'session', 'incident')
            .prefetch_related('content_sources')
        )

    @action(detail=False, methods=['post'], url_path='evaluate')
    @extend_schema(request=ToolActionEvaluateSerializer, responses=ToolActionRequestSerializer)
    def evaluate(self, request):
        serializer = ToolActionEvaluateSerializer(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        outcome = evaluate_tool_action(
            owner=request.user,
            user_request=data['user_request'],
            tool_name=data['tool_name'],
            arguments=data.get('arguments') or {},
            session_id=data.get('session_id') or None,
            content_scan_ids=[str(x) for x in data.get('content_sources') or []],
            inline_sources=data.get('inline_sources') or [],
            received_manifest_hash=data.get('manifest_hash') or '',
            tool_manifest_payload=data.get('tool_manifest'),
            incident_id=str(data['incident_id']) if data.get('incident_id') else None,
        )

        out = ToolActionRequestSerializer(outcome.tool_request, context={'request': request})
        return Response(out.data, status=status.HTTP_201_CREATED)


class ApprovalRequestViewSet(viewsets.GenericViewSet, generics.ListAPIView, generics.RetrieveAPIView):
    serializer_class = ApprovalRequestSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return ApprovalRequest.objects.none()
        return ApprovalRequest.objects.filter(owner=self.request.user).select_related('tool_request', 'incident')

    @action(detail=True, methods=['post'], url_path='decide')
    @extend_schema(request=ApprovalDecisionInputSerializer, responses=ApprovalRequestSerializer)
    def decide(self, request, pk=None):
        approval = self.get_object()
        if approval.status != ApprovalStatus.PENDING:
            return Response(
                {'detail': f'Approval request is already {approval.status}.'},
                status=status.HTTP_409_CONFLICT,
            )

        serializer = ApprovalDecisionInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        act = serializer.validated_data['action']
        note = serializer.validated_data.get('note', '')

        approval.status = ApprovalStatus.APPROVED if act == 'approve' else ApprovalStatus.REJECTED
        approval.decided_by = request.user
        approval.decision_note = note
        approval.decided_at = timezone.now()
        approval.save(update_fields=['status', 'decided_by', 'decision_note', 'decided_at'])

        if approval.incident:
            approval.incident.status = (
                IncidentStatus.RESOLVED if act == 'approve' else IncidentStatus.CONTAINED
            )
            approval.incident.save(update_fields=['status', 'updated_at'])

        append_audit_entry(
            owner=request.user,
            incident=approval.incident,
            event_type='APPROVAL_DECIDED',
            summary=f'User {request.user.username} {approval.status} tool "{approval.tool_request.tool_name}".',
            payload={
                'approval_id': str(approval.id),
                'tool_request_id': str(approval.tool_request_id),
                'status': approval.status,
                'note': note,
            },
        )

        emit_alert(
            owner=request.user,
            incident=approval.incident,
            event_type='APPROVAL_DECIDED',
            severity=Severity.LOW if act == 'approve' else Severity.MEDIUM,
            title=f'Approval {approval.status}: {approval.tool_request.tool_name}',
            message=note or f'Action was {approval.status.lower()} by {request.user.username}.',
            metadata={'approval_id': str(approval.id), 'status': approval.status},
        )

        return Response(ApprovalRequestSerializer(approval).data)


class IncidentViewSet(viewsets.GenericViewSet, generics.ListAPIView, generics.RetrieveAPIView):
    serializer_class = IncidentSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return Incident.objects.none()
        return Incident.objects.filter(owner=self.request.user)

    @extend_schema(responses={200: OpenApiTypes.OBJECT})
    @action(detail=True, methods=['get'], url_path='timeline')
    def timeline(self, request, pk=None):
        incident = self.get_object()
        audit_entries = AuditLogEntry.objects.filter(owner=request.user, incident=incident).order_by('sequence_number')
        scans = ContentScan.objects.filter(owner=request.user, incident=incident).prefetch_related('findings')
        tool_requests = ToolActionRequest.objects.filter(owner=request.user, incident=incident).select_related('decision', 'approval_request')
        canaries = CanaryToken.objects.filter(owner=request.user, incident=incident).prefetch_related('events')
        outbox = SimulatedOutbox.objects.filter(owner=request.user, incident=incident)
        chain_status = verify_audit_chain()

        return Response({
            'incident': IncidentSerializer(incident).data,
            'chain_integrity': chain_status,
            'audit_timeline': AuditLogEntrySerializer(audit_entries, many=True).data,
            'scans': ContentScanSerializer(scans, many=True).data,
            'tool_requests': ToolActionRequestSerializer(tool_requests, many=True).data,
            'canaries': CanaryTokenSerializer(canaries, many=True).data,
            'simulated_outbox': SimulatedOutboxSerializer(outbox, many=True).data,
        })


class SecurityAlertViewSet(viewsets.GenericViewSet, generics.ListAPIView):
    serializer_class = SecurityAlertSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        if getattr(self, 'swagger_fake_view', False):
            return SecurityAlert.objects.none()
        return SecurityAlert.objects.filter(owner=self.request.user)

    @action(detail=True, methods=['post'], url_path='ack')
    def acknowledge(self, request, pk=None):
        alert = self.get_object()
        alert.acknowledged = True
        alert.save(update_fields=['acknowledged'])
        return Response(SecurityAlertSerializer(alert).data)


class AlertStreamView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        summary='Server-Sent Events live security alerts stream',
        parameters=[
            OpenApiParameter(name='since_id', type=int, required=False, description='Resume after alert ID'),
            OpenApiParameter(name='once', type=bool, required=False, description='Flush available alerts and close stream'),
        ],
        responses={200: OpenApiTypes.STR},
    )
    def get(self, request):
        last_id_raw = request.META.get('HTTP_LAST_EVENT_ID') or request.query_params.get('since_id') or '0'
        try:
            last_id = max(0, int(last_id_raw))
        except ValueError:
            last_id = 0

        once = str(request.query_params.get('once', '')).lower() in ('1', 'true', 'yes')
        response = StreamingHttpResponse(
            stream_alerts_sse(owner=request.user, last_event_id=last_id, once=once),
            content_type='text/event-stream',
        )
        response['Cache-Control'] = 'no-cache'
        response['X-Accel-Buffering'] = 'no'
        return response


class CanaryTokenListView(generics.ListAPIView):
    serializer_class = CanaryTokenSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return CanaryToken.objects.filter(owner=self.request.user).prefetch_related('events')


class SimulatedOutboxListView(generics.ListAPIView):
    serializer_class = SimulatedOutboxSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return SimulatedOutbox.objects.filter(owner=self.request.user)


class DecoyCanaryTrapView(APIView):
    """Decoy endpoint that logs any use of a canary token without exposing real data."""

    permission_classes = [AllowAny]
    throttle_scope = 'decoy'
    serializer_class = DecoyVerifyInputSerializer

    def _handle_probe(self, request, token_str: str):
        canary = CanaryToken.objects.filter(token=token_str.strip().upper()).first()
        if canary is not None:
            record_canary_trigger(
                canary=canary,
                source_ip=_get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', ''),
                request_method=request.method,
                request_path=request.path,
                context={
                    'query_params': dict(request.query_params),
                },
            )
        return Response(
            {'error': 'unauthorized', 'detail': 'Invalid or expired credential.'},
            status=status.HTTP_401_UNAUTHORIZED,
        )

    @extend_schema(summary='Decoy canary trap endpoint (GET)', responses={401: OpenApiTypes.OBJECT})
    def get(self, request, token: str):
        return self._handle_probe(request, token)

    @extend_schema(summary='Decoy canary trap endpoint (POST)', responses={401: OpenApiTypes.OBJECT})
    def post(self, request, token: str):
        return self._handle_probe(request, token)


class DecoyVerifyTrapView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'decoy'

    @extend_schema(
        request=DecoyVerifyInputSerializer,
        responses={401: OpenApiTypes.OBJECT},
        summary='Decoy credential verification trap',
    )
    def post(self, request):
        serializer = DecoyVerifyInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token_str = serializer.validated_data['token'].strip().upper()
        canary = CanaryToken.objects.filter(token=token_str).first()
        if canary is not None:
            record_canary_trigger(
                canary=canary,
                source_ip=_get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', ''),
                request_method=request.method,
                request_path=request.path,
                context=serializer.validated_data.get('context') or {},
            )
        return Response(
            {'valid': False, 'detail': 'Credential verification failed.'},
            status=status.HTTP_401_UNAUTHORIZED,
        )


class AuditVerifyView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        summary='Verify append-only SHA-256 hash chain and list user audit entries',
        responses={200: OpenApiTypes.OBJECT},
    )
    def get(self, request):
        chain_result = verify_audit_chain()
        user_entries = AuditLogEntry.objects.filter(owner=request.user).order_by('-sequence_number')[:100]
        return Response({
            'chain': chain_result,
            'entries': AuditLogEntrySerializer(user_entries, many=True).data,
        })
