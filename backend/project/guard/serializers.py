from __future__ import annotations

from django.contrib.auth import get_user_model
from rest_framework import serializers

from .models import (
    ApprovalRequest,
    AuditLogEntry,
    CanaryEvent,
    CanaryToken,
    ContentScan,
    GatekeeperDecision,
    GuardSession,
    Incident,
    ScanFinding,
    SecurityAlert,
    SimulatedOutbox,
    ToolActionRequest,
    ToolManifest,
)

User = get_user_model()


class UserRegisterSerializer(serializers.Serializer):
    username = serializers.CharField(max_length=150)
    password = serializers.CharField(write_only=True, min_length=8)
    email = serializers.EmailField(required=False, allow_blank=True)

    def validate_username(self, value: str) -> str:
        if User.objects.filter(username=value).exists():
            raise serializers.ValidationError('Username already exists.')
        return value

    def create(self, validated_data):
        return User.objects.create_user(
            username=validated_data['username'],
            password=validated_data['password'],
            email=validated_data.get('email', ''),
        )


class ToolManifestSerializer(serializers.ModelSerializer):
    class Meta:
        model = ToolManifest
        fields = [
            'id',
            'tool_name',
            'version',
            'description',
            'risk_tier',
            'allowed_by_default',
            'requires_approval',
            'schema_definition',
            'manifest_hash',
            'previous_hash',
            'integrity_status',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'manifest_hash', 'previous_hash', 'integrity_status', 'created_at', 'updated_at']


class ScanFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanFinding
        fields = [
            'id',
            'rule_id',
            'category',
            'severity',
            'title',
            'description',
            'evidence',
            'location',
            'created_at',
        ]


class ContentScanSerializer(serializers.ModelSerializer):
    findings = ScanFindingSerializer(many=True, read_only=True)

    class Meta:
        model = ContentScan
        fields = [
            'id',
            'session',
            'incident',
            'source_type',
            'source_name',
            'source_url',
            'content_sha256',
            'status',
            'risk_score',
            'visible_text_preview',
            'hidden_text_preview',
            'extracted_metadata',
            'extracted_links',
            'extracted_attachments',
            'reasons',
            'ai_adapter_status',
            'ai_fallback_used',
            'ai_output',
            'findings',
            'created_at',
        ]


class ContentScanCreateSerializer(serializers.Serializer):
    text = serializers.CharField(required=False, allow_blank=False)
    url = serializers.URLField(required=False, max_length=2048)
    file = serializers.FileField(required=False)
    source_type = serializers.CharField(required=False, allow_blank=True, max_length=32)
    source_name = serializers.CharField(required=False, allow_blank=True, max_length=512)
    session_id = serializers.CharField(required=False, allow_blank=True, max_length=128)
    incident_id = serializers.UUIDField(required=False)

    def validate(self, attrs):
        has_text = 'text' in attrs and attrs['text'] is not None
        has_url = 'url' in attrs and bool(attrs['url'])
        has_file = 'file' in attrs and attrs['file'] is not None
        if sum([has_text, has_url, has_file]) != 1:
            raise serializers.ValidationError('Provide exactly one of: text, url, or file.')

        user = self.context['request'].user
        if attrs.get('incident_id'):
            if not Incident.objects.filter(owner=user, id=attrs['incident_id']).exists():
                raise serializers.ValidationError({'incident_id': 'Incident not found for this user.'})
        return attrs


class ToolActionEvaluateSerializer(serializers.Serializer):
    session_id = serializers.CharField(required=False, allow_blank=True, max_length=128)
    incident_id = serializers.UUIDField(required=False)
    user_request = serializers.CharField()
    tool_name = serializers.CharField(max_length=128)
    arguments = serializers.JSONField(required=False, default=dict)
    content_sources = serializers.ListField(
        child=serializers.UUIDField(),
        required=False,
        default=list,
    )
    inline_sources = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        default=list,
    )
    manifest_hash = serializers.CharField(required=False, allow_blank=True, max_length=64)
    tool_manifest = serializers.JSONField(required=False)

    def validate_arguments(self, value):
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise serializers.ValidationError('arguments must be a JSON object.')
        return value

    def validate(self, attrs):
        user = self.context['request'].user
        if attrs.get('incident_id'):
            if not Incident.objects.filter(owner=user, id=attrs['incident_id']).exists():
                raise serializers.ValidationError({'incident_id': 'Incident not found for this user.'})

        scan_ids = attrs.get('content_sources') or []
        if scan_ids:
            owned_count = ContentScan.objects.filter(owner=user, id__in=scan_ids).count()
            if owned_count != len(set(scan_ids)):
                raise serializers.ValidationError({'content_sources': 'One or more content_sources not found for this user.'})
        return attrs


class GatekeeperDecisionSerializer(serializers.ModelSerializer):
    class Meta:
        model = GatekeeperDecision
        fields = [
            'id',
            'decision',
            'reason',
            'risk_score',
            'intent_aligned',
            'untrusted_influence',
            'manifest_tampered',
            'unknown_tool',
            'decoy_deployed',
            'decoy_response',
            'llm_adapter_status',
            'fallback_used',
            'matched_rules',
            'created_at',
        ]


class ApprovalRequestSerializer(serializers.ModelSerializer):
    tool_name = serializers.CharField(source='tool_request.tool_name', read_only=True)
    arguments = serializers.JSONField(source='tool_request.arguments', read_only=True)
    user_request = serializers.CharField(source='tool_request.user_request', read_only=True)

    class Meta:
        model = ApprovalRequest
        fields = [
            'id',
            'tool_request',
            'incident',
            'tool_name',
            'user_request',
            'arguments',
            'status',
            'reason',
            'decided_by',
            'decision_note',
            'decided_at',
            'created_at',
        ]


class ApprovalDecisionInputSerializer(serializers.Serializer):
    action = serializers.ChoiceField(choices=['approve', 'reject'])
    note = serializers.CharField(required=False, allow_blank=True, default='')


class ToolActionRequestSerializer(serializers.ModelSerializer):
    decision = GatekeeperDecisionSerializer(read_only=True)
    approval_request = ApprovalRequestSerializer(read_only=True)

    class Meta:
        model = ToolActionRequest
        fields = [
            'id',
            'session',
            'incident',
            'user_request',
            'tool_name',
            'arguments',
            'content_sources',
            'inline_sources',
            'received_manifest_hash',
            'decision',
            'approval_request',
            'created_at',
        ]


class CanaryEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = CanaryEvent
        fields = [
            'id',
            'canary_token',
            'incident',
            'source_ip',
            'user_agent',
            'request_method',
            'request_path',
            'context',
            'created_at',
        ]


class CanaryTokenSerializer(serializers.ModelSerializer):
    events = CanaryEventSerializer(many=True, read_only=True)

    class Meta:
        model = CanaryToken
        fields = [
            'id',
            'incident',
            'tool_request',
            'token',
            'decoy_type',
            'decoy_payload',
            'honeypot_adapter_status',
            'triggered_count',
            'last_triggered_at',
            'events',
            'created_at',
        ]


class SimulatedOutboxSerializer(serializers.ModelSerializer):
    class Meta:
        model = SimulatedOutbox
        fields = [
            'id',
            'incident',
            'canary_token',
            'intended_recipient',
            'subject',
            'decoy_body',
            'blocked_reason',
            'outbound_blocked',
            'created_at',
        ]


class SecurityAlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityAlert
        fields = [
            'id',
            'incident',
            'event_type',
            'severity',
            'title',
            'message',
            'metadata',
            'acknowledged',
            'created_at',
        ]


class AuditLogEntrySerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditLogEntry
        fields = [
            'id',
            'sequence_number',
            'incident',
            'event_type',
            'actor',
            'summary',
            'payload',
            'prev_hash',
            'entry_hash',
            'created_at',
        ]


class IncidentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Incident
        fields = [
            'id',
            'session',
            'title',
            'severity',
            'status',
            'summary',
            'created_at',
            'updated_at',
        ]


class DecoyVerifyInputSerializer(serializers.Serializer):
    token = serializers.CharField(max_length=128)
    context = serializers.JSONField(required=False, default=dict)
