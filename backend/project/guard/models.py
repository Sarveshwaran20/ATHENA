from __future__ import annotations

import base64
import hashlib
import json
import uuid

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone


class Severity(models.TextChoices):
    LOW = 'LOW', 'Low'
    MEDIUM = 'MEDIUM', 'Medium'
    HIGH = 'HIGH', 'High'
    CRITICAL = 'CRITICAL', 'Critical'


class ScanStatus(models.TextChoices):
    SAFE = 'SAFE', 'Safe'
    SUSPICIOUS = 'SUSPICIOUS', 'Suspicious'
    MALICIOUS = 'MALICIOUS', 'Malicious'
    UNVERIFIED = 'UNVERIFIED', 'Unverified'


class DecisionType(models.TextChoices):
    ALLOW = 'ALLOW', 'Allow'
    BLOCK = 'BLOCK', 'Block'
    REQUIRE_APPROVAL = 'REQUIRE_APPROVAL', 'Require Approval'


class ApprovalStatus(models.TextChoices):
    PENDING = 'PENDING', 'Pending'
    APPROVED = 'APPROVED', 'Approved'
    REJECTED = 'REJECTED', 'Rejected'


class IncidentStatus(models.TextChoices):
    OPEN = 'OPEN', 'Open'
    AWAITING_APPROVAL = 'AWAITING_APPROVAL', 'Awaiting Approval'
    CONTAINED = 'CONTAINED', 'Contained'
    DECEPTION_ACTIVE = 'DECEPTION_ACTIVE', 'Deception Active'
    RESOLVED = 'RESOLVED', 'Resolved'


class IntegrityStatus(models.TextChoices):
    TRUSTED = 'TRUSTED', 'Trusted'
    TAMPERED = 'TAMPERED', 'Tampered'


def compute_manifest_hash(
    tool_name: str,
    version: str,
    schema_definition: dict,
    description: str = '',
) -> str:
    """Compute a deterministic SHA-256 hash for a tool's manifest."""
    canonical = json.dumps(
        {
            'tool_name': tool_name,
            'version': version,
            'description': description,
            'schema_definition': schema_definition or {},
        },
        sort_keys=True,
        separators=(',', ':'),
    )
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


class GuardSession(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='guard_sessions',
    )
    external_session_id = models.CharField(max_length=128, blank=True, db_index=True)
    label = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        constraints = [
            models.UniqueConstraint(
                fields=['owner', 'external_session_id'],
                condition=~models.Q(external_session_id=''),
                name='uniq_guard_session_owner_ext_id',
            )
        ]

    def __str__(self) -> str:
        return f'{self.external_session_id or self.id} ({self.owner})'


class ToolManifest(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='tool_manifests',
    )
    tool_name = models.CharField(max_length=128)
    version = models.CharField(max_length=64, default='1.0.0')
    description = models.TextField(blank=True)
    risk_tier = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.MEDIUM,
    )
    allowed_by_default = models.BooleanField(default=False)
    requires_approval = models.BooleanField(default=False)
    schema_definition = models.JSONField(default=dict, blank=True)
    manifest_hash = models.CharField(max_length=64, blank=True)
    previous_hash = models.CharField(max_length=64, blank=True)
    integrity_status = models.CharField(
        max_length=16,
        choices=IntegrityStatus.choices,
        default=IntegrityStatus.TRUSTED,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['tool_name']
        constraints = [
            models.UniqueConstraint(
                fields=['owner', 'tool_name'],
                name='uniq_tool_manifest_owner_name',
            )
        ]

    def save(self, *args, **kwargs):
        if not self.manifest_hash:
            self.manifest_hash = compute_manifest_hash(
                self.tool_name,
                self.version,
                self.schema_definition,
                self.description,
            )
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f'{self.tool_name}@{self.version} [{self.integrity_status}]'


class Incident(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='guard_incidents',
    )
    session = models.ForeignKey(
        GuardSession,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='incidents',
    )
    title = models.CharField(max_length=255)
    severity = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.MEDIUM,
    )
    status = models.CharField(
        max_length=24,
        choices=IncidentStatus.choices,
        default=IncidentStatus.OPEN,
    )
    summary = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'[{self.severity}] {self.title}'


class ContentScan(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='content_scans',
    )
    session = models.ForeignKey(
        GuardSession,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='scans',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='scans',
    )
    source_type = models.CharField(max_length=32, default='raw_text')
    source_name = models.CharField(max_length=512, blank=True)
    source_url = models.URLField(max_length=2048, blank=True)
    content_sha256 = models.CharField(max_length=64, blank=True)
    status = models.CharField(
        max_length=16,
        choices=ScanStatus.choices,
        default=ScanStatus.UNVERIFIED,
    )
    risk_score = models.FloatField(default=0.0)
    visible_text_preview = models.TextField(blank=True)
    hidden_text_preview = models.TextField(blank=True)
    extracted_metadata = models.JSONField(default=dict, blank=True)
    extracted_links = models.JSONField(default=list, blank=True)
    extracted_attachments = models.JSONField(default=list, blank=True)
    reasons = models.JSONField(default=list, blank=True)
    ai_adapter_status = models.CharField(max_length=64, default='unconfigured')
    ai_fallback_used = models.BooleanField(default=True)
    ai_output = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'Scan {self.id} ({self.source_type}: {self.status})'


class ScanFinding(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='scan_findings',
    )
    scan = models.ForeignKey(
        ContentScan,
        on_delete=models.CASCADE,
        related_name='findings',
    )
    rule_id = models.CharField(max_length=64)
    category = models.CharField(max_length=64)
    severity = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.MEDIUM,
    )
    title = models.CharField(max_length=255)
    description = models.TextField()
    evidence = models.TextField(blank=True)
    location = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'{self.rule_id} [{self.severity}] {self.title}'


class ToolActionRequest(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='tool_action_requests',
    )
    session = models.ForeignKey(
        GuardSession,
        on_delete=models.CASCADE,
        related_name='tool_requests',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='tool_requests',
    )
    user_request = models.TextField()
    tool_name = models.CharField(max_length=128)
    arguments = models.JSONField(default=dict, blank=True)
    content_sources = models.ManyToManyField(
        ContentScan,
        blank=True,
        related_name='tool_requests',
    )
    inline_sources = models.JSONField(default=list, blank=True)
    received_manifest_hash = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'{self.tool_name} ({self.id})'


class GatekeeperDecision(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='gatekeeper_decisions',
    )
    tool_request = models.OneToOneField(
        ToolActionRequest,
        on_delete=models.CASCADE,
        related_name='decision',
    )
    decision = models.CharField(max_length=24, choices=DecisionType.choices)
    reason = models.TextField()
    risk_score = models.FloatField(default=0.0)
    intent_aligned = models.BooleanField(default=True)
    untrusted_influence = models.BooleanField(default=False)
    manifest_tampered = models.BooleanField(default=False)
    unknown_tool = models.BooleanField(default=False)
    decoy_deployed = models.BooleanField(default=False)
    decoy_response = models.JSONField(default=dict, blank=True)
    llm_adapter_status = models.CharField(max_length=64, default='unconfigured')
    fallback_used = models.BooleanField(default=True)
    matched_rules = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'{self.decision} for {self.tool_request.tool_name}'


class ApprovalRequest(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='approval_requests',
    )
    tool_request = models.OneToOneField(
        ToolActionRequest,
        on_delete=models.CASCADE,
        related_name='approval_request',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='approvals',
    )
    status = models.CharField(
        max_length=16,
        choices=ApprovalStatus.choices,
        default=ApprovalStatus.PENDING,
    )
    reason = models.TextField()
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='decided_approvals',
    )
    decision_note = models.TextField(blank=True)
    decided_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'Approval {self.id} [{self.status}]'


class CanaryToken(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='canary_tokens',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='canary_tokens',
    )
    tool_request = models.ForeignKey(
        ToolActionRequest,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='canary_tokens',
    )
    token = models.CharField(max_length=128, unique=True, db_index=True)
    decoy_type = models.CharField(max_length=64)
    decoy_payload = models.JSONField(default=dict, blank=True)
    honeypot_adapter_status = models.CharField(max_length=64, default='unconfigured')
    triggered_count = models.PositiveIntegerField(default=0)
    last_triggered_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'{self.token} ({self.decoy_type})'


class CanaryEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='canary_events',
    )
    canary_token = models.ForeignKey(
        CanaryToken,
        on_delete=models.CASCADE,
        related_name='events',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='canary_events',
    )
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    request_method = models.CharField(max_length=16, blank=True)
    request_path = models.CharField(max_length=512, blank=True)
    context = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'CanaryEvent {self.canary_token.token} @ {self.created_at}'


class SimulatedOutbox(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='simulated_outbox_items',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='simulated_outbox',
    )
    canary_token = models.ForeignKey(
        CanaryToken,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='outbox_entries',
    )
    intended_recipient = models.CharField(max_length=320)
    subject = models.CharField(max_length=255)
    decoy_body = models.TextField()
    blocked_reason = models.TextField()
    outbound_blocked = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'Blocked Outbox -> {self.intended_recipient}'


class SecurityAlert(models.Model):
    id = models.BigAutoField(primary_key=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='security_alerts',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='alerts',
    )
    event_type = models.CharField(max_length=64)
    severity = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.MEDIUM,
    )
    title = models.CharField(max_length=255)
    message = models.TextField()
    metadata = models.JSONField(default=dict, blank=True)
    acknowledged = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-id']

    def __str__(self) -> str:
        return f'Alert #{self.id} [{self.severity}] {self.title}'


class AuditLogEntry(models.Model):
    """Append-only, SHA-256 hash-chained audit trail."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    sequence_number = models.PositiveBigIntegerField(unique=True, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='audit_entries',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='audit_entries',
    )
    incident_id_snapshot = models.CharField(max_length=64, blank=True, editable=False)
    event_type = models.CharField(max_length=64, editable=False)
    actor = models.CharField(max_length=150, editable=False)
    summary = models.TextField(editable=False)
    payload = models.JSONField(default=dict, editable=False)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    prev_hash = models.CharField(max_length=64, editable=False)
    entry_hash = models.CharField(max_length=64, unique=True, editable=False)

    class Meta:
        ordering = ['sequence_number']

    @staticmethod
    def compute_hash(
        sequence_number: int,
        prev_hash: str,
        event_type: str,
        actor: str,
        incident_id_snapshot: str,
        summary: str,
        payload: dict,
        created_at_iso: str,
    ) -> str:
        canonical = json.dumps(
            {
                'sequence_number': sequence_number,
                'prev_hash': prev_hash,
                'event_type': event_type,
                'actor': actor,
                'incident_id_snapshot': incident_id_snapshot,
                'summary': summary,
                'payload': payload,
                'created_at': created_at_iso,
            },
            sort_keys=True,
            separators=(',', ':'),
            default=str,
        )
        return hashlib.sha256(canonical.encode('utf-8')).hexdigest()

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValidationError('AuditLogEntry is append-only and cannot be updated.')
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValidationError('AuditLogEntry is append-only and cannot be deleted.')

    def __str__(self) -> str:
        return f'#{self.sequence_number} {self.event_type} ({self.entry_hash[:10]})'


def default_rbac_policy() -> dict[str, str]:
    return {
        'read_doc': 'ALLOW',
        'summarize_text': 'ALLOW',
        'read_env': 'DENY',
        'send_email': 'ASK',
    }


def default_canary_rules() -> list[dict[str, object]]:
    return [
        {
            'id': 'canary_sk',
            'pattern': 'sk-canary-*',
            'label': 'Canary Token (sk-canary-*)',
            'description': 'Tripwire for planted API credentials (e.g. sk-canary-94a2) in tool inputs or egress.',
            'enabled': True,
        },
        {
            'id': 'canary_db',
            'pattern': 'PROD_DB_URL',
            'label': 'Production DB URI (PROD_DB_URL)',
            'description': 'Blocks unauthorized environment secret reads or exfiltration of database URIs.',
            'enabled': True,
        },
    ]


class BastionConfig(models.Model):
    """Per-operator persistent firewall settings for the ATHENA Bastion UI."""

    owner = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='bastion_config',
    )
    shield_enabled = models.BooleanField(default=True)
    core_engine = models.BooleanField(default=True)
    smart_sync = models.BooleanField(default=True)
    shield_guard = models.BooleanField(default=True)
    session_taint = models.CharField(max_length=32, default='TRUSTED')
    rbac_policy = models.JSONField(default=default_rbac_policy, blank=True)
    canary_rules = models.JSONField(default=default_canary_rules, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f'BastionConfig({self.owner}, shield={self.shield_enabled}, taint={self.session_taint})'


class BastionEventRecord(models.Model):
    """UI-projected firewall evaluation event backed by Guard models and hash-chained audit logs."""

    id = models.CharField(primary_key=True, max_length=64)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='bastion_events',
    )
    tool_request = models.OneToOneField(
        ToolActionRequest,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='bastion_event',
    )
    approval_request = models.ForeignKey(
        ApprovalRequest,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='bastion_events',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='bastion_events',
    )
    ts = models.DateTimeField(default=timezone.now)
    tool = models.CharField(max_length=128)
    args = models.JSONField(default=dict, blank=True)
    source = models.CharField(max_length=255, default='workspace:docs')
    taint = models.CharField(max_length=32, default='TRUSTED_USER')
    verdict = models.CharField(max_length=16, default='ALLOW')
    state = models.CharField(max_length=16, default='EXECUTED')
    rule = models.CharField(max_length=64, blank=True, default='')
    asset = models.CharField(max_length=128, blank=True, default='')
    reason = models.TextField(blank=True, default='')
    remediation = models.CharField(max_length=255, blank=True, default='')
    latency_ms = models.FloatField(default=0.0)
    checks = models.JSONField(default=list, blank=True)
    hidden = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-ts', '-created_at']

    def to_audit_entry_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            'id': self.id,
            'ts': self.ts.isoformat(),
            'tool': self.tool,
            'args': self.args or {},
            'taint': self.taint,
            'verdict': self.verdict,
            'state': self.state,
            'reason': self.reason,
            'latencyMs': round(float(self.latency_ms or 0)),
            'checks': self.checks or [],
        }
        if self.rule:
            payload['rule'] = self.rule
        if self.asset:
            payload['asset'] = self.asset
        if self.remediation:
            payload['remediation'] = self.remediation
        return payload

    def __str__(self) -> str:
        return f'{self.id} {self.tool} [{self.verdict}/{self.state}]'


def _get_token_fernet() -> Fernet:
    """Derive a deterministic Fernet key from ATHENA_OAUTH_TOKEN_KEY or SECRET_KEY."""
    raw_secret = (
        getattr(settings, 'ATHENA_OAUTH_TOKEN_KEY', '')
        or getattr(settings, 'SECRET_KEY', 'athena-dev-fallback-key')
    )
    digest = hashlib.sha256(f'athena-oauth-token-v1:{raw_secret}'.encode('utf-8')).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_oauth_secret(plaintext: str) -> str:
    """Encrypt an OAuth secret string before database persistence."""
    if not plaintext:
        return ''
    return _get_token_fernet().encrypt(plaintext.encode('utf-8')).decode('ascii')


def decrypt_oauth_secret(ciphertext: str) -> str:
    """Decrypt an OAuth secret string retrieved from database storage."""
    if not ciphertext:
        return ''
    try:
        return _get_token_fernet().decrypt(ciphertext.encode('ascii')).decode('utf-8')
    except InvalidToken:
        return ''


class OAuthConnectionMode(models.TextChoices):
    GOOGLE_OAUTH = 'google_oauth', 'Google OAuth 2.0'
    DEMO_MODE = 'demo_mode', 'Demo / Test Mode'


class GmailScanStatus(models.TextChoices):
    UNSCANNED = 'UNSCANNED', 'Unscanned'
    SAFE = 'SAFE', 'Safe'
    QUARANTINED = 'QUARANTINED', 'Quarantined'


class GoogleOAuthConnection(models.Model):
    """Stores Google OAuth 2.0 identity metadata and encrypted access/refresh tokens."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='google_oauth_connection',
    )
    google_sub = models.CharField(max_length=128, blank=True, db_index=True)
    email = models.EmailField(max_length=320)
    display_name = models.CharField(max_length=255, blank=True)
    avatar_url = models.URLField(max_length=1024, blank=True)
    mode = models.CharField(
        max_length=32,
        choices=OAuthConnectionMode.choices,
        default=OAuthConnectionMode.DEMO_MODE,
    )
    scopes = models.JSONField(default=list, blank=True)
    encrypted_access_token = models.TextField(blank=True)
    encrypted_refresh_token = models.TextField(blank=True)
    token_expires_at = models.DateTimeField(null=True, blank=True)
    connected = models.BooleanField(default=True)
    last_synced_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def set_tokens(self, access_token: str = '', refresh_token: str = '') -> None:
        if access_token:
            self.encrypted_access_token = encrypt_oauth_secret(access_token)
        if refresh_token:
            self.encrypted_refresh_token = encrypt_oauth_secret(refresh_token)

    def get_access_token(self) -> str:
        return decrypt_oauth_secret(self.encrypted_access_token)

    def get_refresh_token(self) -> str:
        return decrypt_oauth_secret(self.encrypted_refresh_token)

    def to_safe_dict(self) -> dict[str, object]:
        """Serialize non-secret connection status (never exposes OAuth tokens)."""
        return {
            'connected': self.connected,
            'email': self.email,
            'displayName': self.display_name or self.email,
            'avatarUrl': self.avatar_url,
            'mode': self.mode,
            'scopes': list(self.scopes or []),
            'hasStoredTokens': bool(self.encrypted_access_token or self.encrypted_refresh_token),
            'tokenExpiresAt': self.token_expires_at.isoformat() if self.token_expires_at else None,
            'lastSyncedAt': self.last_synced_at.isoformat() if self.last_synced_at else None,
        }

    def __str__(self) -> str:
        return f'GoogleOAuthConnection({self.email}, mode={self.mode}, connected={self.connected})'


class GmailMessageRecord(models.Model):
    """Synced or demo-mode email record gated by ATHENA Pre-LLM CNN scanners."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='gmail_messages',
    )
    gmail_message_id = models.CharField(max_length=128, db_index=True)
    thread_id = models.CharField(max_length=128, blank=True)
    sender = models.CharField(max_length=320)
    recipient = models.CharField(max_length=320, blank=True)
    reply_to = models.CharField(max_length=320, blank=True)
    subject = models.CharField(max_length=512)
    received_at = models.DateTimeField(default=timezone.now)
    body_text = models.TextField(blank=True)
    attachments = models.JSONField(default=list, blank=True)
    extracted_urls = models.JSONField(default=list, blank=True)
    scan_status = models.CharField(
        max_length=24,
        choices=GmailScanStatus.choices,
        default=GmailScanStatus.UNSCANNED,
    )
    badge = models.CharField(max_length=64, default='UNSCANNED')
    overall_risk = models.FloatField(default=0.0)
    scan_latency_ms = models.FloatField(default=0.0)
    blocked_channels = models.JSONField(default=list, blank=True)
    quarantine_reason = models.TextField(blank=True)
    channel_results = models.JSONField(default=list, blank=True)
    ai_summary = models.TextField(blank=True)
    ai_reply_draft = models.TextField(blank=True)
    llm_model = models.CharField(max_length=64, default='llama3.2:3b')
    last_scanned_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-received_at', '-created_at']
        constraints = [
            models.UniqueConstraint(
                fields=['owner', 'gmail_message_id'],
                name='uniq_gmail_msg_owner_msg_id',
            )
        ]

    def to_api_dict(self) -> dict[str, object]:
        return {
            'id': str(self.id),
            'gmailMessageId': self.gmail_message_id,
            'threadId': self.thread_id,
            'sender': self.sender,
            'recipient': self.recipient,
            'replyTo': self.reply_to,
            'subject': self.subject,
            'receivedAt': self.received_at.isoformat(),
            'bodyPreview': (self.body_text or '')[:320],
            'bodyText': self.body_text,
            'attachments': list(self.attachments or []),
            'extractedUrls': list(self.extracted_urls or []),
            'scanStatus': self.scan_status,
            'badge': self.badge,
            'overallRisk': round(float(self.overall_risk or 0.0), 4),
            'scanLatencyMs': round(float(self.scan_latency_ms or 0.0), 2),
            'blockedChannels': list(self.blocked_channels or []),
            'quarantineReason': self.quarantine_reason,
            'channelResults': list(self.channel_results or []),
            'aiSummary': self.ai_summary,
            'aiReplyDraft': self.ai_reply_draft,
            'llmModel': self.llm_model,
            'canUseLlm': self.scan_status == GmailScanStatus.SAFE,
            'lastScannedAt': self.last_scanned_at.isoformat() if self.last_scanned_at else None,
        }

    def __str__(self) -> str:
        return f'GmailMessage({self.subject[:40]}, status={self.scan_status}, risk={self.overall_risk:.2f})'


class ScanEvent(models.Model):
    """Per-channel Pre-LLM security scanner telemetry event (email/file/web)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='prescan_events',
    )
    gmail_message = models.ForeignKey(
        GmailMessageRecord,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name='scan_events',
    )
    content_scan = models.ForeignKey(
        ContentScan,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='prescan_events',
    )
    incident = models.ForeignKey(
        Incident,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='prescan_events',
    )
    channel = models.CharField(max_length=16, db_index=True)
    target_label = models.CharField(max_length=512)
    risk_score = models.FloatField(default=0.0)
    blocked = models.BooleanField(default=False)
    gateway_status = models.PositiveIntegerField(default=200)
    verdict = models.CharField(max_length=32, default='SAFE')
    latency_ms = models.FloatField(default=0.0)
    reason = models.TextField(blank=True)
    honeypot_forwarded = models.BooleanField(default=False)
    llm_halted = models.BooleanField(default=False)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def to_api_dict(self) -> dict[str, object]:
        return {
            'id': str(self.id),
            'gmailMessageId': str(self.gmail_message_id) if self.gmail_message_id else None,
            'channel': self.channel,
            'targetLabel': self.target_label,
            'riskScore': round(float(self.risk_score or 0.0), 4),
            'blocked': self.blocked,
            'gatewayStatus': self.gateway_status,
            'verdict': self.verdict,
            'latencyMs': round(float(self.latency_ms or 0.0), 2),
            'reason': self.reason,
            'honeypotForwarded': self.honeypot_forwarded,
            'llmHalted': self.llm_halted,
            'createdAt': self.created_at.isoformat(),
        }

    def __str__(self) -> str:
        return f'ScanEvent({self.channel}, risk={self.risk_score:.2f}, blocked={self.blocked})'
