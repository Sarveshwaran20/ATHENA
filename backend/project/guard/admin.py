from django.contrib import admin

from .models import (
    ApprovalRequest,
    AuditLogEntry,
    BastionConfig,
    BastionEventRecord,
    CanaryEvent,
    CanaryToken,
    ContentScan,
    GatekeeperDecision,
    GmailMessageRecord,
    GoogleOAuthConnection,
    GuardSession,
    Incident,
    ScanEvent,
    ScanFinding,
    SecurityAlert,
    SimulatedOutbox,
    ToolActionRequest,
    ToolManifest,
)


@admin.register(GuardSession)
class GuardSessionAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'external_session_id', 'label', 'created_at')
    search_fields = ('external_session_id', 'label', 'owner__username')


@admin.register(ToolManifest)
class ToolManifestAdmin(admin.ModelAdmin):
    list_display = ('tool_name', 'owner', 'version', 'risk_tier', 'integrity_status', 'updated_at')
    list_filter = ('risk_tier', 'integrity_status', 'allowed_by_default')
    search_fields = ('tool_name', 'manifest_hash')


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ('id', 'title', 'owner', 'severity', 'status', 'created_at')
    list_filter = ('severity', 'status')
    search_fields = ('title', 'summary')


@admin.register(ContentScan)
class ContentScanAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'source_type', 'status', 'risk_score', 'ai_fallback_used', 'created_at')
    list_filter = ('source_type', 'status', 'ai_fallback_used')


@admin.register(ScanFinding)
class ScanFindingAdmin(admin.ModelAdmin):
    list_display = ('rule_id', 'category', 'severity', 'title', 'scan')
    list_filter = ('category', 'severity')


@admin.register(ToolActionRequest)
class ToolActionRequestAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'tool_name', 'session', 'created_at')
    search_fields = ('tool_name', 'user_request')


@admin.register(GatekeeperDecision)
class GatekeeperDecisionAdmin(admin.ModelAdmin):
    list_display = ('tool_request', 'decision', 'risk_score', 'intent_aligned', 'manifest_tampered', 'decoy_deployed')
    list_filter = ('decision', 'manifest_tampered', 'decoy_deployed')


@admin.register(ApprovalRequest)
class ApprovalRequestAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'status', 'decided_by', 'decided_at', 'created_at')
    list_filter = ('status',)


@admin.register(CanaryToken)
class CanaryTokenAdmin(admin.ModelAdmin):
    list_display = ('token', 'owner', 'decoy_type', 'triggered_count', 'last_triggered_at')
    search_fields = ('token',)


@admin.register(CanaryEvent)
class CanaryEventAdmin(admin.ModelAdmin):
    list_display = ('id', 'canary_token', 'source_ip', 'request_method', 'created_at')


@admin.register(SimulatedOutbox)
class SimulatedOutboxAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'intended_recipient', 'subject', 'outbound_blocked', 'created_at')


@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'event_type', 'severity', 'title', 'acknowledged', 'created_at')
    list_filter = ('severity', 'acknowledged')


@admin.register(AuditLogEntry)
class AuditLogEntryAdmin(admin.ModelAdmin):
    list_display = ('sequence_number', 'event_type', 'actor', 'incident_id_snapshot', 'created_at')
    readonly_fields = (
        'sequence_number',
        'owner',
        'incident',
        'incident_id_snapshot',
        'event_type',
        'actor',
        'summary',
        'payload',
        'created_at',
        'prev_hash',
        'entry_hash',
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(BastionConfig)
class BastionConfigAdmin(admin.ModelAdmin):
    list_display = ('owner', 'shield_enabled', 'core_engine', 'smart_sync', 'shield_guard', 'session_taint', 'updated_at')


@admin.register(BastionEventRecord)
class BastionEventRecordAdmin(admin.ModelAdmin):
    list_display = ('id', 'owner', 'tool', 'verdict', 'state', 'taint', 'latency_ms', 'ts')
    list_filter = ('verdict', 'state', 'taint')


@admin.register(GoogleOAuthConnection)
class GoogleOAuthConnectionAdmin(admin.ModelAdmin):
    list_display = ('email', 'owner', 'mode', 'connected', 'last_synced_at', 'updated_at')
    list_filter = ('mode', 'connected')
    exclude = ('encrypted_access_token', 'encrypted_refresh_token')


@admin.register(GmailMessageRecord)
class GmailMessageRecordAdmin(admin.ModelAdmin):
    list_display = ('subject', 'sender', 'owner', 'scan_status', 'badge', 'overall_risk', 'last_scanned_at')
    list_filter = ('scan_status', 'badge')


@admin.register(ScanEvent)
class ScanEventAdmin(admin.ModelAdmin):
    list_display = ('channel', 'target_label', 'verdict', 'blocked', 'risk_score', 'gateway_status', 'llm_halted', 'created_at')
    list_filter = ('channel', 'blocked', 'verdict', 'llm_halted')
