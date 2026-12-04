from django.urls import include, path, re_path
from rest_framework.authtoken.views import obtain_auth_token
from rest_framework.routers import DefaultRouter

from .bastion_views import (
    BastionApprovalView,
    BastionAuditExportView,
    BastionAuditView,
    BastionBootstrapView,
    BastionChatView,
    BastionMcpHashesView,
    BastionPolicyView,
    BastionRemediationView,
    BastionSessionResetView,
    BastionShieldView,
    BastionSnapshotView,
    BastionSubsystemsView,
    BastionTamperDemoView,
    BrokerTelemetryEventsView,
    HoneypotTelemetryEventsView,
)
from .gmail_views import (
    AuthLogoutView,
    AuthSessionView,
    DemoLoginView,
    GmailCustomPreScanView,
    GmailInboxView,
    GmailSafeDraftReplyView,
    GmailSafeSummarizeView,
    GmailScanInboxView,
    GoogleOAuthCallbackView,
    GoogleOAuthConfigView,
    GoogleOAuthStartView,
)
from .views import (
    AlertStreamView,
    ApprovalRequestViewSet,
    AuditVerifyView,
    CanaryTokenListView,
    ContentScanViewSet,
    DecoyCanaryTrapView,
    DecoyVerifyTrapView,
    HealthView,
    IncidentViewSet,
    RegisterView,
    SecurityAlertViewSet,
    SimulatedOutboxListView,
    ToolActionViewSet,
    ToolManifestViewSet,
)

router = DefaultRouter()
router.register(r'tools', ToolManifestViewSet, basename='tool-manifest')
router.register(r'scans', ContentScanViewSet, basename='content-scan')
router.register(r'actions', ToolActionViewSet, basename='tool-action')
router.register(r'approvals', ApprovalRequestViewSet, basename='approval-request')
router.register(r'incidents', IncidentViewSet, basename='incident')
router.register(r'alerts', SecurityAlertViewSet, basename='security-alert')

urlpatterns = [
    path('health/', HealthView.as_view(), name='guard-health'),
    path('auth/register/', RegisterView.as_view(), name='guard-register'),
    path('auth/token/', obtain_auth_token, name='guard-token'),
    path('alerts/stream/', AlertStreamView.as_view(), name='guard-alerts-stream'),
    path('honeypot/canaries/', CanaryTokenListView.as_view(), name='guard-canaries'),
    path('honeypot/outbox/', SimulatedOutboxListView.as_view(), name='guard-simulated-outbox'),
    path('decoy/canary/<str:token>/', DecoyCanaryTrapView.as_view(), name='guard-decoy-canary'),
    path('decoy/verify/', DecoyVerifyTrapView.as_view(), name='guard-decoy-verify'),
    path('audit/verify/', AuditVerifyView.as_view(), name='guard-audit-verify'),
    path('events/', BrokerTelemetryEventsView.as_view(), name='guard-broker-events'),
    path('honeypot/events/', HoneypotTelemetryEventsView.as_view(), name='guard-honeypot-events'),
    re_path(r'^bastion/bootstrap/?$', BastionBootstrapView.as_view(), name='bastion-bootstrap'),
    re_path(r'^bastion/snapshot/?$', BastionSnapshotView.as_view(), name='bastion-snapshot'),
    re_path(r'^bastion/chat/?$', BastionChatView.as_view(), name='bastion-chat'),
    re_path(r'^bastion/mcp/tamper-demo/?$', BastionTamperDemoView.as_view(), name='bastion-tamper-demo'),
    re_path(r'^bastion/mcp/hashes/?$', BastionMcpHashesView.as_view(), name='bastion-mcp-hashes'),
    re_path(r'^bastion/approvals/(?P<event_id>[^/]+)/?$', BastionApprovalView.as_view(), name='bastion-approval'),
    re_path(r'^bastion/remediate/(?P<entry_id>[^/]+)/?$', BastionRemediationView.as_view(), name='bastion-remediate'),
    re_path(r'^bastion/policy/?$', BastionPolicyView.as_view(), name='bastion-policy'),
    re_path(r'^bastion/audit/export/?$', BastionAuditExportView.as_view(), name='bastion-audit-export'),
    re_path(r'^bastion/audit/?$', BastionAuditView.as_view(), name='bastion-audit'),
    re_path(r'^bastion/subsystems/?$', BastionSubsystemsView.as_view(), name='bastion-subsystems'),
    re_path(r'^bastion/shield/?$', BastionShieldView.as_view(), name='bastion-shield'),
    re_path(r'^bastion/session/reset/?$', BastionSessionResetView.as_view(), name='bastion-session-reset'),
    re_path(r'^auth/google/config/?$', GoogleOAuthConfigView.as_view(), name='guard-google-oauth-config'),
    re_path(r'^auth/google/start/?$', GoogleOAuthStartView.as_view(), name='guard-google-oauth-start'),
    re_path(r'^auth/google/callback/?$', GoogleOAuthCallbackView.as_view(), name='guard-google-oauth-callback'),
    re_path(r'^auth/demo-login/?$', DemoLoginView.as_view(), name='guard-demo-login'),
    re_path(r'^auth/session/?$', AuthSessionView.as_view(), name='guard-auth-session'),
    re_path(r'^auth/logout/?$', AuthLogoutView.as_view(), name='guard-auth-logout'),
    re_path(r'^gmail/inbox/?$', GmailInboxView.as_view(), name='guard-gmail-inbox'),
    re_path(r'^gmail/scan/?$', GmailScanInboxView.as_view(), name='guard-gmail-scan'),
    re_path(r'^gmail/scan-custom/?$', GmailCustomPreScanView.as_view(), name='guard-gmail-scan-custom'),
    re_path(
        r'^gmail/messages/(?P<message_id>[0-9a-f-]+)/summarize/?$',
        GmailSafeSummarizeView.as_view(),
        name='guard-gmail-summarize',
    ),
    re_path(
        r'^gmail/messages/(?P<message_id>[0-9a-f-]+)/draft-reply/?$',
        GmailSafeDraftReplyView.as_view(),
        name='guard-gmail-draft-reply',
    ),
    path('', include(router.urls)),
]
