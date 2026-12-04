from django.urls import include, path
from rest_framework.authtoken.views import obtain_auth_token
from rest_framework.routers import DefaultRouter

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
    path('', include(router.urls)),
]
