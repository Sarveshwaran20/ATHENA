from __future__ import annotations

from datetime import timedelta
import hashlib

from django.conf import settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .audit import append_audit_entry
from .bastion import ensure_bastion_initialized
from .gmail_oauth import (
    MINIMAL_GMAIL_SCOPES,
    GoogleOAuthError,
    build_google_authorize_url,
    create_gmail_draft,
    create_oauth_state,
    exchange_code_for_tokens,
    fetch_google_userinfo,
    is_google_oauth_configured,
    sync_inbox_messages_for_user,
    verify_oauth_state,
)
from .models import (
    GmailMessageRecord,
    GoogleOAuthConnection,
    OAuthConnectionMode,
    ScanEvent,
)
from .prescan import prescan_gmail_message, safe_generate_email_output

User = get_user_model()


def _username_for_email(email: str) -> str:
    cleaned = ''.join(ch for ch in email.lower() if ch.isalnum() or ch in '._@-')
    if len(cleaned) <= 140:
        return cleaned
    digest = hashlib.sha256(email.encode('utf-8')).hexdigest()[:12]
    return f'{cleaned[:120]}_{digest}'


def _ensure_demo_connection(user, email: str = 'operator@northstar.example', display_name: str = 'ATHENA Demo Operator') -> GoogleOAuthConnection:
    conn, _ = GoogleOAuthConnection.objects.get_or_create(
        owner=user,
        defaults={
            'email': email,
            'display_name': display_name,
            'mode': OAuthConnectionMode.DEMO_MODE,
            'scopes': list(MINIMAL_GMAIL_SCOPES),
            'connected': True,
        },
    )
    return conn


class GoogleOAuthConfigView(APIView):
    permission_classes = [AllowAny]
    serializer_class = None

    @extend_schema(summary='Check whether Google OAuth 2.0 is configured', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        cid = (getattr(settings, 'GOOGLE_CLIENT_ID', '') or '').strip()
        redirect_uri = getattr(settings, 'GOOGLE_REDIRECT_URI', 'http://localhost:5173/auth/google/callback')
        configured = is_google_oauth_configured()
        return Response({
            'configured': configured,
            'demoModeAvailable': True,
            'clientIdSet': bool(cid and not cid.startswith('your-google-')),
            'redirectUri': redirect_uri,
            'scopes': list(MINIMAL_GMAIL_SCOPES),
        })


class GoogleOAuthStartView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'
    serializer_class = None

    @extend_schema(summary='Start Google OAuth 2.0 flow with CSRF state', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        redirect_uri = str(request.data.get('redirectUri') or '').strip() or None
        if not is_google_oauth_configured():
            return Response({
                'configured': False,
                'mode': 'demo_mode',
                'authUrl': None,
                'scopes': list(MINIMAL_GMAIL_SCOPES),
                'detail': 'Google OAuth credentials are not configured in .env; use Demo / Test Mode fallback.',
            })

        state = create_oauth_state(redirect_uri=redirect_uri)
        auth_url = build_google_authorize_url(state=state, redirect_uri=redirect_uri)
        return Response({
            'configured': True,
            'mode': 'google_oauth',
            'state': state,
            'authUrl': auth_url,
            'scopes': list(MINIMAL_GMAIL_SCOPES),
        })


class GoogleOAuthCallbackView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'
    serializer_class = None

    def _handle(self, code: str, state: str, redirect_uri: str | None) -> Response:
        if not is_google_oauth_configured():
            return Response(
                {'detail': 'Google OAuth credentials are not configured. Use /api/auth/demo-login.'},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        try:
            claims = verify_oauth_state(state)
            eff_redirect = redirect_uri or claims.get('r')
            token_data = exchange_code_for_tokens(code=code, redirect_uri=eff_redirect)
            access_token = str(token_data.get('access_token') or '')
            refresh_token = str(token_data.get('refresh_token') or '')
            expires_in = int(token_data.get('expires_in') or 3600)
            granted_scopes = str(token_data.get('scope') or '').split() or list(MINIMAL_GMAIL_SCOPES)
            profile = fetch_google_userinfo(access_token)
        except GoogleOAuthError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        email = str(profile.get('email') or '').strip().lower()
        display_name = str(profile.get('name') or email)
        avatar_url = str(profile.get('picture') or '')
        google_sub = str(profile.get('sub') or '')

        username = _username_for_email(email)
        user, created = User.objects.get_or_create(username=username, defaults={'email': email})
        if created:
            user.set_unusable_password()
            user.save(update_fields=['password'])

        ensure_bastion_initialized(user)
        conn, _ = GoogleOAuthConnection.objects.get_or_create(
            owner=user,
            defaults={'email': email, 'display_name': display_name},
        )
        conn.google_sub = google_sub
        conn.email = email
        conn.display_name = display_name
        conn.avatar_url = avatar_url
        conn.mode = OAuthConnectionMode.GOOGLE_OAUTH
        conn.scopes = granted_scopes
        conn.connected = True
        conn.token_expires_at = timezone.now() + timedelta(seconds=expires_in)
        conn.set_tokens(access_token=access_token, refresh_token=refresh_token)
        conn.save()

        api_token, _ = Token.objects.get_or_create(user=user)
        append_audit_entry(
            owner=user,
            event_type='GOOGLE_OAUTH_CONNECTED',
            actor=email,
            summary=f'Connected Google OAuth account ({email}) with minimal Gmail scopes.',
            payload={'email': email, 'mode': 'google_oauth', 'scopes': granted_scopes},
        )
        return Response({
            'token': api_token.key,
            'username': user.username,
            'connection': conn.to_safe_dict(),
        })

    @extend_schema(summary='Handle Google OAuth 2.0 callback (GET query params)', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        err = str(request.query_params.get('error') or '').strip()
        if err:
            return Response({'detail': f'Google OAuth consent denied: {err}'}, status=status.HTTP_400_BAD_REQUEST)
        code = str(request.query_params.get('code') or '').strip()
        state = str(request.query_params.get('state') or '').strip()
        if not code or not state:
            return Response({'detail': 'Both code and state are required.'}, status=status.HTTP_400_BAD_REQUEST)
        return self._handle(code=code, state=state, redirect_uri=None)

    @extend_schema(summary='Handle Google OAuth 2.0 callback (POST JSON)', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        err = str(request.data.get('error') or '').strip()
        if err:
            return Response({'detail': f'Google OAuth consent denied: {err}'}, status=status.HTTP_400_BAD_REQUEST)
        code = str(request.data.get('code') or '').strip()
        state = str(request.data.get('state') or '').strip()
        redirect_uri = str(request.data.get('redirectUri') or '').strip() or None
        if not code or not state:
            return Response({'detail': 'Both code and state are required.'}, status=status.HTTP_400_BAD_REQUEST)
        return self._handle(code=code, state=state, redirect_uri=redirect_uri)


class DemoLoginView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'
    serializer_class = None

    @extend_schema(summary='Sign in with local Demo / Test Mode Gmail sandbox', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        email = str(request.data.get('email') or 'operator@northstar.example').strip().lower()
        display_name = str(request.data.get('displayName') or 'ATHENA Demo Operator').strip()
        username = _username_for_email(email)

        user, created = User.objects.get_or_create(username=username, defaults={'email': email})
        if created:
            user.set_unusable_password()
            user.save(update_fields=['password'])

        ensure_bastion_initialized(user)
        conn, _ = GoogleOAuthConnection.objects.update_or_create(
            owner=user,
            defaults={
                'email': email,
                'display_name': display_name,
                'mode': OAuthConnectionMode.DEMO_MODE,
                'scopes': list(MINIMAL_GMAIL_SCOPES),
                'connected': True,
            },
        )
        sync_inbox_messages_for_user(user, conn)
        api_token, _ = Token.objects.get_or_create(user=user)
        append_audit_entry(
            owner=user,
            event_type='DEMO_MODE_LOGIN',
            actor=email,
            summary=f'Signed in via local Demo / Test Mode ({email}).',
            payload={'email': email, 'mode': 'demo_mode'},
        )
        return Response({
            'token': api_token.key,
            'username': user.username,
            'connection': conn.to_safe_dict(),
        })


class AuthSessionView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='Get current authenticated user and Gmail OAuth status', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        conn = GoogleOAuthConnection.objects.filter(owner=request.user).first()
        return Response({
            'authenticated': True,
            'username': request.user.username,
            'oauthConfigured': is_google_oauth_configured(),
            'connection': conn.to_safe_dict() if conn else None,
        })


class AuthLogoutView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='Sign out and disconnect active Gmail OAuth session', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        conn = GoogleOAuthConnection.objects.filter(owner=request.user).first()
        if conn is not None:
            conn.connected = False
            conn.encrypted_access_token = ''
            conn.encrypted_refresh_token = ''
            conn.save(update_fields=['connected', 'encrypted_access_token', 'encrypted_refresh_token', 'updated_at'])
        append_audit_entry(
            owner=request.user,
            event_type='AUTH_LOGOUT',
            actor=request.user.username,
            summary=f'Signed out operator session ({request.user.username}).',
            payload={},
        )
        return Response({'status': 'signed_out'})


class GmailInboxView(APIView):
    permission_classes = [IsAuthenticated]
    serializer_class = None

    @extend_schema(summary='List synced Gmail messages and recent Pre-LLM scan events', responses={200: OpenApiTypes.OBJECT})
    def get(self, request):
        conn = GoogleOAuthConnection.objects.filter(owner=request.user).first()
        if conn is None:
            conn = _ensure_demo_connection(request.user)
        if not GmailMessageRecord.objects.filter(owner=request.user).exists():
            sync_inbox_messages_for_user(request.user, conn)

        messages = GmailMessageRecord.objects.filter(owner=request.user).order_by('-received_at', '-created_at')
        scan_events = ScanEvent.objects.filter(owner=request.user).order_by('-created_at')[:30]
        return Response({
            'connection': conn.to_safe_dict(),
            'messages': [m.to_api_dict() for m in messages],
            'scanEvents': [ev.to_api_dict() for ev in scan_events],
        })


class GmailScanInboxView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_scope = 'evaluate'
    serializer_class = None

    @extend_schema(summary='Sync inbox and run Pre-LLM CNN scan across email, file, and web channels', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        conn = GoogleOAuthConnection.objects.filter(owner=request.user).first()
        if conn is None:
            conn = _ensure_demo_connection(request.user)

        message_id = str(request.data.get('messageId') or '').strip()
        fetch_urls = bool(request.data.get('fetchUrls', False))

        if message_id:
            targets = list(GmailMessageRecord.objects.filter(owner=request.user, id=message_id))
            if not targets:
                return Response({'detail': 'Message not found.'}, status=status.HTTP_404_NOT_FOUND)
        else:
            try:
                targets = sync_inbox_messages_for_user(request.user, conn)
            except GoogleOAuthError as exc:
                return Response({'detail': str(exc)}, status=status.HTTP_502_BAD_GATEWAY)

        all_events: list[dict[str, object]] = []
        for msg in targets:
            _, events = prescan_gmail_message(
                request.user,
                msg,
                fetch_urls=fetch_urls,
            )
            all_events.extend(ev.to_api_dict() for ev in events)

        messages = GmailMessageRecord.objects.filter(owner=request.user).order_by('-received_at', '-created_at')
        return Response({
            'connection': conn.to_safe_dict(),
            'scannedCount': len(targets),
            'blockedCount': sum(1 for m in messages if m.scan_status == 'QUARANTINED'),
            'messages': [m.to_api_dict() for m in messages],
            'scanEvents': all_events,
        })


class GmailCustomPreScanView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_scope = 'evaluate'
    serializer_class = None

    @extend_schema(summary='Evaluate a custom email/attachment/link payload through Pre-LLM scanner', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request):
        sender = str(request.data.get('sender') or 'sender@external.example').strip()
        subject = str(request.data.get('subject') or 'Custom Security Pre-Scan').strip()
        body_text = str(request.data.get('bodyText') or '').strip()
        attachments = request.data.get('attachments') or []
        extracted_urls = request.data.get('extractedUrls') or []
        if not body_text and not attachments and not extracted_urls:
            return Response({'detail': 'Provide bodyText, attachments, or extractedUrls.'}, status=status.HTTP_400_BAD_REQUEST)

        rec = GmailMessageRecord.objects.create(
            owner=request.user,
            gmail_message_id=f'custom-{int(timezone.now().timestamp() * 1000)}',
            sender=sender,
            recipient=request.user.email or request.user.username,
            subject=subject,
            body_text=body_text,
            attachments=attachments if isinstance(attachments, list) else [],
            extracted_urls=extracted_urls if isinstance(extracted_urls, list) else [],
        )
        scanned_msg, events = prescan_gmail_message(request.user, rec)
        status_code = status.HTTP_403_FORBIDDEN if scanned_msg.scan_status == 'QUARANTINED' else status.HTTP_200_OK
        return Response(
            {
                'blocked': scanned_msg.scan_status == 'QUARANTINED',
                'message': scanned_msg.to_api_dict(),
                'scanEvents': [ev.to_api_dict() for ev in events],
            },
            status=status_code,
        )


class GmailSafeSummarizeView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_scope = 'evaluate'
    serializer_class = None

    @extend_schema(summary='Run Pre-LLM scan first, then summarize clean email with llama3.2:3b', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request, message_id):
        msg = GmailMessageRecord.objects.filter(owner=request.user, id=message_id).first()
        if msg is None:
            return Response({'detail': 'Message not found.'}, status=status.HTTP_404_NOT_FOUND)
        instruction = str(request.data.get('prompt') or '')
        _, http_code, payload = safe_generate_email_output(
            request.user,
            msg,
            action='summarize',
            custom_instruction=instruction,
        )
        return Response(payload, status=http_code)


class GmailSafeDraftReplyView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_scope = 'evaluate'
    serializer_class = None

    @extend_schema(summary='Run Pre-LLM scan first, then draft clean reply with llama3.2:3b', request=OpenApiTypes.OBJECT, responses={200: OpenApiTypes.OBJECT})
    def post(self, request, message_id):
        msg = GmailMessageRecord.objects.filter(owner=request.user, id=message_id).first()
        if msg is None:
            return Response({'detail': 'Message not found.'}, status=status.HTTP_404_NOT_FOUND)
        instruction = str(request.data.get('prompt') or '')
        save_to_gmail = bool(request.data.get('saveToGmail', False))
        ok, http_code, payload = safe_generate_email_output(
            request.user,
            msg,
            action='draft_reply',
            custom_instruction=instruction,
        )
        if ok and save_to_gmail:
            conn = GoogleOAuthConnection.objects.filter(owner=request.user).first()
            if conn is not None:
                payload['gmailDraft'] = create_gmail_draft(
                    conn,
                    to_addr=msg.reply_to or msg.sender,
                    subject=msg.subject,
                    body=str(payload.get('output') or ''),
                )
        return Response(payload, status=http_code)
