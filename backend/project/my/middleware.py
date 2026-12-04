from __future__ import annotations

import os

from django.conf import settings
from django.http import HttpResponse


class SimpleCorsMiddleware:
    """Minimal, dependency-free CORS middleware for connecting the React frontend."""

    def __init__(self, get_response):
        self.get_response = get_response

    def _allowed_origin(self, origin: str) -> str | None:
        if not origin:
            return None
        configured = [
            o.strip()
            for o in os.environ.get('DJANGO_CORS_ALLOWED_ORIGINS', '').split(',')
            if o.strip()
        ]
        if configured:
            return origin if origin in configured else None
        if getattr(settings, 'DEBUG', False):
            if origin.startswith(('http://localhost:', 'http://127.0.0.1:', 'https://localhost:', 'https://127.0.0.1:')):
                return origin
        return None

    def __call__(self, request):
        origin = request.META.get('HTTP_ORIGIN', '')
        allowed = self._allowed_origin(origin)

        if request.method == 'OPTIONS' and allowed:
            response = HttpResponse(status=204)
        else:
            response = self.get_response(request)

        if allowed:
            response['Access-Control-Allow-Origin'] = allowed
            response['Access-Control-Allow-Credentials'] = 'true'
            response['Access-Control-Allow-Methods'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS'
            response['Access-Control-Allow-Headers'] = (
                'Authorization, Content-Type, Accept, Last-Event-ID, X-Requested-With'
            )
            response['Vary'] = 'Origin'
        return response
