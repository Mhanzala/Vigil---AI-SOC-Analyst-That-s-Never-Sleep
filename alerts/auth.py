import hmac

from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from rest_framework import authentication, exceptions


class IngestUser(AnonymousUser):
    @property
    def is_authenticated(self):
        return True


class IngestTokenAuthentication(authentication.BaseAuthentication):
    """`Authorization: Bearer <VIGIL_INGEST_TOKEN>` for SIEM webhooks."""

    def authenticate(self, request):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(token, settings.VIGIL_INGEST_TOKEN):
            raise exceptions.AuthenticationFailed("Invalid token")
        return (IngestUser(), None)

    def authenticate_header(self, request):
        return "Bearer"
