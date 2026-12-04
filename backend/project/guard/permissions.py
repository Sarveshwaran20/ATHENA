from rest_framework.permissions import BasePermission


class IsOwner(BasePermission):
    """Ensure object access is strictly restricted to its owning user."""

    def has_object_permission(self, request, view, obj):
        return getattr(obj, 'owner_id', None) == getattr(request.user, 'id', None)
