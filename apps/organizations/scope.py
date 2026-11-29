"""Membership-only organization contexts for SIEM security-data reads."""
from django.core.exceptions import PermissionDenied


def security_org_ids(request):
    memberships = list(request.user.organization_memberships.filter(is_active=True)
                       .values_list("organization_id", "organization__slug"))
    selections = request.GET.getlist("org")
    if selections:
        if len(selections) == 1:
            for org_id, _ in memberships:
                if selections[0] == str(org_id):
                    return [org_id]
            for org_id, slug in memberships:
                if selections[0] == slug:
                    return [org_id]
        raise PermissionDenied("An active membership in the selected organization is required.")
    if request.user.is_superuser and len(memberships) > 1:
        raise PermissionDenied("Select an authorized organization with the org query parameter.")
    return [org_id for org_id, _ in memberships]
