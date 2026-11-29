"""Presentation-only organization links; endpoint authorization remains in the views."""
from django import template

register = template.Library()


@register.simple_tag(takes_context=True)
def mobile_nav_org(context):
    request = context.get('request')
    if request is None or not request.user.is_authenticated:
        return None
    selections = request.GET.getlist('org')
    if len(selections) != 1:
        return None
    organizations = [member.organization for member in request.user.organization_memberships
                     .filter(is_active=True).select_related('organization')]
    # UUIDs win over slug collisions, just as in the existing security context resolver.
    for field in ('pk', 'slug'):
        for organization in organizations:
            if str(getattr(organization, field)) == selections[0]:
                return organization
    return None
