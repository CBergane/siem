from urllib.parse import urlencode

from django.db import DatabaseError, transaction
from django.urls import reverse

from .models import IncidentAlert
from .readiness import IncidentBackendUnavailable, require_incident_backend


def incident_url(name, organization_id, **kwargs):
    return reverse("incidents:" + name, kwargs=kwargs) + "?" + urlencode({"org": organization_id})


def add_alert_incident_actions(alerts, org_ids, writer_org_ids):
    """One scoped batch lookup; unavailable incidents never disable Alert Center."""
    try:
        with transaction.atomic():
            require_incident_backend()
            linked = dict(IncidentAlert.objects.filter(organization_id__in=org_ids,
                incident__organization_id__in=org_ids, alert_id__in=[a.pk for a in alerts])
                .values_list("alert_id", "incident_id"))
            for alert in alerts:
                if alert.pk in linked:
                    alert.incident_url = incident_url("detail", alert.organization_id, incident_id=linked[alert.pk])
                elif alert.organization_id in writer_org_ids:
                    alert.create_incident_url = incident_url("from_alert", alert.organization_id, alert_id=alert.pk)
    except (IncidentBackendUnavailable, DatabaseError):
        return
