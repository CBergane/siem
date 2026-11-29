"""Tenant-bound incident persistence; no workflows or mutable history admin."""
from django.core.validators import MaxLengthValidator, MinLengthValidator
from django.db import models
from django.db.models.functions import Length, Trim
from django.db.models.lookups import LessThanOrEqual
from django.utils import timezone

from apps.core.models import TimeStampedModel, UUIDModel
from .deletion import protect_incident_reference


class Status(models.TextChoices):
    NEW = "new", "New"
    INVESTIGATING = "investigating", "Investigating"
    RESOLVED = "resolved", "Resolved"
    CLOSED = "closed", "Closed"


class Severity(models.TextChoices):
    LOW = "low", "Low"
    MEDIUM = "medium", "Medium"
    HIGH = "high", "High"
    CRITICAL = "critical", "Critical"


class Incident(UUIDModel, TimeStampedModel):
    organization = models.ForeignKey("organizations.Organization", on_delete=protect_incident_reference, related_name="incidents")
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True, validators=[MaxLengthValidator(20000)])
    severity = models.CharField(max_length=8, choices=Severity.choices)
    status = models.CharField(max_length=13, choices=Status.choices, default=Status.NEW)
    created_by_member = models.ForeignKey("organizations.OrganizationMember", on_delete=protect_incident_reference, related_name="created_incidents")
    assignee_member = models.ForeignKey("organizations.OrganizationMember", on_delete=protect_incident_reference, null=True, blank=True, related_name="assigned_incidents")
    version = models.PositiveBigIntegerField(default=1)
    resolved_at = models.DateTimeField(null=True, blank=True)
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        required_db_vendor = "postgresql"
        ordering = ["-updated_at", "-id"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "id"], name="inc_incident_org_id_uq"),
            models.CheckConstraint(condition=models.Q(status__in=Status.values), name="inc_status_ck"),
            models.CheckConstraint(condition=models.Q(severity__in=Severity.values), name="inc_severity_ck"),
            models.CheckConstraint(condition=models.Q(version__gte=1), name="inc_version_ck"),
            models.CheckConstraint(condition=(models.Q(title=Trim("title")) & ~models.Q(title__regex=r"^\s*$")), name="inc_title_ck"),
            models.CheckConstraint(condition=LessThanOrEqual(Length("description"), 20000), name="inc_description_ck"),
            models.CheckConstraint(condition=(
                models.Q(status__in=["new", "investigating"], resolved_at__isnull=True, closed_at__isnull=True)
                | models.Q(status="resolved", resolved_at__isnull=False, closed_at__isnull=True)
                | models.Q(status="closed", resolved_at__isnull=False, closed_at__isnull=False, closed_at__gte=models.F("resolved_at"))
            ), name="inc_status_times_ck"),
        ]
        indexes = [
            models.Index(fields=["organization", "status", "-updated_at", "-id"], name="inc_org_status_time_idx"),
            models.Index(fields=["organization", "assignee_member", "status", "-updated_at", "-id"], name="inc_org_assignee_time_idx"),
        ]


class IncidentNote(UUIDModel):
    class Purpose(models.TextChoices):
        COMMENT = "comment", "Comment"
        RESOLUTION = "resolution", "Resolution"
        CLOSURE = "closure", "Closure"
        REOPEN_REASON = "reopen_reason", "Reopen reason"

    organization = models.ForeignKey("organizations.Organization", on_delete=protect_incident_reference, related_name="incident_notes")
    incident = models.ForeignKey(Incident, on_delete=protect_incident_reference, related_name="notes")
    author_member = models.ForeignKey("organizations.OrganizationMember", on_delete=protect_incident_reference, related_name="incident_notes")
    purpose = models.CharField(max_length=13, choices=Purpose.choices)
    body = models.TextField(validators=[MinLengthValidator(1), MaxLengthValidator(20000)])
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        required_db_vendor = "postgresql"
        constraints = [
            models.UniqueConstraint(fields=["organization", "incident", "id"], name="inc_note_scope_id_uq"),
            models.CheckConstraint(condition=models.Q(purpose__in=["comment", "resolution", "closure", "reopen_reason"]), name="inc_note_purpose_ck"),
            models.CheckConstraint(condition=(~models.Q(body__regex=r"^\s*$") & LessThanOrEqual(Length("body"), 20000)), name="inc_note_body_ck"),
        ]


class IncidentActivity(UUIDModel):
    class Kind(models.TextChoices):
        CREATED = "created", "Created"
        ALERT_LINKED = "alert_linked", "Alert linked"
        ASSIGNMENT_CHANGED = "assignment_changed", "Assignment changed"
        STATUS_CHANGED = "status_changed", "Status changed"
        NOTE_ADDED = "note_added", "Note added"

    organization = models.ForeignKey("organizations.Organization", on_delete=protect_incident_reference, related_name="incident_activities")
    incident = models.ForeignKey(Incident, on_delete=protect_incident_reference, related_name="activities")
    actor_member = models.ForeignKey("organizations.OrganizationMember", on_delete=protect_incident_reference, related_name="incident_activities")
    actor_user_id_snapshot = models.BigIntegerField()
    actor_role_snapshot = models.CharField(max_length=7, choices=[("owner", "Owner"), ("admin", "Admin"), ("analyst", "Analyst")])
    sequence = models.PositiveBigIntegerField()
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    kind = models.CharField(max_length=18, choices=Kind.choices)
    alert = models.ForeignKey("alerts.AlertHistory", on_delete=protect_incident_reference, null=True, blank=True, related_name="incident_activities")
    previous_assignee = models.ForeignKey("organizations.OrganizationMember", on_delete=protect_incident_reference, null=True, blank=True, related_name="previous_incident_assignments")
    new_assignee = models.ForeignKey("organizations.OrganizationMember", on_delete=protect_incident_reference, null=True, blank=True, related_name="new_incident_assignments")
    from_status = models.CharField(max_length=13, choices=Status.choices, null=True, blank=True)
    to_status = models.CharField(max_length=13, choices=Status.choices, null=True, blank=True)
    note = models.OneToOneField(IncidentNote, on_delete=protect_incident_reference, null=True, blank=True, related_name="activity")

    class Meta:
        required_db_vendor = "postgresql"
        ordering = ["-sequence"]
        constraints = [
            models.UniqueConstraint(fields=["incident", "sequence"], name="inc_activity_sequence_uq"),
            models.UniqueConstraint(fields=["organization", "incident", "alert", "id"], name="inc_activity_link_key_uq"),
            models.CheckConstraint(condition=models.Q(sequence__gte=1), name="inc_activity_sequence_ck"),
            models.CheckConstraint(condition=models.Q(actor_user_id_snapshot__gte=1, actor_role_snapshot__in=["owner", "admin", "analyst"]), name="inc_actor_snapshot_ck"),
            models.CheckConstraint(condition=(
                models.Q(kind="created", sequence=1, alert__isnull=False, to_status="new", from_status__isnull=True, note__isnull=True, previous_assignee__isnull=True, new_assignee__isnull=True)
                | models.Q(kind="alert_linked", sequence__gt=1, alert__isnull=False, to_status__isnull=True, from_status__isnull=True, note__isnull=True, previous_assignee__isnull=True, new_assignee__isnull=True)
                | (models.Q(kind="assignment_changed", sequence__gt=1, alert__isnull=True, to_status__isnull=True, from_status__isnull=True, note__isnull=True)
                   & (models.Q(previous_assignee__isnull=False) | models.Q(new_assignee__isnull=False))
                   & (models.Q(previous_assignee__isnull=True) | models.Q(new_assignee__isnull=True) | ~models.Q(previous_assignee=models.F("new_assignee"))))
                | (models.Q(kind="status_changed", sequence__gt=1, alert__isnull=True, previous_assignee__isnull=True, new_assignee__isnull=True, from_status__isnull=False, to_status__isnull=False)
                   & (models.Q(from_status="new", to_status="investigating", note__isnull=True)
                      | (models.Q(note__isnull=False) & (models.Q(from_status="investigating", to_status="resolved") | models.Q(from_status="resolved", to_status__in=["closed", "investigating"]) | models.Q(from_status="closed", to_status="investigating")))))
                | models.Q(kind="note_added", sequence__gt=1, note__isnull=False, alert__isnull=True, previous_assignee__isnull=True, new_assignee__isnull=True, from_status__isnull=True, to_status__isnull=True)
            ), name="inc_activity_payload_ck"),
        ]


class IncidentAlert(UUIDModel):
    organization = models.ForeignKey("organizations.Organization", on_delete=protect_incident_reference, related_name="incident_alert_links")
    incident = models.ForeignKey(Incident, on_delete=protect_incident_reference, related_name="alert_links")
    alert = models.OneToOneField("alerts.AlertHistory", on_delete=protect_incident_reference, related_name="incident_link")
    activity = models.OneToOneField(IncidentActivity, on_delete=protect_incident_reference, related_name="alert_link")

    class Meta:
        required_db_vendor = "postgresql"
        indexes = [models.Index(fields=["incident", "id"], name="inc_link_incident_id_idx")]
