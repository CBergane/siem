"""Incident commands preserve tenant scope and append-only source history."""
from uuid import UUID

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.http import Http404
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from apps.alerts.models import AlertHistory
from apps.organizations.models import OrganizationMember
from .forms import IncidentCreationForm
from .models import Incident, IncidentActivity, IncidentAlert, IncidentNote, Status
from .readiness import IncidentBackendUnavailable, require_incident_backend


WRITER_ROLES = ("owner", "admin", "analyst")


class IncidentConflict(RuntimeError):
    def __init__(self):
        super().__init__("The request conflicted with another change. Reload and try again.")


class AlertAlreadyLinked(IncidentConflict):
    pass


def _uuid(value):
    try:
        if not isinstance(value, (str, UUID)):
            raise ValueError
        return UUID(str(value))
    except ValueError:
        raise ValidationError("Invalid incident source or organization identifier.") from None


def _sqlstate(error):
    return getattr(error.__cause__, "pgcode", None)


def _locked_source(actor_user_id, org_id, alert_id):
    actor = get_user_model().objects.select_for_update(no_key=True, of=("self",)).filter(
        pk=actor_user_id, is_active=True).order_by("pk").first()
    if actor is None:
        raise PermissionDenied("An active organization membership is required.")
    member = OrganizationMember.objects.select_for_update(no_key=True, of=("self",)).filter(
        user_id=actor.pk, organization_id=org_id, is_active=True, role__in=WRITER_ROLES).order_by("pk").first()
    if member is None:
        raise PermissionDenied("Your organization role cannot create incidents.")
    alert = AlertHistory.all_objects.select_for_update(of=("self",)).filter(
        pk=alert_id, organization_id=org_id).order_by("pk").first()
    if alert is None:
        raise Http404("Alert unavailable.")
    return member, alert


@sensitive_variables()
def create_from_alert(*, actor_user_id, org_id, alert_id, title, description, severity):
    if type(actor_user_id) is not int or actor_user_id <= 0:
        raise PermissionDenied("An active organization membership is required.")
    org_id, alert_id = _uuid(org_id), _uuid(alert_id)
    # A unique collision permits one fresh authorized lookup, never a second insert.
    for lookup_only in (False, True):
        try:
            with transaction.atomic():
                require_incident_backend()
                with connection.cursor() as cursor:
                    cursor.execute("SET LOCAL lock_timeout='3s'")
                member, alert = _locked_source(actor_user_id, org_id, alert_id)
                linked = IncidentAlert.objects.filter(organization_id=org_id, alert_id=alert.pk,
                    incident__organization_id=org_id).select_related("incident").first()
                if linked:
                    return linked.incident, False
                if lookup_only:
                    raise IncidentConflict()
                if alert.deleted_at is not None:
                    raise Http404("Alert unavailable.")
                if not all(isinstance(value, str) for value in (title, description, severity)):
                    raise ValidationError("Incident fields must contain text.")
                form = IncidentCreationForm(dict(title=title, description=description, severity=severity))
                if not form.is_valid():
                    raise ValidationError(form.errors.as_data())
                incident = Incident.objects.create(organization_id=org_id, created_by_member=member,
                    **form.cleaned_data)
                activity = IncidentActivity.objects.create(organization_id=org_id, incident=incident,
                    actor_member=member, actor_user_id_snapshot=actor_user_id, actor_role_snapshot=member.role,
                    sequence=1, kind="created", alert=alert, to_status="new", created_at=incident.created_at)
                IncidentAlert.objects.create(organization_id=org_id, incident=incident, alert=alert, activity=activity)
                return incident, True
        except IntegrityError as error:
            if not lookup_only and _sqlstate(error) == "23505":
                continue
            raise IncidentConflict() from None
        except DatabaseError as error:
            if _sqlstate(error) in ("40P01", "40001", "55P03"):
                raise IncidentConflict() from None
            raise IncidentBackendUnavailable() from None


@sensitive_variables()
def link_alert(*, actor_user_id, org_id, incident_id, alert_id, expected_version):
    """Link one authorized source and append its matching immutable activity."""
    if type(actor_user_id) is not int or actor_user_id <= 0:
        raise PermissionDenied("An active organization membership is required.")
    org_id, incident_id, alert_id = _uuid(org_id), _uuid(incident_id), _uuid(alert_id)
    if type(expected_version) is not int or expected_version < 1:
        raise ValidationError("Invalid incident revision.")
    try:
        with transaction.atomic():
            require_incident_backend()
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout='3s'")
            actor = get_user_model().objects.select_for_update(no_key=True, of=("self",)).filter(
                pk=actor_user_id, is_active=True).order_by("pk").first()
            if actor is None:
                raise PermissionDenied("An active organization membership is required.")
            member = OrganizationMember.all_objects.select_for_update(no_key=True, of=("self",)).filter(
                user_id=actor.pk, organization_id=org_id, is_active=True, deleted_at__isnull=True,
                role__in=WRITER_ROLES).order_by("pk").first()
            if member is None:
                raise PermissionDenied("Your organization role cannot link alerts.")
            incident = Incident.objects.select_for_update(of=("self",)).filter(
                pk=incident_id, organization_id=org_id).first()
            if incident is None:
                raise Http404("Incident unavailable.")
            # Even an existing association requires a current, open incident.
            if incident.version != expected_version or incident.status not in ("new", "investigating"):
                raise IncidentConflict()
            alert = AlertHistory.all_objects.select_for_update(of=("self",)).filter(
                pk=alert_id, organization_id=org_id).first()
            if alert is None:
                raise Http404("Alert unavailable.")
            linked = IncidentAlert.objects.filter(organization_id=org_id, alert_id=alert.pk).first()
            if linked:
                if linked.incident_id == incident.pk:
                    return incident
                raise AlertAlreadyLinked()
            if alert.deleted_at is not None:
                raise Http404("Alert unavailable.")
            now = timezone.now()
            incident.version += 1
            incident.updated_at = now
            incident.save(update_fields=("version", "updated_at"))
            activity = IncidentActivity.objects.create(organization_id=org_id, incident=incident,
                actor_member=member, actor_user_id_snapshot=actor_user_id, actor_role_snapshot=member.role,
                sequence=incident.version, kind=IncidentActivity.Kind.ALERT_LINKED, alert=alert, created_at=now)
            IncidentAlert.objects.create(organization_id=org_id, incident=incident, alert=alert, activity=activity)
            return incident
    except IntegrityError:
        raise IncidentConflict() from None
    except DatabaseError as error:
        if _sqlstate(error) in ("40P01", "40001", "55P03"):
            raise IncidentConflict() from None
        raise IncidentBackendUnavailable() from None


@sensitive_variables()
def assign_incident(*, actor_user_id, org_id, incident_id, assignee_member_id, expected_version):
    """Change an open incident assignment and append its matching ledger entry."""
    if type(actor_user_id) is not int or actor_user_id <= 0:
        raise PermissionDenied("An active organization membership is required.")
    org_id, incident_id = _uuid(org_id), _uuid(incident_id)
    target_id = None if assignee_member_id is None else _uuid(assignee_member_id)
    if type(expected_version) is not int or expected_version < 0:
        raise ValidationError("Invalid incident revision.")

    try:
        with transaction.atomic():
            require_incident_backend()
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout='3s'")

            target_user_id = None
            if target_id is not None:
                target_user_id = OrganizationMember.all_objects.filter(
                    pk=target_id, organization_id=org_id).values_list("user_id", flat=True).first()
                if target_user_id is None:
                    raise ValidationError("Select an eligible member of this organization.")

            user_ids = sorted({actor_user_id, *([target_user_id] if target_user_id else [])})
            users = {user.pk: user for user in get_user_model().objects.select_for_update(
                no_key=True, of=("self",)).filter(pk__in=user_ids).order_by("pk")}
            actor = users.get(actor_user_id)
            if actor is None or not actor.is_active:
                raise PermissionDenied("An active organization membership is required.")

            member_ids = sorted({*OrganizationMember.all_objects.filter(
                user_id=actor_user_id, organization_id=org_id).values_list("pk", flat=True),
                *([target_id] if target_id else [])}, key=str)
            members = {member.pk: member for member in OrganizationMember.all_objects.select_for_update(
                no_key=True, of=("self",)).filter(pk__in=member_ids).order_by("pk")}
            actor_member = next((member for member in members.values()
                if member.user_id == actor_user_id and member.organization_id == org_id
                and member.is_active and member.deleted_at is None and member.role in WRITER_ROLES), None)
            if actor_member is None:
                raise PermissionDenied("Your organization role cannot change assignments.")

            target = members.get(target_id) if target_id is not None else None
            if target_id is not None and (target is None or target.organization_id != org_id
                    or target.user_id != target_user_id or not target.is_active or target.deleted_at is not None
                    or not users.get(target.user_id) or not users[target.user_id].is_active
                    or target.role not in WRITER_ROLES):
                raise ValidationError("Select an eligible member of this organization.")

            incident = Incident.objects.select_for_update(of=("self",)).filter(
                pk=incident_id, organization_id=org_id).first()
            if incident is None:
                raise Http404("Incident unavailable.")
            if incident.version != expected_version:
                raise IncidentConflict()
            if incident.status not in ("new", "investigating"):
                raise IncidentConflict()

            if actor_member.role not in ("owner", "admin"):
                if target_id is not None and target.user_id != actor_user_id:
                    raise PermissionDenied("Analysts may only assign incidents to themselves.")
                if incident.assignee_member_id not in (None, actor_member.pk):
                    raise PermissionDenied("Analysts may not change another member's assignment.")
                if target_id is None and incident.assignee_member_id != actor_member.pk:
                    raise PermissionDenied("Analysts may only unassign their own incidents.")

            if incident.assignee_member_id == target_id:
                return incident

            previous_assignee_id = incident.assignee_member_id
            now = timezone.now()
            incident.assignee_member = target
            incident.version += 1
            incident.updated_at = now
            incident.save(update_fields=("assignee_member", "version", "updated_at"))
            IncidentActivity.objects.create(organization_id=org_id, incident=incident,
                actor_member=actor_member, actor_user_id_snapshot=actor_user_id,
                actor_role_snapshot=actor_member.role, sequence=incident.version,
                kind="assignment_changed", previous_assignee_id=previous_assignee_id, new_assignee=target,
                created_at=now)
            return incident
    except (PermissionDenied, ValidationError, Http404, IncidentConflict):
        raise
    except DatabaseError as error:
        if _sqlstate(error) in ("40P01", "40001", "55P03"):
            raise IncidentConflict() from None
        raise IncidentBackendUnavailable() from None


@sensitive_variables()
def add_incident_note(*, actor_user_id, org_id, incident_id, body, expected_version):
    """Append an authorized comment and its matching immutable activity."""
    if type(actor_user_id) is not int or actor_user_id <= 0:
        raise PermissionDenied("An active organization membership is required.")
    org_id, incident_id = _uuid(org_id), _uuid(incident_id)
    if type(expected_version) is not int or expected_version < 1:
        raise ValidationError("Invalid incident revision.")
    if not isinstance(body, str) or len(body) > 20000 or not body.strip():
        raise ValidationError("Investigation comments must contain 1 to 20,000 non-whitespace characters.")

    try:
        with transaction.atomic():
            require_incident_backend()
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout='3s'")

            actor = get_user_model().objects.select_for_update(no_key=True, of=("self",)).filter(
                pk=actor_user_id, is_active=True).order_by("pk").first()
            if actor is None:
                raise PermissionDenied("An active organization membership is required.")
            member = OrganizationMember.all_objects.select_for_update(no_key=True, of=("self",)).filter(
                user_id=actor.pk, organization_id=org_id, is_active=True, deleted_at__isnull=True,
                role__in=WRITER_ROLES).order_by("pk").first()
            if member is None:
                raise PermissionDenied("Your organization role cannot add investigation notes.")

            incident = Incident.objects.select_for_update(of=("self",)).filter(
                pk=incident_id, organization_id=org_id).first()
            if incident is None:
                raise Http404("Incident unavailable.")
            if incident.version != expected_version or incident.status not in ("new", "investigating"):
                raise IncidentConflict()

            now = timezone.now()
            note = IncidentNote.objects.create(organization_id=org_id, incident=incident,
                author_member=member, purpose=IncidentNote.Purpose.COMMENT, body=body, created_at=now)
            incident.version += 1
            incident.updated_at = now
            incident.save(update_fields=("version", "updated_at"))
            IncidentActivity.objects.create(organization_id=org_id, incident=incident,
                actor_member=member, actor_user_id_snapshot=actor_user_id, actor_role_snapshot=member.role,
                sequence=incident.version, kind=IncidentActivity.Kind.NOTE_ADDED, note=note, created_at=now)
            return note
    except (PermissionDenied, ValidationError, Http404, IncidentConflict):
        raise
    except DatabaseError as error:
        if _sqlstate(error) in ("40P01", "40001", "55P03"):
            raise IncidentConflict() from None
        raise IncidentBackendUnavailable() from None


@sensitive_variables()
def transition_incident(*, actor_user_id, org_id, incident_id, to_status, explanation, expected_version):
    """Apply one authorized status edge and append its immutable audit record."""
    if type(actor_user_id) is not int or actor_user_id <= 0:
        raise PermissionDenied("An active organization membership is required.")
    org_id, incident_id = _uuid(org_id), _uuid(incident_id)
    if type(expected_version) is not int or expected_version < 1:
        raise ValidationError("Invalid incident revision.")
    if not isinstance(to_status, str) or to_status not in Status.values:
        raise ValidationError("Select a valid incident status.")
    if not isinstance(explanation, str):
        raise ValidationError("Lifecycle explanation must contain text.")

    try:
        with transaction.atomic():
            require_incident_backend()
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout='3s'")

            actor = get_user_model().objects.select_for_update(no_key=True, of=("self",)).filter(
                pk=actor_user_id, is_active=True).order_by("pk").first()
            if actor is None:
                raise PermissionDenied("An active organization membership is required.")
            member = OrganizationMember.all_objects.select_for_update(no_key=True, of=("self",)).filter(
                user_id=actor.pk, organization_id=org_id, is_active=True, deleted_at__isnull=True,
                role__in=WRITER_ROLES).order_by("pk").first()
            if member is None:
                raise PermissionDenied("Your organization role cannot change incident status.")

            incident = Incident.objects.select_for_update(of=("self",)).filter(
                pk=incident_id, organization_id=org_id).first()
            if incident is None:
                raise Http404("Incident unavailable.")
            if incident.version != expected_version:
                raise IncidentConflict()

            manager = member.role in ("owner", "admin")
            if manager:
                allowed = {
                    "new": ("investigating",),
                    "investigating": ("resolved",),
                    "resolved": ("closed", "investigating"),
                    "closed": ("investigating",),
                }
            else:
                if incident.assignee_member_id != member.pk:
                    raise PermissionDenied("Analysts may only change incidents assigned to them.")
                if incident.status in ("resolved", "closed") and to_status == "investigating":
                    raise PermissionDenied("Analysts may not reopen incidents.")
                allowed = {
                    "new": ("investigating",),
                    "investigating": ("resolved",),
                    "resolved": ("closed",),
                }
            if to_status not in allowed.get(incident.status, ()):
                raise ValidationError("This incident status transition is not allowed.")

            purpose = {
                ("investigating", "resolved"): IncidentNote.Purpose.RESOLUTION,
                ("resolved", "closed"): IncidentNote.Purpose.CLOSURE,
                ("resolved", "investigating"): IncidentNote.Purpose.REOPEN_REASON,
                ("closed", "investigating"): IncidentNote.Purpose.REOPEN_REASON,
            }.get((incident.status, to_status))
            if purpose:
                if len(explanation) > 20000 or not explanation.strip():
                    raise ValidationError("A non-whitespace explanation of no more than 20,000 characters is required.")
            elif explanation:
                raise ValidationError("An explanation is not accepted for this transition.")

            now = timezone.now()
            note = IncidentNote.objects.create(organization_id=org_id, incident=incident,
                author_member=member, purpose=purpose, body=explanation, created_at=now) if purpose else None
            previous_status = incident.status
            incident.status = to_status
            incident.version += 1
            incident.updated_at = now
            incident.resolved_at = now if to_status == "resolved" else incident.resolved_at if to_status == "closed" else None
            incident.closed_at = now if to_status == "closed" else None
            incident.save(update_fields=("status", "version", "updated_at", "resolved_at", "closed_at"))
            IncidentActivity.objects.create(organization_id=org_id, incident=incident,
                actor_member=member, actor_user_id_snapshot=actor_user_id, actor_role_snapshot=member.role,
                sequence=incident.version, kind=IncidentActivity.Kind.STATUS_CHANGED,
                from_status=previous_status, to_status=to_status, note=note, created_at=now)
            return incident
    except (PermissionDenied, ValidationError, Http404, IncidentConflict):
        raise
    except DatabaseError as error:
        if _sqlstate(error) in ("40P01", "40001", "55P03"):
            raise IncidentConflict() from None
        raise IncidentBackendUnavailable() from None
