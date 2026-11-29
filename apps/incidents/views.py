from urllib.parse import urlencode
from uuid import UUID

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import BadRequest, PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import DatabaseError, transaction
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.http import Http404
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods

from apps.alerts.models import AlertHistory
from apps.alerts.presentation import alert_snapshot
from apps.organizations.models import OrganizationMember
from apps.organizations.scope import security_org_ids
from .forms import IncidentAlertLinkForm, IncidentAssignmentForm, IncidentCreationForm, IncidentFilterForm, IncidentLifecycleForm, IncidentNoteForm
from .models import Incident, IncidentAlert, Severity
from .presentation import incident_url
from .readiness import IncidentBackendUnavailable, require_incident_backend
from .services import AlertAlreadyLinked, IncidentConflict, WRITER_ROLES, add_incident_note, assign_incident, create_from_alert, link_alert, transition_incident


def _scope(request):
    ids = security_org_ids(request)
    if not request.user.is_active or not ids:
        raise PermissionDenied("An active organization membership is required.")
    return ids


def _context(request, ids):
    memberships = list(request.user.organization_memberships.filter(
        is_active=True, organization_id__in=ids).select_related("organization"))
    return {"scope_query": "?"+urlencode({"org":ids[0]}) if len(ids)==1 else "",
        "current_org": ids[0] if len(ids)==1 else None,
        "organizations": [m.organization for m in memberships],
        "scope_label": memberships[0].organization.name if len(memberships)==1 else "Authorized organizations"}


def _message(request, ids, heading, explanation, status):
    context = _context(request, ids)
    context.update(heading=heading, explanation=explanation)
    return render(request,"incidents/message.html",context,status=status)


def _unavailable(request, ids):
    return _message(request,ids,"Incident workflow unavailable",
        "The required incident backend is unavailable. Other SIEM pages remain available.",503)


def _page_url(query, number, key="page"):
    values = dict(query)
    values[key] = number
    return "?"+urlencode(values)


def _lifecycle_actions(member, incident):
    if not member:
        return []
    if member.role in ("owner", "admin"):
        transitions = {
            "new": ("investigating",),
            "investigating": ("resolved",),
            "resolved": ("closed", "investigating"),
            "closed": ("investigating",),
        }
    elif member.role == "analyst" and incident.assignee_member_id == member.pk:
        transitions = {"new": ("investigating",), "investigating": ("resolved",), "resolved": ("closed",)}
    else:
        return []
    labels = {"investigating": "Begin investigation", "resolved": "Resolve incident", "closed": "Close incident"}
    explanation_labels = {"resolved": "Resolution summary", "closed": "Closure explanation",
        "reopen": "Reopening explanation"}
    return [{"status": target, "label": "Reopen incident" if target == "investigating" and incident.status in ("resolved", "closed") else labels[target],
        "explanation_label": explanation_labels["reopen"] if target == "investigating" and incident.status in ("resolved", "closed") else explanation_labels.get(target),
        "requires_explanation": target in ("resolved", "closed") or target == "investigating" and incident.status in ("resolved", "closed")}
        for target in transitions.get(incident.status, ())]


@login_required
@require_http_methods(["GET"])
def incident_list(request):
    ids = _scope(request)
    form = IncidentFilterForm(request.GET)
    if any(len(request.GET.getlist(key))>1 for key in form.fields) or not form.is_valid():
        raise BadRequest("Invalid incident filters.")
    values = form.cleaned_data
    assignee = values["assignee"]
    if assignee not in ("", "mine", "unassigned"):
        try: assignee = str(UUID(assignee))
        except ValueError: raise BadRequest("Invalid assignee filter.") from None
        values["assignee"] = assignee
    try:
        with transaction.atomic():
            require_incident_backend()
            context = _context(request, ids)
            incidents = Incident.objects.filter(organization_id__in=ids)
            assignees = OrganizationMember.all_objects.filter(organization_id__in=ids,
                pk__in=incidents.exclude(assignee_member_id=None).values("assignee_member_id")).select_related("user", "organization")
            if (values["view"] or "open") == "open": incidents = incidents.filter(status__in=["new", "investigating"])
            for field in ("status", "severity"):
                if values[field]: incidents = incidents.filter(**{field:values[field]})
            if assignee == "mine": incidents = incidents.filter(assignee_member__user_id=request.user.pk)
            elif assignee == "unassigned": incidents = incidents.filter(assignee_member_id=None)
            elif assignee: incidents = incidents.filter(assignee_member_id=assignee)
            incidents = incidents.select_related("organization", "assignee_member__user").annotate(
                linked_count=Count("alert_links")).order_by("-updated_at", "-id")
            page = Paginator(incidents, 50).get_page(request.GET.get("page"))
            query = {key:value for key,value in values.items() if value}
            if "org" in request.GET: query["org"] = request.GET["org"]
            for item in page: item.url = incident_url("detail", item.organization_id, incident_id=item.pk)
            assignees = list(assignees)
            context.update(page_obj=page, filters={**values,"view":values["view"] or "open"}, assignees=assignees,
                selected_assignee_missing=assignee not in ("","mine","unassigned") and not any(str(m.pk)==assignee for m in assignees),
                previous_url=_page_url(query,page.previous_page_number()) if page.has_previous() else "",
                next_url=_page_url(query,page.next_page_number()) if page.has_next() else "")
            return render(request,"incidents/list.html",context)
    except (IncidentBackendUnavailable, DatabaseError): return _unavailable(request,ids)


@login_required
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
@sensitive_variables()
def from_alert(request, alert_id):
    ids = _scope(request)
    if len(ids) != 1:
        raise PermissionDenied("Select one authorized organization before creating an incident.")
    org_id = ids[0]
    if not request.user.organization_memberships.filter(organization_id=org_id, is_active=True, role__in=WRITER_ROLES).exists():
        raise PermissionDenied("Your organization role cannot create incidents.")
    try:
        with transaction.atomic():
            require_incident_backend()
            alert = get_object_or_404(AlertHistory.all_objects.select_related("alert_rule","organization"),pk=alert_id,organization_id=org_id)
            linked = IncidentAlert.objects.filter(organization_id=org_id,alert_id=alert.pk).first()
            if request.method == "GET" and linked:
                return redirect(incident_url("detail",org_id,incident_id=linked.incident_id))
            if alert.deleted_at is not None and not linked:
                raise Http404("Alert unavailable.")
            context = _context(request,ids)
            initial = {"title":("Investigation: "+alert.alert_rule.name)[:255],
                "severity":alert.severity if alert.severity in Severity.values else ""}
            form = IncidentCreationForm(request.POST if request.method == "POST" else None,initial=initial)
            if request.method == "POST" and form.is_valid():
                incident, created = create_from_alert(actor_user_id=request.user.pk,org_id=org_id,alert_id=alert.pk,**form.cleaned_data)
                messages.success(request,"Incident created." if created else "This alert is already linked to the incident.")
                return redirect(incident_url("detail",org_id,incident_id=incident.pk))
            context.update(form=form,source_alert=alert)
            return render(request,"incidents/create_from_alert.html",context,status=400 if request.method == "POST" else 200)
    except IncidentConflict:
        return _message(request,ids,"Incident creation conflicted",
            "Reload the source alert and try again. No partial incident was saved.",409)
    except ValidationError:
        return _message(request,ids,"Invalid incident fields",
            "Check the title, description and severity and try again.",400)
    except (IncidentBackendUnavailable, DatabaseError): return _unavailable(request,ids)


@login_required
@require_http_methods(["GET"])
@sensitive_variables()
def incident_detail(request, incident_id):
    ids = _scope(request)
    try:
        with transaction.atomic():
            require_incident_backend()
            incident = get_object_or_404(Incident.objects.filter(organization_id__in=ids)
                .select_related("organization","assignee_member__user","created_by_member__user"),pk=incident_id)
            context = _context(request,ids)
            links = Paginator(incident.alert_links.select_related("alert__alert_rule","alert__organization")
                .order_by("activity__sequence","id"),50).get_page(request.GET.get("alerts_page"))
            for link in links:
                link.snapshot = alert_snapshot(link.alert)
                for ip in link.snapshot["ips"]:
                    ip["url"] = reverse("logs:list")+"?"+urlencode({"org":incident.organization_id,"ip":ip["ip"]})
                link.history_url = reverse("alerts:alert_history")+"?"+urlencode({"org":incident.organization_id,"rule":link.alert.alert_rule_id,"hours":"all"})
            activity = Paginator(incident.activities.select_related("actor_member__user",
                "previous_assignee__user", "new_assignee__user", "note").order_by("-sequence"),50).get_page(request.GET.get("history_page"))
            notes = incident.notes.select_related("author_member__user").order_by("created_at", "pk")
            member = incident.assignee_member
            eligible = bool(member and member.is_active and member.deleted_at is None and member.user.is_active and member.role in WRITER_ROLES)
            actor_member = OrganizationMember.objects.filter(user_id=request.user.pk,
                organization_id=incident.organization_id, is_active=True, deleted_at__isnull=True,
                role__in=WRITER_ROLES).first()
            manager = bool(actor_member and actor_member.role in ("owner", "admin"))
            assigned_to_actor = bool(actor_member and incident.assignee_member_id == actor_member.pk)
            eligible_members = OrganizationMember.objects.filter(organization_id=incident.organization_id,
                is_active=True, deleted_at__isnull=True, user__is_active=True, role__in=WRITER_ROLES
                ).select_related("user").order_by("user__username", "pk") if manager else ()
            query = {"org":str(incident.organization_id)}
            context.update(incident=incident,links=links,activity=activity,notes=notes,
                alert_link_form=IncidentAlertLinkForm(initial={"expected_version":incident.version}),
                can_link_alerts=bool(actor_member and incident.status in ("new", "investigating")),
                note_form=IncidentNoteForm(initial={"expected_version":incident.version}),
                can_add_notes=bool(actor_member and incident.status in ("new", "investigating")),
                lifecycle_actions=_lifecycle_actions(actor_member, incident),
                assignee_eligible=eligible,
                can_manage_assignments=manager,
                can_assign_self=bool(actor_member and (
                    manager and not assigned_to_actor or actor_member.role == "analyst"
                    and incident.assignee_member_id is None)),
                can_unassign=bool(actor_member and (manager and member or actor_member.role == "analyst" and assigned_to_actor)),
                eligible_members=eligible_members,
                list_url=incident_url("list",incident.organization_id),
                previous_activity=_page_url({**query,"alerts_page":links.number},activity.previous_page_number(),"history_page") if activity.has_previous() else "",
                next_activity=_page_url({**query,"alerts_page":links.number},activity.next_page_number(),"history_page") if activity.has_next() else "",
                previous_links=_page_url({**query,"history_page":activity.number},links.previous_page_number(),"alerts_page") if links.has_previous() else "",
                next_links=_page_url({**query,"history_page":activity.number},links.next_page_number(),"alerts_page") if links.has_next() else "")
            return render(request,"incidents/detail.html",context)
    except (IncidentBackendUnavailable, DatabaseError): return _unavailable(request,ids)


@login_required
@require_http_methods(["POST"])
@sensitive_post_parameters()
@sensitive_variables()
def incident_link_alert(request, incident_id):
    ids = _scope(request)
    if len(ids) != 1:
        raise PermissionDenied("Select one authorized organization before linking an alert.")
    org_id = ids[0]
    form = IncidentAlertLinkForm(request.POST)
    if not form.is_valid():
        return _message(request, ids, "Invalid alert link",
            "Enter a valid alert ID and submit the current incident revision.", 400)
    try:
        incident = link_alert(actor_user_id=request.user.pk, org_id=org_id,
            incident_id=incident_id, **form.cleaned_data)
        messages.success(request, "Alert linked to incident." if incident.version > form.cleaned_data["expected_version"]
            else "Alert already linked to this incident.")
        return redirect(incident_url("detail", org_id, incident_id=incident.pk))
    except Http404:
        raise
    except PermissionDenied:
        return _message(request, ids, "Alert linking not permitted",
            "Your active organization role cannot link alerts.", 403)
    except ValidationError:
        return _message(request, ids, "Invalid alert link",
            "Enter a valid alert ID and submit the current incident revision.", 400)
    except AlertAlreadyLinked:
        return _message(request, ids, "Alert link conflict",
            "This alert is already linked to another incident. No changes were saved.", 409)
    except IncidentConflict:
        return _message(request, ids, "Alert link conflict",
            "The incident changed or is no longer open. Reload before trying again.", 409)
    except (IncidentBackendUnavailable, DatabaseError):
        return _unavailable(request, ids)


@login_required
@require_http_methods(["POST"])
@sensitive_post_parameters()
@sensitive_variables()
def incident_lifecycle(request, incident_id):
    ids = _scope(request)
    if len(ids) != 1:
        raise PermissionDenied("Select one authorized organization before changing incident status.")
    org_id = ids[0]
    form = IncidentLifecycleForm(request.POST)
    if not form.is_valid():
        return _message(request, ids, "Invalid lifecycle request",
            "Select a valid status and submit the current incident revision.", 400)
    try:
        incident = transition_incident(actor_user_id=request.user.pk, org_id=org_id,
            incident_id=incident_id, **form.cleaned_data)
        messages.success(request, f"Incident status changed to {incident.get_status_display()}.")
        return redirect(incident_url("detail", org_id, incident_id=incident.pk))
    except Http404:
        raise
    except PermissionDenied:
        return _message(request, ids, "Status change not permitted",
            "Your organization role or incident assignment does not permit this status change.", 403)
    except ValidationError:
        return _message(request, ids, "Invalid status change",
            "Check the transition and provide its required explanation.", 400)
    except IncidentConflict:
        return _message(request, ids, "Status change conflict",
            "The incident changed since it was loaded. Reload before trying again.", 409)
    except (IncidentBackendUnavailable, DatabaseError):
        return _unavailable(request, ids)


@login_required
@require_http_methods(["POST"])
@sensitive_post_parameters()
@sensitive_variables()
def incident_add_note(request, incident_id):
    ids = _scope(request)
    if len(ids) != 1:
        raise PermissionDenied("Select one authorized organization before adding an incident note.")
    org_id = ids[0]
    form = IncidentNoteForm(request.POST)
    if not form.is_valid():
        return _message(request, ids, "Invalid investigation note",
            "Enter a non-whitespace comment of no more than 20,000 characters.", 400)
    try:
        note = add_incident_note(actor_user_id=request.user.pk, org_id=org_id,
            incident_id=incident_id, **form.cleaned_data)
        messages.success(request, "Investigation note added.")
        return redirect(incident_url("detail", org_id, incident_id=note.incident_id))
    except Http404:
        raise
    except PermissionDenied:
        return _message(request, ids, "Note not permitted",
            "Your active organization role cannot add investigation notes.", 403)
    except ValidationError:
        return _message(request, ids, "Invalid investigation note",
            "Enter a non-whitespace comment of no more than 20,000 characters.", 400)
    except IncidentConflict:
        return _message(request, ids, "Note conflict",
            "The incident changed or is no longer open. Reload the incident before adding a note.", 409)
    except (IncidentBackendUnavailable, DatabaseError):
        return _unavailable(request, ids)


@login_required
@require_http_methods(["POST"])
@sensitive_post_parameters()
@sensitive_variables()
def incident_assignment(request, incident_id):
    ids = _scope(request)
    if len(ids) != 1:
        raise PermissionDenied("Select one authorized organization before changing an incident assignment.")
    org_id = ids[0]
    form = IncidentAssignmentForm(request.POST)
    if not form.is_valid():
        return _message(request, ids, "Invalid assignment request", "Reload the incident and submit a valid assignment.", 400)
    try:
        action = form.cleaned_data["action"]
        member_id = form.cleaned_data["assignee_member_id"]
        if action == "self":
            member_id = OrganizationMember.objects.filter(user_id=request.user.pk, organization_id=org_id,
                is_active=True, role__in=WRITER_ROLES).values_list("pk", flat=True).first()
            if member_id is None:
                raise PermissionDenied("Your organization role cannot change assignments.")
        elif action == "member":
            if not request.user.organization_memberships.filter(organization_id=org_id,
                    is_active=True, role__in=("owner", "admin")).exists():
                raise PermissionDenied("Only organization owners and admins can assign team members.")
            if not member_id:
                raise ValidationError("Select an eligible member.")
        elif member_id:
            raise ValidationError("An assignee is not accepted for an unassign request.")

        incident = assign_incident(actor_user_id=request.user.pk, org_id=org_id,
            incident_id=incident_id, assignee_member_id=member_id or None,
            expected_version=form.cleaned_data["expected_version"])
        messages.success(request, "Incident assignment updated." if incident.version > form.cleaned_data["expected_version"]
            else "Incident assignment was already current.")
        return redirect(incident_url("detail", org_id, incident_id=incident.pk))
    except Http404:
        raise
    except PermissionDenied as error:
        return _message(request, ids, "Assignment not permitted", str(error), 403)
    except ValidationError:
        return _message(request, ids, "Member is not eligible", "Choose an active member of this organization.", 400)
    except IncidentConflict:
        return _message(request, ids, "Assignment conflict", "The incident changed or is no longer open. Reload before trying again.", 409)
    except (IncidentBackendUnavailable, DatabaseError):
        return _unavailable(request, ids)
