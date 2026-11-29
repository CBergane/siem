"""Frozen PostgreSQL guards; existing databases are never migrated at startup."""
from django.db import migrations
from django.db.migrations.exceptions import IrreversibleError


SCOPE_FKS = [
    ("incident", "inc_creator_scope_fk", "organization_id, created_by_member_id", "organizations_organizationmember", "organization_id, id"),
    ("incident", "inc_assignee_scope_fk", "organization_id, assignee_member_id", "organizations_organizationmember", "organization_id, id"),
    ("incidentnote", "inc_note_incident_scope_fk", "organization_id, incident_id", "incidents_incident", "organization_id, id"),
    ("incidentnote", "inc_note_author_scope_fk", "organization_id, author_member_id", "organizations_organizationmember", "organization_id, id"),
    ("incidentactivity", "inc_activity_incident_scope_fk", "organization_id, incident_id", "incidents_incident", "organization_id, id"),
    ("incidentactivity", "inc_activity_actor_scope_fk", "organization_id, actor_member_id", "organizations_organizationmember", "organization_id, id"),
    ("incidentactivity", "inc_activity_previous_scope_fk", "organization_id, previous_assignee_id", "organizations_organizationmember", "organization_id, id"),
    ("incidentactivity", "inc_activity_assignee_scope_fk", "organization_id, new_assignee_id", "organizations_organizationmember", "organization_id, id"),
    ("incidentactivity", "inc_activity_alert_scope_fk", "organization_id, alert_id", "alerts_alerthistory", "organization_id, id"),
    ("incidentactivity", "inc_activity_note_scope_fk", "organization_id, incident_id, note_id", "incidents_incidentnote", "organization_id, incident_id, id"),
    ("incidentalert", "inc_link_incident_scope_fk", "organization_id, incident_id", "incidents_incident", "organization_id, id"),
    ("incidentalert", "inc_link_alert_scope_fk", "organization_id, alert_id", "alerts_alerthistory", "organization_id, id"),
    ("incidentalert", "inc_link_activity_scope_fk", "organization_id, incident_id, alert_id, activity_id", "incidents_incidentactivity", "organization_id, incident_id, alert_id, id"),
]

FUNCTIONS = {
    "inc_locked_member": """
DECLARE expected_user bigint; locked_user bigint; locked_role text;
BEGIN
    SELECT m.user_id INTO expected_user FROM public.organizations_organizationmember m
        WHERE m.id=member_uuid AND m.organization_id=org_uuid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Eligible organization member required' USING ERRCODE='23514', CONSTRAINT='inc_member_eligible';
    END IF;
    PERFORM id FROM public.users_user WHERE id=expected_user AND is_active FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Active organization user required' USING ERRCODE='23514', CONSTRAINT='inc_member_eligible';
    END IF;
    SELECT m.user_id, m.role INTO locked_user, locked_role
        FROM public.organizations_organizationmember m
        WHERE m.id=member_uuid AND m.organization_id=org_uuid AND m.user_id=expected_user
          AND m.is_active AND m.deleted_at IS NULL AND m.role IN ('owner','admin','analyst') FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Eligible organization member required' USING ERRCODE='23514', CONSTRAINT='inc_member_eligible';
    END IF;
    RETURN QUERY SELECT locked_user, locked_role;
END;
""",
    "inc_history_immutable": """
BEGIN
    RAISE EXCEPTION 'Incident history is append-only'
        USING ERRCODE = '23514', CONSTRAINT = 'inc_history_immutable';
END;
""",
    "inc_member_identity": """
BEGIN
    IF (NEW.id, NEW.organization_id, NEW.user_id) IS DISTINCT FROM
       (OLD.id, OLD.organization_id, OLD.user_id) AND (
        EXISTS (SELECT 1 FROM public.incidents_incident WHERE created_by_member_id=OLD.id OR assignee_member_id=OLD.id)
        OR EXISTS (SELECT 1 FROM public.incidents_incidentnote WHERE author_member_id=OLD.id)
        OR EXISTS (SELECT 1 FROM public.incidents_incidentactivity WHERE actor_member_id=OLD.id OR previous_assignee_id=OLD.id OR new_assignee_id=OLD.id)
    ) THEN
        RAISE EXCEPTION 'Referenced membership identity is immutable'
            USING ERRCODE = '23514', CONSTRAINT = 'inc_member_identity';
    END IF;
    RETURN NEW;
END;
""",
    "inc_incident_state": """
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.version<>1 OR NEW.status<>'new' OR NEW.assignee_member_id IS NOT NULL THEN
            RAISE EXCEPTION 'Incident must start at New revision one, unassigned'
                USING ERRCODE='23514', CONSTRAINT='inc_initial_state';
        END IF;
        PERFORM * FROM public.inc_locked_member(NEW.created_by_member_id,NEW.organization_id);
    ELSE
        IF (NEW.id, NEW.organization_id, NEW.created_by_member_id, NEW.created_at) IS DISTINCT FROM
           (OLD.id, OLD.organization_id, OLD.created_by_member_id, OLD.created_at) THEN
            RAISE EXCEPTION 'Incident identity is immutable'
                USING ERRCODE='23514', CONSTRAINT='inc_incident_identity';
        END IF;
        IF (NEW.title, NEW.description, NEW.severity) IS DISTINCT FROM
           (OLD.title, OLD.description, OLD.severity) THEN
            RAISE EXCEPTION 'Incident content is creation-only'
                USING ERRCODE='23514', CONSTRAINT='inc_incident_content';
        END IF;
        IF NEW.version<>OLD.version+1 THEN
            RAISE EXCEPTION 'Incident revision must advance exactly once'
                USING ERRCODE='23514', CONSTRAINT='inc_revision_step';
        END IF;
        IF NEW.assignee_member_id IS DISTINCT FROM OLD.assignee_member_id AND NEW.assignee_member_id IS NOT NULL THEN
            PERFORM * FROM public.inc_locked_member(NEW.assignee_member_id,NEW.organization_id);
        END IF;
    END IF;
    RETURN NEW;
END;
""",
    "inc_history_actor": """
DECLARE member_id uuid; member_user bigint; member_role text;
BEGIN
    IF TG_TABLE_NAME='incidents_incidentnote' THEN member_id=NEW.author_member_id;
    ELSE member_id=NEW.actor_member_id; END IF;
    SELECT user_id, member_role_value INTO member_user, member_role
        FROM public.inc_locked_member(member_id,NEW.organization_id);
    IF TG_TABLE_NAME='incidents_incidentactivity' THEN
        IF (NEW.actor_user_id_snapshot, NEW.actor_role_snapshot) IS DISTINCT FROM (member_user, member_role) THEN
            RAISE EXCEPTION 'Actor snapshot must match current membership'
                USING ERRCODE='23514', CONSTRAINT='inc_actor_snapshot';
        END IF;
    END IF;
    RETURN NEW;
END;
""",
    "inc_ledger_consistent": """
DECLARE case_id uuid; revision bigint; creator uuid; actual_status text; actual_assignee uuid;
        event_count bigint; first_sequence bigint; last_sequence bigint; expected_status text; expected_assignee uuid;
BEGIN
    IF TG_TABLE_NAME='incidents_incident' THEN case_id=NEW.id;
    ELSE case_id=NEW.incident_id; END IF;
    SELECT version, created_by_member_id, status, assignee_member_id
        INTO revision, creator, actual_status, actual_assignee
        FROM public.incidents_incident WHERE id=case_id FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT count(*), min(sequence), max(sequence) INTO event_count, first_sequence, last_sequence
        FROM public.incidents_incidentactivity WHERE incident_id=case_id;
    IF event_count<>revision OR first_sequence IS DISTINCT FROM 1::bigint OR last_sequence IS DISTINCT FROM revision
       OR NOT EXISTS (SELECT 1 FROM public.incidents_incidentactivity
                      WHERE incident_id=case_id AND sequence=1 AND kind='created' AND actor_member_id=creator) THEN
        RAISE EXCEPTION 'Incident revision and complete activity sequence must agree'
            USING ERRCODE='23514', CONSTRAINT='inc_ledger_sequence';
    END IF;
    IF EXISTS (SELECT 1 FROM public.incidents_incidentactivity a
               LEFT JOIN public.incidents_incidentalert l ON l.activity_id=a.id
               WHERE a.incident_id=case_id AND a.kind IN ('created','alert_linked') AND l.id IS NULL)
       OR EXISTS (SELECT 1 FROM public.incidents_incidentnote n
                  LEFT JOIN public.incidents_incidentactivity a ON a.note_id=n.id
                  WHERE n.incident_id=case_id AND a.id IS NULL) THEN
        RAISE EXCEPTION 'Incident associations and notes require their activity'
            USING ERRCODE='23514', CONSTRAINT='inc_ledger_associations';
    END IF;
    IF EXISTS (SELECT 1 FROM public.incidents_incidentactivity a
               JOIN public.incidents_incidentnote n ON n.id=a.note_id
               WHERE a.incident_id=case_id AND (
                   n.author_member_id<>a.actor_member_id OR n.purpose<>CASE
                     WHEN a.kind='note_added' THEN 'comment'
                     WHEN a.to_status='resolved' THEN 'resolution'
                     WHEN a.to_status='closed' THEN 'closure' ELSE 'reopen_reason' END
               )) THEN
        RAISE EXCEPTION 'Note purpose and author must agree with activity'
            USING ERRCODE='23514', CONSTRAINT='inc_ledger_note';
    END IF;
    IF EXISTS (
        SELECT 1 FROM (
            SELECT kind, from_status, lag(to_status) OVER (ORDER BY sequence) AS preceding_status
            FROM public.incidents_incidentactivity
            WHERE incident_id=case_id AND kind IN ('created','status_changed')
        ) statuses
        WHERE kind='status_changed' AND from_status IS DISTINCT FROM preceding_status
    ) THEN
        RAISE EXCEPTION 'Incident status history must form a continuous chain'
            USING ERRCODE='23514', CONSTRAINT='inc_ledger_status_chain';
    END IF;
    SELECT to_status INTO expected_status FROM public.incidents_incidentactivity
        WHERE incident_id=case_id AND kind IN ('created','status_changed') ORDER BY sequence DESC LIMIT 1;
    SELECT new_assignee_id INTO expected_assignee FROM public.incidents_incidentactivity
        WHERE incident_id=case_id AND kind='assignment_changed' ORDER BY sequence DESC LIMIT 1;
    IF actual_status IS DISTINCT FROM expected_status OR actual_assignee IS DISTINCT FROM expected_assignee THEN
        RAISE EXCEPTION 'Incident state must agree with activity'
            USING ERRCODE='23514', CONSTRAINT='inc_ledger_state';
    END IF;
    RETURN NULL;
END;
""",
}

TRIGGERS = [
    ("incidents_incident", "inc_incident_identity_guard", "BEFORE INSERT OR UPDATE", "inc_incident_state", False),
    ("organizations_organizationmember", "inc_member_identity_guard", "BEFORE UPDATE", "inc_member_identity", False),
    ("incidents_incidentactivity", "inc_activity_immutable_guard", "BEFORE UPDATE OR DELETE", "inc_history_immutable", False),
    ("incidents_incidentnote", "inc_note_immutable_guard", "BEFORE UPDATE OR DELETE", "inc_history_immutable", False),
    ("incidents_incidentalert", "inc_link_immutable_guard", "BEFORE UPDATE OR DELETE", "inc_history_immutable", False),
    ("incidents_incidentactivity", "inc_activity_actor_guard", "BEFORE INSERT", "inc_history_actor", False),
    ("incidents_incidentnote", "inc_note_author_guard", "BEFORE INSERT", "inc_history_actor", False),
    ("incidents_incident", "inc_incident_ledger_guard", "AFTER INSERT OR UPDATE", "inc_ledger_consistent", True),
    ("incidents_incidentactivity", "inc_activity_ledger_guard", "AFTER INSERT", "inc_ledger_consistent", True),
    ("incidents_incidentnote", "inc_note_ledger_guard", "AFTER INSERT", "inc_ledger_consistent", True),
    ("incidents_incidentalert", "inc_link_ledger_guard", "AFTER INSERT", "inc_ledger_consistent", True),
]


def forwards(apps, schema_editor):
    db = schema_editor.connection
    if db.vendor != "postgresql":
        return
    if db.pg_version // 10000 != 16:
        raise RuntimeError("Incident integrity requires PostgreSQL 16")
    with db.cursor() as cursor:
        cursor.execute("SET LOCAL lock_timeout='3s'")
        cursor.execute("SELECT current_schema()")
        if cursor.fetchone()[0] != "public":
            raise RuntimeError("Incident integrity requires the reviewed public schema")
        for table, name, columns, target, target_columns in SCOPE_FKS:
            cursor.execute(f'ALTER TABLE public.incidents_{table} ADD CONSTRAINT {name} FOREIGN KEY ({columns}) REFERENCES public.{target} ({target_columns}) DEFERRABLE INITIALLY DEFERRED')
        for table in ["incident", "incidentnote", "incidentactivity", "incidentalert"]:
            cursor.execute(f"ALTER TABLE public.incidents_{table} ADD CONSTRAINT inc_{table}_uuid_ck CHECK (substr(id::text,15,1)='4' AND substr(id::text,20,1) IN ('8','9','a','b'))")
        cursor.execute("ALTER TABLE public.incidents_incident ADD CONSTRAINT inc_finite_times_ck CHECK (isfinite(created_at) AND isfinite(updated_at) AND (resolved_at IS NULL OR isfinite(resolved_at)) AND (closed_at IS NULL OR isfinite(closed_at)))")
        for table in ["incidentnote", "incidentactivity"]:
            cursor.execute(f"ALTER TABLE public.incidents_{table} ADD CONSTRAINT inc_{table}_time_ck CHECK (isfinite(created_at))")
        for name, body in FUNCTIONS.items():
            signature = "(member_uuid uuid,org_uuid uuid) RETURNS TABLE(user_id bigint,member_role_value text)" if name == "inc_locked_member" else "() RETURNS trigger"
            cursor.execute(f"CREATE FUNCTION public.{name}{signature} LANGUAGE plpgsql SET search_path=pg_catalog,public AS $guard${body}$guard$")
        for table, name, timing, function, deferred in TRIGGERS:
            kind = "CONSTRAINT " if deferred else ""
            suffix = " DEFERRABLE INITIALLY DEFERRED" if deferred else ""
            cursor.execute(f"CREATE {kind}TRIGGER {name} {timing} ON public.{table}{suffix} FOR EACH ROW EXECUTE FUNCTION public.{function}()")
            cursor.execute(f"ALTER TABLE public.{table} ENABLE ALWAYS TRIGGER {name}")


def backwards(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    with schema_editor.connection.cursor() as cursor:
        cursor.execute("SET LOCAL lock_timeout='3s'")
        cursor.execute("LOCK TABLE public.incidents_incident, public.incidents_incidentactivity, public.incidents_incidentnote, public.incidents_incidentalert IN ACCESS EXCLUSIVE MODE")
    for name in ["Incident", "IncidentActivity", "IncidentNote", "IncidentAlert"]:
        if apps.get_model("incidents", name).objects.using(schema_editor.connection.alias).exists():
            raise IrreversibleError("Populated incident history cannot lose its integrity guards")
    with schema_editor.connection.cursor() as cursor:
        for table, name, _, _, _ in reversed(TRIGGERS):
            cursor.execute(f"DROP TRIGGER {name} ON public.{table}")
        for name in reversed(FUNCTIONS):
            arguments = "uuid,uuid" if name == "inc_locked_member" else ""
            cursor.execute(f"DROP FUNCTION public.{name}({arguments})")
        for table, name, *_ in SCOPE_FKS:
            cursor.execute(f"ALTER TABLE public.incidents_{table} DROP CONSTRAINT {name}")
        for table in ["incident", "incidentnote", "incidentactivity", "incidentalert"]:
            cursor.execute(f"ALTER TABLE public.incidents_{table} DROP CONSTRAINT inc_{table}_uuid_ck")
        cursor.execute("ALTER TABLE public.incidents_incident DROP CONSTRAINT inc_finite_times_ck")
        for table in ["incidentnote", "incidentactivity"]:
            cursor.execute(f"ALTER TABLE public.incidents_{table} DROP CONSTRAINT inc_{table}_time_ck")


class Migration(migrations.Migration):
    dependencies = [("incidents", "0001_initial")]
    operations = [migrations.RunPython(forwards, backwards)]
