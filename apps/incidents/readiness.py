"""Explicit, uncached admission for future incident callers; no startup DB access."""
import hashlib
import json
from pathlib import Path

from django.db import DatabaseError, connections, transaction


TABLES = ["incidents_incident", "incidents_incidentactivity", "incidents_incidentalert", "incidents_incidentnote",
          "organizations_organizationmember", "alerts_alerthistory"]
SUPPORT_KEYS = ["inc_member_org_id_uq", "inc_alert_org_id_uq"]


class IncidentBackendUnavailable(RuntimeError):
    status_code = 503

    def __init__(self):
        super().__init__("Incident functionality is unavailable on this backend.")


def catalog_signature(cursor):
    """Definitions, rather than names alone, bind readiness to the reviewed guards."""
    result = {}
    cursor.execute("""
        SELECT r.relname, a.attname, format_type(a.atttypid,a.atttypmod), a.attnotnull,
               a.attidentity, a.attgenerated
        FROM pg_attribute a JOIN pg_class r ON r.oid=a.attrelid JOIN pg_namespace n ON n.oid=r.relnamespace
        WHERE n.nspname='public' AND r.relname=ANY(%s) AND a.attnum>0 AND NOT a.attisdropped
        ORDER BY r.relname,a.attname
    """, [TABLES])
    result["columns"] = [list(row) for row in cursor.fetchall()]
    cursor.execute("""
        SELECT r.relname, c.conname, c.contype, c.condeferrable, c.condeferred,
               c.convalidated, pg_get_constraintdef(c.oid)
        FROM pg_constraint c JOIN pg_class r ON r.oid=c.conrelid JOIN pg_namespace n ON n.oid=r.relnamespace
        WHERE n.nspname='public' AND r.relname=ANY(%s)
          AND (r.relname LIKE 'incidents_%%' OR c.conname=ANY(%s)) ORDER BY r.relname,c.conname
    """, [TABLES, SUPPORT_KEYS])
    result["constraints"] = [list(row) for row in cursor.fetchall()]
    cursor.execute("""
        SELECT r.relname, t.tgname, t.tgenabled, pg_get_triggerdef(t.oid)
        FROM pg_trigger t JOIN pg_class r ON r.oid=t.tgrelid JOIN pg_namespace n ON n.oid=r.relnamespace
        WHERE n.nspname='public' AND r.relname=ANY(%s) AND NOT t.tgisinternal ORDER BY r.relname,t.tgname
    """, [TABLES])
    result["triggers"] = [list(row) for row in cursor.fetchall()]
    cursor.execute("""
        SELECT p.proname, p.prosrc, p.prosecdef, p.proconfig, p.prorettype::regtype::text,
               p.pronargs, l.lanname
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
        WHERE n.nspname='public' AND p.proname=ANY(%s) ORDER BY p.proname
    """, [["inc_history_immutable", "inc_member_identity", "inc_incident_state", "inc_history_actor", "inc_ledger_consistent", "inc_locked_member"]])
    result["functions"] = [[name, hashlib.sha256(body.encode()).hexdigest(), *rest]
                           for name, body, *rest in cursor.fetchall()]
    cursor.execute("""
        SELECT r.relname, i.relname, x.indisvalid, x.indisready, pg_get_indexdef(i.oid)
        FROM pg_index x JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_class r ON r.oid=x.indrelid
        JOIN pg_namespace n ON n.oid=r.relnamespace
        WHERE n.nspname='public' AND r.relname=ANY(%s)
          AND (r.relname LIKE 'incidents_%%' OR i.relname=ANY(%s)) ORDER BY r.relname,i.relname
    """, [TABLES, SUPPORT_KEYS])
    result["indexes"] = [list(row) for row in cursor.fetchall()]
    return result


def require_incident_backend(using="default"):
    db = connections[using]
    if db.vendor != "postgresql":
        raise IncidentBackendUnavailable()
    try:
        if db.pg_version // 10000 != 16:
            raise IncidentBackendUnavailable()
        expected = json.loads(Path(__file__).with_name("guard_manifest.json").read_text())
        with transaction.atomic(using=using), db.cursor() as cursor:
            cursor.execute("SET LOCAL search_path=pg_catalog,public")
            cursor.execute("SELECT current_setting('lock_timeout')")
            previous_timeout = cursor.fetchone()[0]
            cursor.execute("SET LOCAL lock_timeout='3s'")
            cursor.execute("LOCK TABLE public.incidents_incident, public.incidents_incidentactivity, public.incidents_incidentnote, public.incidents_incidentalert, public.organizations_organizationmember, public.alerts_alerthistory IN ACCESS SHARE MODE")
            cursor.execute("SELECT set_config('lock_timeout',%s,true)", [previous_timeout])
            if catalog_signature(cursor) != expected:
                raise IncidentBackendUnavailable()
            cursor.execute("""
                SELECT count(*) FROM django_migrations WHERE
                  (app='incidents' AND name='0002_integrity_guards') OR
                  (app='alerts' AND name='0002_alerthistory_inc_alert_org_id_uq') OR
                  (app='organizations' AND name='0005_organizationmember_inc_member_org_id_uq')
            """)
            if cursor.fetchone()[0] != 3:
                raise IncidentBackendUnavailable()
            cursor.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM pg_trigger t JOIN pg_constraint c ON c.oid=t.tgconstraint
                    JOIN pg_class r ON r.oid=c.conrelid JOIN pg_namespace n ON n.oid=r.relnamespace
                    WHERE n.nspname='public' AND r.relname=ANY(%s) AND t.tgenabled NOT IN ('O','A')
                )
            """, [TABLES])
            if cursor.fetchone()[0]:
                raise IncidentBackendUnavailable()
            cursor.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM unnest(%s::text[]) AS required(name)
                    WHERE NOT has_table_privilege(current_user, 'public.' || name, 'SELECT')
                ) OR EXISTS (
                    SELECT 1 FROM unnest(%s::text[]) AS required(name)
                    WHERE NOT has_table_privilege(current_user, 'public.' || name, 'INSERT')
                ) OR NOT has_table_privilege(current_user,'public.incidents_incident','UPDATE')
                  OR NOT has_table_privilege(current_user,'public.users_user','UPDATE')
                  OR NOT has_table_privilege(current_user,'public.organizations_organizationmember','UPDATE')
            """, [TABLES + ["users_user", "organizations_organization"], TABLES[:4]])
            if cursor.fetchone()[0]:
                raise IncidentBackendUnavailable()
            cursor.execute("""
                SELECT current_user<>session_user OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
                       OR rolbypassrls OR current_setting('session_replication_role')<>'origin'
                       OR has_parameter_privilege(current_user,'session_replication_role','SET')
                       OR has_schema_privilege(current_user,'public','CREATE')
                       OR pg_has_role(current_user, (SELECT datdba FROM pg_database WHERE datname=current_database()), 'MEMBER')
                FROM pg_roles WHERE rolname=current_user
            """)
            if cursor.fetchone()[0]:
                raise IncidentBackendUnavailable()
            cursor.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
                    WHERE n.nspname='public' AND r.relname=ANY(%s) AND (
                        pg_has_role(current_user,r.relowner,'MEMBER')
                        OR has_table_privilege(current_user,r.oid,'TRUNCATE,TRIGGER')
                        OR (r.relname IN ('incidents_incidentnote','incidents_incidentactivity','incidents_incidentalert')
                            AND has_table_privilege(current_user,r.oid,'UPDATE,DELETE'))
                    )
                ) OR EXISTS (
                    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname='public' AND p.proname LIKE 'inc_%%' AND pg_has_role(current_user,p.proowner,'MEMBER')
                )
            """, [TABLES])
            if cursor.fetchone()[0]:
                raise IncidentBackendUnavailable()
    except (DatabaseError, OSError, ValueError):
        raise IncidentBackendUnavailable() from None
