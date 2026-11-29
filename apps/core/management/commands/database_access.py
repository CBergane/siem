"""Explicit PostgreSQL migration/grant workflow and fail-closed runtime admission."""
from django.apps import apps
from django.core.management import BaseCommand, CommandError, call_command
from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor

from apps.incidents.readiness import require_incident_backend


RUNTIME = "siem_app_runtime"
MIGRATOR = "siem_migrator"
HISTORY = {"incidents_incidentactivity", "incidents_incidentnote", "incidents_incidentalert"}


def table_privileges():
    # Legacy/admin and scheduler/result models retain CRUD; incident history is append-only.
    tables = {model._meta.db_table for model in apps.get_models(include_auto_created=True)
              if model._meta.managed and not model._meta.proxy
              and model._meta.label_lower != "core.authenticationauditevent"}
    return {table: ("SELECT,INSERT" if table in HISTORY else "SELECT,INSERT,UPDATE,DELETE")
            for table in tables} | {"django_migrations": "SELECT"}


class Command(BaseCommand):
    help = "PostgreSQL role checks, explicit migrations and runtime grant reconciliation"

    def add_arguments(self, parser):
        parser.add_argument("action", choices=["check", "migrate", "grants"])

    def handle(self, *args, **options):
        action = options["action"]
        expected = RUNTIME if action == "check" else MIGRATOR
        try:
            if connection.vendor != "postgresql" or connection.pg_version // 10000 != 16:
                raise ValueError("PostgreSQL 16 required")
            with connection.cursor() as cursor:
                cursor.execute("""SELECT current_user, session_user, rolsuper, rolcreatedb,
                    rolcreaterole, rolreplication, rolbypassrls,
                    EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
                    FROM pg_roles r WHERE rolname=current_user""")
                identity = cursor.fetchone()
                if not identity or identity[:2] != (expected, expected) or any(identity[2:]):
                    raise ValueError("Incorrect or privileged database identity")
                if action == "check":
                    cursor.execute("""SELECT
                        pg_catalog.has_database_privilege(current_user,pg_catalog.current_database(),'CREATE,TEMPORARY')
                        OR pg_catalog.pg_has_role(current_user,
                            (SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname='public'),'MEMBER')""")
                    if cursor.fetchone()[0]:
                        raise ValueError("Excess runtime database privilege or schema ownership")
                if action != "check":
                    cursor.execute("""SELECT pg_get_userbyid(datdba),
                        (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public')
                        FROM pg_database WHERE datname=current_database()""")
                    if cursor.fetchone() != (MIGRATOR, MIGRATOR):
                        raise ValueError("Existing database needs separately approved adoption")
            if action == "migrate":
                call_command("migrate", interactive=False, verbosity=options["verbosity"])
            if action in {"migrate", "grants"}:
                self.grants()
            else:
                executor = MigrationExecutor(connection)
                if executor.migration_plan(executor.loader.graph.leaf_nodes()):
                    raise ValueError("Pending migrations")
                require_incident_backend()
                with connection.cursor() as cursor:
                    for table, privileges in table_privileges().items():
                        for privilege in privileges.split(","):
                            cursor.execute("SELECT has_table_privilege(current_user,%s,%s)", [table, privilege])
                            if not cursor.fetchone()[0]:
                                raise ValueError("Missing runtime table permission")
                        forbidden = {"TRUNCATE", "TRIGGER", "REFERENCES", "SELECT", "INSERT", "UPDATE", "DELETE"} - set(privileges.split(","))
                        cursor.execute("SELECT has_table_privilege(current_user,%s,%s)", [table, ",".join(sorted(forbidden))])
                        if cursor.fetchone()[0]:
                            raise ValueError("Excess runtime table permission")
                    cursor.execute("""SELECT EXISTS (SELECT FROM pg_class c
                        JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname='public' AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user))""")
                    if cursor.fetchone()[0]:
                        raise ValueError("Runtime owns schema objects")
                    cursor.execute("""SELECT count(*) FROM pg_class c
                        JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname='public' AND c.relkind='S' AND NOT (
                        has_sequence_privilege(current_user,c.oid,'USAGE') AND
                        has_sequence_privilege(current_user,c.oid,'SELECT'))""")
                    if cursor.fetchone()[0]:
                        raise ValueError("Missing runtime sequence permission")
            self.stdout.write(f"Database access {action}: ready ({expected})")
        except Exception:
            # Connection errors can contain connection details. Keep CLI/container logs generic.
            raise CommandError("Database access check failed; inspect roles, migrations and grants privately.") from None

    def grants(self):
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {RUNTIME}")
            for table, privileges in table_privileges().items():
                cursor.execute(f"GRANT {privileges} ON TABLE {connection.ops.quote_name(table)} TO {RUNTIME}")
            cursor.execute(f"REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {RUNTIME}")
            cursor.execute(f"GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO {RUNTIME}")
            # New tables start with append/read only; reconciliation grants reviewed model CRUD.
            cursor.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT,INSERT ON TABLES TO {RUNTIME}")
            cursor.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE,SELECT ON SEQUENCES TO {RUNTIME}")
