"""Run through manage.py shell against a disposable, migrated R2 database only."""
from django.core.management import call_command, CommandError
from django.db import connection, DatabaseError, transaction

call_command("database_access", "check")
with connection.cursor() as cursor:
    cursor.execute("SELECT current_user,session_user")
    assert cursor.fetchone() == ("siem_app_runtime", "siem_app_runtime")

for action in ("migrate", "grants"):
    try:
        call_command("database_access", action)
    except CommandError:
        pass
    else:
        raise AssertionError("Runtime accepted a migrator operation")

operations = [
    "CREATE TABLE public.r2_forbidden (id integer)",
    "CREATE TEMP TABLE r2_forbidden_temp (id integer)",
    "ALTER TABLE public.incidents_incident ADD COLUMN r2_forbidden integer",
    "DROP TABLE public.incidents_incidentalert",
    "TRUNCATE public.incidents_incidentactivity",
    "ALTER TABLE public.incidents_incidentnote DISABLE TRIGGER ALL",
    "ALTER TABLE public.incidents_incident OWNER TO siem_app_runtime",
    "UPDATE public.incidents_incidentactivity SET sequence=sequence",
    "DELETE FROM public.incidents_incidentnote",
    "UPDATE public.incidents_incidentalert SET id=id",
    "UPDATE public.django_migrations SET name=name",
    "SET ROLE siem_bootstrap",
    "SET ROLE siem_migrator",
    "GRANT siem_migrator TO siem_app_runtime",
    "CREATE ROLE r2_forbidden_role",
    "SET session_replication_role=replica",
]
for operation in operations:
    try:
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(operation)
            transaction.set_rollback(True)
    except DatabaseError as error:
        assert getattr(error.__cause__, "pgcode", None) == "42501", operation
    else:
        raise AssertionError("Runtime operation unexpectedly permitted: " + operation)

call_command("database_access", "check")
print(f"Runtime privilege denials: {len(operations)} passed; migrator commands: 2 denied")
