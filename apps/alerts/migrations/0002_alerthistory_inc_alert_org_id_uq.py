from django.db import migrations, models


def forwards(apps, schema_editor):
    with schema_editor.connection.cursor() as cursor:
        if schema_editor.connection.vendor == "postgresql":
            cursor.execute("SET lock_timeout = '3s'")
            try:
                cursor.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='public.alerts_alerthistory'::regclass AND conname='inc_alert_org_id_uq'")
                constraint = cursor.fetchone()
                cursor.execute("SELECT pg_get_indexdef(i.oid), x.indisvalid, x.indisready FROM pg_class i JOIN pg_namespace n ON n.oid=i.relnamespace JOIN pg_index x ON x.indexrelid=i.oid WHERE n.nspname='public' AND i.relname='inc_alert_org_id_uq'")
                index = cursor.fetchone()
                expected = 'CREATE UNIQUE INDEX inc_alert_org_id_uq ON public.alerts_alerthistory USING btree (organization_id, id)'
                if index and index[0] != expected:
                    raise RuntimeError('Unexpected incident support index definition; explicit review required')
                if constraint:
                    if constraint[0] != 'UNIQUE (organization_id, id)' or not index or not all(index[1:]):
                        raise RuntimeError('Invalid incident support constraint; explicit review required')
                    return
                if index and not all(index[1:]):
                    cursor.execute('DROP INDEX CONCURRENTLY public.inc_alert_org_id_uq')
                    index = None
                if not index:
                    cursor.execute('CREATE UNIQUE INDEX CONCURRENTLY inc_alert_org_id_uq ON public.alerts_alerthistory (organization_id, id)')
                cursor.execute('ALTER TABLE public.alerts_alerthistory ADD CONSTRAINT inc_alert_org_id_uq UNIQUE USING INDEX inc_alert_org_id_uq')
            finally:
                cursor.execute("RESET lock_timeout")
        else:
            cursor.execute('CREATE UNIQUE INDEX inc_alert_org_id_uq ON alerts_alerthistory (organization_id, id)')


def backwards(apps, schema_editor):
    with schema_editor.connection.cursor() as cursor:
        if schema_editor.connection.vendor == "postgresql":
            cursor.execute('ALTER TABLE alerts_alerthistory DROP CONSTRAINT inc_alert_org_id_uq')
        else:
            cursor.execute('DROP INDEX inc_alert_org_id_uq')


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("alerts", "0001_initial")]
    operations = [migrations.SeparateDatabaseAndState(
        database_operations=[migrations.RunPython(forwards, backwards)],
        state_operations=[migrations.AddConstraint(model_name="alerthistory",
            constraint=models.UniqueConstraint(fields=("organization", "id"), name="inc_alert_org_id_uq"))],
    )]
