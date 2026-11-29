"""Keep reverse-relation collection safe when this PG-only app is unavailable."""
from django.db import connections
from django.db.models import PROTECT


def protect_incident_reference(collector, field, sub_objects, using):
    db = connections[using]
    if db.vendor != "postgresql":
        return
    # Django's deletion collector ignores required_db_vendor and migration state.
    with db.cursor() as cursor:
        cursor.execute("SELECT to_regclass(%s)", ["public." + field.model._meta.db_table])
        present = cursor.fetchone()[0] is not None
    if present and sub_objects:
        PROTECT(collector, field, sub_objects, using)


protect_incident_reference.lazy_sub_objs = True
