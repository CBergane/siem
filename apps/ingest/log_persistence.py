"""Bind trusted pure log plans to the receipt transaction, without save signals.

Prepare a fresh plan per delivery attempt and never mutate it after binding.
Only deliver()'s insert winner may invoke this callback on its supplied alias.
"""
from django.db import connections

from apps.ingest.logs_v2 import PreparedLogs
from apps.ingest.receipt_service import PreparedDelivery
from apps.logs.models import SecurityLog
from apps.logs.services.server_discovery import ServerDiscoveryService
from apps.organizations.models import Organization


def prepare_log_delivery(prepared: PreparedLogs) -> PreparedDelivery:
    def persist(*, using):
        if not prepared.logs:
            return 0
        db = connections[using]
        fields = SecurityLog._meta.concrete_fields
        columns = ", ".join(db.ops.quote_name(field.column) for field in fields)
        placeholders = "(" + ", ".join(["%s"] * len(fields)) + ")"
        # bulk_create runs auto timestamp pre_save; direct field adapters preserve the plan.
        params = [field.get_db_prep_save(getattr(log, field.attname), connection=db)
                  for log in prepared.logs for field in fields]
        with db.cursor() as cursor:
            cursor.execute(
                f"INSERT INTO {db.ops.quote_name(SecurityLog._meta.db_table)} ({columns}) VALUES "
                + ", ".join([placeholders] * len(prepared.logs)), params,
            )
            written = cursor.rowcount
        ServerDiscoveryService.discover_or_update_server(
            Organization(pk=prepared.logs[0].organization_id), prepared.server_name, using=using,
        )
        return written

    return PreparedDelivery(prepared.http_status, prepared.response_body, persist)
