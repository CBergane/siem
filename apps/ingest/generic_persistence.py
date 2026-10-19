"""Bind one trusted generic log to the existing signal-free receipt writer.

Validate before binding; never mutate the prepared log or acknowledgment.
Only deliver()'s receipt insert winner may invoke persistence.
"""
from apps.ingest.generic_v2 import PreparedGenericLog
from apps.ingest.log_persistence import prepare_log_delivery
from apps.ingest.logs_v2 import PreparedLogs
from apps.ingest.receipt_service import PreparedDelivery


def prepare_generic_log_delivery(prepared: PreparedGenericLog) -> PreparedDelivery:
    return prepare_log_delivery(PreparedLogs(
        logs=(prepared.log,), response_body=prepared.response_body, rejected=(),
        server_name=prepared.server_name, http_status=prepared.http_status,
    ))
