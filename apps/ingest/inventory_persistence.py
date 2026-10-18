"""Bind pure inventory plans to the receipt service's transaction and alias.

Trusted callers prepare with registry ownership and an explicit trusted time.
Pass the bound plan to deliver(); its insert winner alone invokes persistence.
"""
from apps.ingest.inventory_v2 import PreparedInventory
from apps.ingest.receipt_service import PreparedDelivery


def prepare_inventory_delivery(prepared: PreparedInventory) -> PreparedDelivery:
    def persist(*, using):
        prepared.snapshot.save(force_insert=True, using=using)
        return 1

    return PreparedDelivery(prepared.http_status, prepared.response_body, persist)
