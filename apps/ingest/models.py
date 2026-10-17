"""PostgreSQL security ledgers, independent of registry and event lifetimes."""
from datetime import timedelta

from django.db import models
from django.db.models.functions import Cast, Substr
from django.db.models.lookups import Exact, In, Range


class IngestNonce(models.Model):
    id = models.BigAutoField(primary_key=True)
    organization_uuid = models.UUIDField()
    agent_uuid = models.UUIDField()
    nonce = models.BinaryField(max_length=32)
    admitted_at = models.DateTimeField()
    expires_at = models.DateTimeField()

    class Meta:
        required_db_vendor = "postgresql"
        constraints = [
            models.UniqueConstraint(
                fields=["organization_uuid", "agent_uuid", "nonce"],
                name="ing_nonce_scope_uq",
            ),
            models.CheckConstraint(
                condition=Exact(models.Func(
                    "nonce", function="OCTET_LENGTH", output_field=models.IntegerField(),
                ), 32),
                name="ing_nonce_bytes_ck",
            ),
            models.CheckConstraint(
                condition=models.Q(expires_at=models.F("admitted_at") + timedelta(seconds=660)),
                name="ing_nonce_expiry_ck",
            ),
            models.CheckConstraint(
                condition=(
                    models.Func("admitted_at", function="ISFINITE", output_field=models.BooleanField())
                    & models.Func("expires_at", function="ISFINITE", output_field=models.BooleanField())
                ),
                name="ing_nonce_time_ck",
            ),
        ]
        indexes = [models.Index(fields=["expires_at", "id"], name="ing_nonce_expiry_idx")]


class IngestReceipt(models.Model):
    id = models.BigAutoField(primary_key=True)
    organization_uuid = models.UUIDField()
    agent_uuid = models.UUIDField()
    delivery_uuid = models.UUIDField()
    method = models.CharField(max_length=4)
    canonical_path = models.CharField(max_length=64)
    body_sha256 = models.BinaryField(max_length=32)
    recorded_at = models.DateTimeField()
    http_status = models.PositiveSmallIntegerField()
    response_body = models.BinaryField()

    class Meta:
        required_db_vendor = "postgresql"
        constraints = [
            models.UniqueConstraint(
                fields=["organization_uuid", "agent_uuid", "delivery_uuid"],
                name="ing_receipt_scope_uq",
            ),
            models.CheckConstraint(condition=models.Q(method="POST"), name="ing_receipt_method_ck"),
            models.CheckConstraint(
                condition=models.Q(canonical_path__in=(
                    "/api/v1/ingest/haproxy/",
                    "/api/v1/ingest/nginx/",
                    "/api/v1/ingest/crowdsec/",
                    "/api/v1/ingest/fail2ban/",
                    "/api/v1/ingest/log/",
                    "/api/v1/ingest/inventory/services/",
                    "/api/v1/ingest/inventory/",
                )),
                name="ing_receipt_path_ck",
            ),
            models.CheckConstraint(
                condition=Exact(models.Func(
                    "body_sha256", function="OCTET_LENGTH", output_field=models.IntegerField(),
                ), 32),
                name="ing_receipt_hash_ck",
            ),
            models.CheckConstraint(
                condition=models.Func("recorded_at", function="ISFINITE", output_field=models.BooleanField()),
                name="ing_receipt_time_ck",
            ),
            models.CheckConstraint(
                condition=(
                    Exact(Substr(Cast("delivery_uuid", models.CharField()), 15, 1), "4")
                    & In(Substr(Cast("delivery_uuid", models.CharField()), 20, 1), ("8", "9", "a", "b"))
                ),
                name="ing_receipt_v4_ck",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(canonical_path="/api/v1/ingest/log/", http_status=201)
                    | (~models.Q(canonical_path="/api/v1/ingest/log/") & models.Q(http_status=202))
                ),
                name="ing_receipt_status_ck",
            ),
            models.CheckConstraint(
                condition=Range(models.Func(
                    "response_body", function="OCTET_LENGTH", output_field=models.IntegerField(),
                ), (1, 65536)),
                name="ing_receipt_body_ck",
            ),
        ]
