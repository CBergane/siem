"""Standalone durable receipts; deliberately disconnected from HTTP ingestion.

Call only after current tenant/agent/source authorization and nonce admission.
Identity UUIDs must come from authenticated registry objects, never payloads.
Hooks are trusted application code: prepare is in-memory only; persist writes
all outputs on the supplied alias and returns their count. Neither hook may
manage transactions, use other connections, register commit hooks, publish work
or perform network/external effects. This interface is not a Python sandbox.
Future HTTP integration must audit each persist callback for same-transaction
writes, nested savepoint rollbacks, other connections and external effects.
A returned count alone does not prove that all outputs exist.
"""
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from uuid import UUID

from psycopg2 import Error as PsycopgError
from psycopg2.extensions import TRANSACTION_STATUS_IDLE, TRANSACTION_STATUS_INTRANS

from django.db import DEFAULT_DB_ALIAS, DatabaseError, connections, transaction
from django.utils.connection import ConnectionDoesNotExist

from apps.ingest.hmac_v2 import _PATHS
from apps.ingest.models import IngestReceipt


class ReceiptOutcome(str, Enum):
    COMMITTED = "committed"
    REPLAY = "replay"
    CONFLICT = "conflict"
    REJECTED = "rejected"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class ReceiptResult:
    outcome: ReceiptOutcome
    http_status: int | None = None
    response_body: bytes | None = None


@dataclass(frozen=True)
class PreparedDelivery:
    http_status: int
    response_body: bytes
    persist: Callable[..., int]


class _Unavailable(Exception):
    pass


def _reject_json_constant(_value):
    raise ValueError("Invalid JSON constant")


def _validate_plan(plan, delivery_uuid, canonical_path):
    expected_status = 201 if canonical_path == "/api/v1/ingest/log/" else 202
    if (not isinstance(plan, PreparedDelivery) or type(plan.http_status) is not int
            or plan.http_status != expected_status or not callable(plan.persist)
            or not isinstance(plan.response_body, bytes)
            or not 1 <= len(plan.response_body) <= 65536):
        raise ValueError
    body = json.loads(plan.response_body.decode("utf-8"), parse_constant=_reject_json_constant)
    if not isinstance(body, dict) or body.get("delivery_id") != str(delivery_uuid):
        raise ValueError
    accepted, rejected = body.get("accepted_count"), body.get("rejected")
    if (type(accepted) is not int or not 0 <= accepted <= 1000
            or not isinstance(rejected, list) or not 1 <= accepted + len(rejected) <= 1000):
        raise ValueError
    indices = []
    for item in rejected:
        if (not isinstance(item, dict) or type(item.get("index")) is not int
                or not 0 <= item["index"] < accepted + len(rejected)
                or not isinstance(item.get("code"), str) or not item["code"]):
            raise ValueError
        indices.append(item["index"])
    expected_result = "partial" if accepted and rejected else "accepted" if accepted else "rejected"
    if len(set(indices)) != len(indices) or body.get("result") != expected_result:
        raise ValueError
    if expected_status == 201:
        log_id = body.get("log_id")
        if (accepted != 1 or rejected or not isinstance(log_id, str)
                or str(UUID(log_id)) != log_id):
            raise ValueError
    return accepted


def _stored_result(row, fingerprint):
    if (row[0], row[1], bytes(row[2])) != fingerprint:
        return ReceiptResult(ReceiptOutcome.CONFLICT)
    return ReceiptResult(ReceiptOutcome.REPLAY, row[3], bytes(row[4]))


def _check_transaction(db):
    if (not db.in_atomic_block or db.needs_rollback or db.closed_in_transaction
            or len(db.atomic_blocks) != 1 or db.run_on_commit
            or db.connection.info.transaction_status != TRANSACTION_STATUS_INTRANS):
        raise _Unavailable


def _no_preparation_queries(execute, sql, params, many, context):
    raise _Unavailable


def deliver(
    *, organization_uuid: UUID, agent_uuid: UUID, delivery_uuid: UUID,
    method: str, canonical_path: str, raw_body: bytes,
    prepare: Callable[[], PreparedDelivery], using: str = DEFAULT_DB_ALIAS,
) -> ReceiptResult:
    """Commit a complete receipt and outputs once, or return a bounded failure.

Only COMMITTED/REPLAY carry a successful status and exact original bytes, and
only after confirmed commit. UNAVAILABLE never proves that nothing committed;
a future caller must retry the same delivery with fresh authentication. A
ValueError from pure preparation (or invalid plan) yields REJECTED only after
checking again for a racing committed receipt. Other hook failures are closed.
Malformed service arguments raise a fixed ValueError before database access.
"""
    if (not isinstance(organization_uuid, UUID) or not isinstance(agent_uuid, UUID)
            or not isinstance(delivery_uuid, UUID) or delivery_uuid.version != 4
            or method != "POST" or not isinstance(canonical_path, str)
            or canonical_path not in _PATHS or not isinstance(raw_body, bytes)
            or len(raw_body) > 1048576 or not callable(prepare)):
        raise ValueError("Invalid receipt service input")
    fingerprint = (method, canonical_path, hashlib.sha256(raw_body).digest())
    scope = [organization_uuid, agent_uuid, delivery_uuid]
    try:
        db = connections[using]
        if db.vendor != "postgresql" or db.in_atomic_block or not db.get_autocommit():
            return ReceiptResult(ReceiptOutcome.UNAVAILABLE)
        # Raw BEGIN/driver changes can leave Django's transaction flags stale.
        if (not db.connection.autocommit
                or db.connection.info.transaction_status != TRANSACTION_STATUS_IDLE):
            return ReceiptResult(ReceiptOutcome.UNAVAILABLE)
        table = db.ops.quote_name(IngestReceipt._meta.db_table)
        lookup = f"""
            SELECT method, canonical_path, body_sha256, http_status, response_body
            FROM {table}
            WHERE organization_uuid = %s AND agent_uuid = %s AND delivery_uuid = %s
        """
        with transaction.atomic(using=using, durable=True):
            with db.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cursor.execute("SET LOCAL synchronous_commit = 'on'")
                cursor.execute("SET LOCAL lock_timeout = '2s'")
                cursor.execute("SET LOCAL statement_timeout = '10s'")
                cursor.execute("""
                    SELECT NOT pg_is_in_recovery()
                        AND current_setting('transaction_read_only') = 'off'
                        AND current_setting('fsync') = 'on'
                        AND current_setting('full_page_writes') = 'on'
                        AND current_setting('synchronous_commit') = 'on'
                """)
                if cursor.fetchone() != (True,):
                    raise _Unavailable
                cursor.execute(lookup, scope)
                row = cursor.fetchone()
                if row is not None:
                    result = _stored_result(row, fingerprint)
                else:
                    try:
                        with db.execute_wrapper(_no_preparation_queries):
                            plan = prepare()
                        accepted = _validate_plan(plan, delivery_uuid, canonical_path)
                    except ValueError:
                        _check_transaction(db)
                        cursor.execute(lookup, scope)
                        row = cursor.fetchone()
                        result = (_stored_result(row, fingerprint) if row is not None
                                  else ReceiptResult(ReceiptOutcome.REJECTED))
                    except Exception:
                        raise _Unavailable from None
                    else:
                        _check_transaction(db)
                        cursor.execute(f"""
                            INSERT INTO {table}
                                (organization_uuid, agent_uuid, delivery_uuid, method,
                                 canonical_path, body_sha256, recorded_at, http_status, response_body)
                            VALUES (%s, %s, %s, %s, %s, %s, clock_timestamp(), %s, %s)
                            ON CONFLICT ON CONSTRAINT ing_receipt_scope_uq DO NOTHING
                            RETURNING id
                        """, [*scope, *fingerprint, plan.http_status, plan.response_body])
                        if cursor.fetchone() is None:
                            # A fresh statement sees the unique-index winner's committed row.
                            cursor.execute(lookup, scope)
                            row = cursor.fetchone()
                            if row is None:
                                raise _Unavailable
                            result = _stored_result(row, fingerprint)
                        else:
                            try:
                                written = plan.persist(using=using)
                            except Exception:
                                raise _Unavailable from None
                            _check_transaction(db)
                            if type(written) is not int or written != accepted:
                                raise _Unavailable
                            result = ReceiptResult(
                                ReceiptOutcome.COMMITTED, plan.http_status, plan.response_body,
                            )
                _check_transaction(db)
        return result
    except (DatabaseError, ConnectionDoesNotExist, PsycopgError, _Unavailable):
        return ReceiptResult(ReceiptOutcome.UNAVAILABLE)
