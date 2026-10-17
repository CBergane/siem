"""Standalone PostgreSQL nonce admission; deliberately disconnected from HTTP.

Call only after current registry authorization and HMAC v2 verification. UUIDs
must come from the authenticated organization/agent, never request payloads.
No production readiness provider is approved; the default remains closed.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Protocol
from uuid import UUID

from psycopg2 import Error as PsycopgError
from psycopg2.extensions import TRANSACTION_STATUS_IDLE

from django.db import DEFAULT_DB_ALIAS, DatabaseError, connections, transaction
from django.utils.connection import ConnectionDoesNotExist

from apps.ingest.models import IngestNonce


class ReservationResult(str, Enum):
    RESERVED = "reserved"
    REPLAY = "replay"
    STALE = "stale"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class ClockBounds:
    earliest: datetime
    latest: datetime


class NonceReadiness(Protocol):
    def clock_bounds(self, *, using: str) -> ClockBounds:
        """Attest primary identity, durability, recovery fence and trusted UTC.

        Raise on uncertainty. Each call must validate synchronization evidence
        aged at most 10 seconds against monotonic time, rejecting clock steps
        and offsets above 30 seconds. Bounds must narrowly cover the expected
        synchronized primary time at the next SQL sample, with width <=60s.
        See the Phase 1B.3d operations note; no production implementation exists.
        """
        ...


# Both checks use a single primary sample, including fractional-second flooring.
_CLOCK_SQL = """
WITH sampled_clock AS MATERIALIZED (
    SELECT clock_timestamp() AS sampled_at
), admission_clock AS MATERIALIZED (
    SELECT sampled_at,
           (sampled_at BETWEEN %s::timestamptz AND %s::timestamptz
            AND NOT pg_is_in_recovery()
            AND current_setting('transaction_read_only') = 'off'
            AND current_setting('fsync') = 'on'
            AND current_setting('full_page_writes') = 'on'
            AND current_setting('synchronous_commit') = 'on') AS trusted,
           (%s::numeric BETWEEN floor(extract(epoch FROM sampled_at)) - 300
                            AND floor(extract(epoch FROM sampled_at)) + 300) AS fresh
    FROM sampled_clock
)
"""


def _clock_parameters(readiness, using, signed_timestamp):
    try:
        bounds = readiness.clock_bounds(using=using)
        if not isinstance(bounds, ClockBounds):
            return None
        if not all(isinstance(t, datetime) and t.utcoffset() is not None
                   for t in (bounds.earliest, bounds.latest)):
            return None
        if not timedelta(0) <= bounds.latest - bounds.earliest <= timedelta(seconds=60):
            return None
        return [bounds.earliest, bounds.latest, signed_timestamp]
    except Exception:
        # Provider diagnostics may contain sensitive operational information.
        return None


def reserve_nonce(
    *, organization_uuid: UUID, agent_uuid: UUID, nonce: bytes,
    signed_timestamp: int, readiness: NonceReadiness | None = None,
    using: str = DEFAULT_DB_ALIAS,
) -> ReservationResult:
    """Commit one scoped nonce independently, or return a bounded rejection.

    RESERVED means commit was acknowledged and the final trusted primary time
    remained fresh. Every other outcome prohibits downstream persistence; it
    does not prove the nonce is unused. Never retry uncertain authentication or
    delete a committed nonce after a later failure. Malformed service inputs
    raise a fixed ValueError; database/provider diagnostics are never exposed.
    """
    if (not isinstance(organization_uuid, UUID) or not isinstance(agent_uuid, UUID)
            or not isinstance(nonce, bytes) or len(nonce) != 32
            or type(signed_timestamp) is not int or not 1 <= signed_timestamp <= 2**63 - 1):
        raise ValueError("Invalid nonce reservation input")
    if readiness is None:
        return ReservationResult.UNAVAILABLE

    try:
        db = connections[using]
        if db.vendor != "postgresql" or db.in_atomic_block:
            return ReservationResult.UNAVAILABLE
        if not db.get_autocommit():
            return ReservationResult.UNAVAILABLE
        # Raw BEGIN or driver changes can leave Django's transaction flags stale.
        if (not db.connection.autocommit
                or db.connection.info.transaction_status != TRANSACTION_STATUS_IDLE):
            return ReservationResult.UNAVAILABLE
        params = _clock_parameters(readiness, using, signed_timestamp)
        if params is None:
            return ReservationResult.UNAVAILABLE

        table = db.ops.quote_name(IngestNonce._meta.db_table)
        with transaction.atomic(using=using, durable=True):
            with db.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cursor.execute("SET LOCAL synchronous_commit = 'on'")
                cursor.execute("SET LOCAL lock_timeout = '2s'")
                cursor.execute("SET LOCAL statement_timeout = '10s'")
                cursor.execute(_CLOCK_SQL + f"""
                    , inserted AS (
                        INSERT INTO {table}
                            (organization_uuid, agent_uuid, nonce, admitted_at, expires_at)
                        SELECT %s, %s, %s, sampled_at, sampled_at + interval '660 seconds'
                        FROM admission_clock WHERE trusted AND fresh
                        ON CONFLICT ON CONSTRAINT ing_nonce_scope_uq DO NOTHING
                        RETURNING id
                    )
                    SELECT trusted, fresh, (SELECT id FROM inserted) FROM admission_clock
                    """, [*params, organization_uuid, agent_uuid, nonce])
                row = cursor.fetchone()

        # Even a rejected post-commit check must leave any reservation spent.
        if row is None or not row[0]:
            return ReservationResult.UNAVAILABLE
        if not row[1]:
            return ReservationResult.STALE
        result = ReservationResult.RESERVED if row[2] is not None else ReservationResult.REPLAY
        params = _clock_parameters(readiness, using, signed_timestamp)
        if params is None:
            return ReservationResult.UNAVAILABLE
        with db.cursor() as cursor:
            cursor.execute(_CLOCK_SQL + "SELECT trusted, fresh FROM admission_clock", params)
            final = cursor.fetchone()
        if final is None or not final[0]:
            return ReservationResult.UNAVAILABLE
        return result if final[1] else ReservationResult.STALE
    except (DatabaseError, ConnectionDoesNotExist, PsycopgError):
        return ReservationResult.UNAVAILABLE
