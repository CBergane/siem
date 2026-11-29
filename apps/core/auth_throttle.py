"""Inactive shared password-attempt storage; no middleware or signal registration.

An operator must provision the fingerprint readiness key and an empty registry,
both with finite TTLs, using separate credentials. The application never creates
or renews readiness. Missing control state fails closed, including after expiry.
Redis must be dedicated, noeviction, and access-controlled. Persistence, restore,
monitoring, request integration and production activation are separate work.
"""

from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

import redis
from redis.backoff import NoBackoff
from redis.retry import Retry


MAX_ACCOUNTS = 64
MAX_PEER_BYTES = 65_536
MAX_PEERS = 2_000
MAX_REGISTRY_BYTES = 262_144
CLEANUP_BATCH = 32


@dataclass(frozen=True)
class Policy:
    source_period_ms: int = 1_000
    admin_period_ms: int = 60_000
    lifetime_ms: int = 900_000

    def __post_init__(self):
        values = (self.source_period_ms, self.admin_period_ms, self.lifetime_ms)
        if any(type(v) is not int or v < 1 or v > 900_000 for v in values):
            raise ValueError("invalid throttle timing policy")
        if self.lifetime_ms < max(30 * self.source_period_ms, 5 * self.admin_period_ms):
            raise ValueError("state lifetime must cover complete bucket refill")


@dataclass(frozen=True)
class Ticket:
    peer: str = field(repr=False)
    account: str = field(repr=False)
    token: str = field(repr=False)
    expires_ms: int


@dataclass(frozen=True)
class Admission:
    status: str
    retry_after_ms: int = 0
    ticket: Ticket | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Settlement:
    status: str


# All reads/validation/serialization precede writes. A script error is not a
# rollback: admission reserves registry capacity first, then commits peer state.
_COMMON = r"""
local fingerprint, peer, account, token = ARGV[1], ARGV[2], ARGV[3], ARGV[4]
local lifetime = tonumber(ARGV[5])
local sourcePeriod, adminPeriod = tonumber(ARGV[6]), tonumber(ARGV[7])
local maxAccounts, maxBytes, maxPeers, maxRegistryBytes, cleanupBatch = 64, 65536, 2000, 262144, 32
local function integer(x)
    return type(x) == 'number' and x >= 0 and x < 9007199254740991 and x == math.floor(x)
end
local function hex(x, n)
    return type(x) == 'string' and #x == n and not string.find(x, '[^0-9a-f]')
end
local function fields(value, expected)
    if type(value) ~= 'table' then return false end
    local count = 0
    for k in pairs(value) do
        if not expected[k] then return false end
        count = count + 1
    end
    local wanted = 0
    for k in pairs(expected) do wanted = wanted + 1 end
    return count == wanted
end
local function object(key, limit)
    if redis.call('STRLEN', key) > limit then return nil end
    local raw = redis.call('GET', key)
    if not raw or redis.call('PTTL', key) <= 0 then return nil end
    local ok, value = pcall(cjson.decode, raw)
    if not ok or type(value) ~= 'table' then return nil end
    return value
end
if not hex(fingerprint, 64) or not hex(peer, 64) or
   (account ~= '' and not hex(account, 64)) or not hex(token, 32) or
   not integer(lifetime) or not integer(sourcePeriod) or not integer(adminPeriod) or
   sourcePeriod < 1 or adminPeriod < 1 or lifetime > 900000 or
   lifetime < math.max(30 * sourcePeriod, 5 * adminPeriod) then
    return {2, 30000}
end
local stamp = redis.call('TIME')
local now = tonumber(stamp[1]) * 1000 + math.floor(tonumber(stamp[2]) / 1000)
if redis.call('STRLEN', KEYS[3]) ~= 64 or redis.call('GET', KEYS[3]) ~= fingerprint then
    return {2, 30000}
end
local readyTTL = redis.call('PTTL', KEYS[3])
if readyTTL <= 0 then return {2, 30000} end
local registry = object(KEYS[2], maxRegistryBytes)
if not registry or not fields(registry, {fingerprint=true, peers=true}) or
   registry.fingerprint ~= fingerprint or type(registry.peers) ~= 'table' then return {2, 30000} end
local peers, cleaned = 0, 0
local registryUntil = now + readyTTL + 1000
for id, expires in pairs(registry.peers) do
    if not hex(id, 64) or not integer(expires) or expires > now+lifetime then return {2, 30000} end
    peers = peers + 1
    if peers > maxPeers then return {2, 30000} end
    registryUntil = math.max(registryUntil, expires)
end
-- Cleanup never derives or accesses another peer's Redis key.
-- Prioritize the caller so an expired ghost outside the arbitrary batch cannot
-- remain blocked forever. It consumes one of the same 32 cleanup positions.
if registry.peers[peer] and registry.peers[peer] <= now then
    registry.peers[peer] = nil
    peers = peers - 1
    cleaned = 1
end
for id, expires in pairs(registry.peers) do
    if expires <= now and cleaned < cleanupBatch then
        registry.peers[id] = nil
        peers = peers - 1
        cleaned = cleaned + 1
    end
end
local rawLength = redis.call('STRLEN', KEYS[1])
if rawLength > maxBytes then return {2, 30000} end
local state = nil
if rawLength > 0 then
    state = object(KEYS[1], maxBytes)
    if not state or not fields(state, {fingerprint=true, peer=true, time=true, expires=true, source=true, admin=true, pairs=true}) or
       state.fingerprint ~= fingerprint or state.peer ~= peer or
       not integer(state.time) or state.time > now or not integer(state.expires) or
       state.expires ~= state.time + lifetime or state.expires <= now or
       not integer(state.source) or state.source > 30 * sourcePeriod or
       not integer(state.admin) or state.admin > 5 * adminPeriod or
       type(state.pairs) ~= 'table' or registry.peers[peer] == nil or
       registry.peers[peer] < state.expires then return {2, 30000} end
    local accounts, seen = 0, {}
    for id, slots in pairs(state.pairs) do
        if not hex(id, 64) or type(slots) ~= 'table' then return {2, 30000} end
        accounts = accounts + 1
        if accounts > maxAccounts or #slots < 1 or #slots > 5 then return {2, 30000} end
        local count = 0
        for index, slot in pairs(slots) do
            count = count + 1
            if not integer(index) or index < 1 or index > #slots or
               not fields(slot, {id=true, expires=true, status=true}) or not hex(slot.id, 32) or
               seen[slot.id] or not integer(slot.expires) or slot.expires <= state.time or
               slot.expires > state.expires or (slot.status ~= 'p' and slot.status ~= 'f') then return {2, 30000} end
            seen[slot.id] = true
        end
        if count ~= #slots then return {2, 30000} end
    end
    for id, slots in pairs(state.pairs) do
        local kept = {}
        for _, slot in ipairs(slots) do
            if slot.expires > now then kept[#kept + 1] = slot end
        end
        if #kept == 0 then state.pairs[id] = nil else state.pairs[id] = kept end
    end
elseif redis.call('GET', KEYS[1]) then
    -- An existing empty string is corrupt, not a new bucket.
    return {2, 30000}
end
"""

ADMISSION_LUA = _COMMON + r"""
if ARGV[8] ~= '0' and ARGV[8] ~= '1' then return {2, 30000} end
if not state then
    -- A registered peer without state can be a failed earlier write. Do not
    -- reinitialize its budget before that conservative reservation expires.
    if registry.peers[peer] then return {2, 30000} end
    if peers >= maxPeers then return {2, 30000} end
    state = {fingerprint=fingerprint, peer=peer, time=now, expires=now+lifetime,
             source=30*sourcePeriod, admin=5*adminPeriod, pairs={}}
end
local elapsed = now - state.time
state.source = math.min(30 * sourcePeriod, state.source + elapsed)
state.admin = math.min(5 * adminPeriod, state.admin + elapsed)
if state.source < sourcePeriod then return {1, sourcePeriod-state.source} end
state.source = state.source - sourcePeriod
local limited, retry = false, 0
if ARGV[8] == '1' then
    if state.admin < adminPeriod then limited = true; retry = adminPeriod-state.admin
    else state.admin = state.admin-adminPeriod end
end
if not limited and account ~= '' then
    local slots = state.pairs[account]
    if slots and #slots >= 5 then
        limited = true; retry = lifetime
        for _, slot in ipairs(slots) do retry = math.min(retry, slot.expires-now) end
    else
        local count = 0
        for _ in pairs(state.pairs) do count = count+1 end
        if not slots and count >= maxAccounts then
            limited = true; retry = lifetime
            for _, other in pairs(state.pairs) do
                for _, slot in ipairs(other) do retry = math.min(retry,slot.expires-now) end
            end
        else
            slots = slots or {}
            for _, slot in ipairs(slots) do if slot.id == token then return {2, 30000} end end
            slots[#slots+1] = {id=token, expires=now+lifetime, status='p'}
            state.pairs[account] = slots
        end
    end
end
state.time = now
state.expires = now+lifetime
registry.peers[peer] = state.expires
registryUntil = math.max(registryUntil,state.expires)
local peerJSON = cjson.encode(state)
local registryJSON = cjson.encode(registry)
if #peerJSON > maxBytes or #registryJSON > maxRegistryBytes then return {2, 30000} end
-- A failed/ambiguous second write cannot authorize; the first write occupies
-- bounded global capacity with a TTL. Neither write can create a TTL-less key.
redis.call('SET',KEYS[2],registryJSON,'PXAT',string.format('%.0f',registryUntil))
redis.call('SET',KEYS[1],peerJSON,'PXAT',string.format('%.0f',state.expires))
if limited then return {1,math.max(1,retry)} end
return {0,0,state.expires}
"""

SETTLEMENT_LUA = _COMMON + r"""
local outcome = ARGV[8]
if outcome ~= 'success' and outcome ~= 'failure' and outcome ~= 'neutral' then return {2,30000} end
if not state or account == '' then return {1,0} end
local slots = state.pairs[account]
if not slots then return {1,0} end
local found = false
for _, slot in ipairs(slots) do
    if slot.id == token and slot.status == 'p' then found = true end
end
-- A duplicate, already-completed or expired reservation cannot clear new slots.
if not found then return {1,0} end
local kept = {}
for _, slot in ipairs(slots) do
    if slot.id == token then
        if outcome == 'failure' then slot.status='f'; kept[#kept+1]=slot end
    elseif outcome ~= 'success' or slot.status ~= 'f' then kept[#kept+1]=slot end
end
if #kept == 0 then state.pairs[account]=nil else state.pairs[account]=kept end
local encoded = cjson.encode(state)
if #encoded > maxBytes then return {2,30000} end
-- This is the sole settlement write, and the last fallible Redis operation.
-- Keep the original absolute expiry and all source/admin credits unchanged.
redis.call('SET',KEYS[1],encoded,'PXAT',string.format('%.0f',state.expires))
return {0,0}
"""


class ThrottleStore:
    """Explicit success is the only permission to verify credentials.

    No automatic retry follows a network/script error. A lost admission reply
    returns unavailable even if Redis committed the conservative reservation.
    Settlement success may clear failures only after the caller observed an
    actual login success; a lost reply does not invalidate that legitimate act.
    Use one long-lived Store per worker. At most 16 storage operations may be
    active; stuck operations retain their resource slot and fail closed. Calls
    may still commit after timeout/close, without authorizing a timed-out login.
    """

    def __init__(self, url, key, namespace="passwords", policy=Policy()):
        if not isinstance(key, bytes) or not 32 <= len(key) <= 128:
            raise ValueError("a separate high-entropy throttle key is required")
        if not isinstance(namespace, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", namespace):
            raise ValueError("invalid throttle namespace")
        if not isinstance(policy, Policy):
            raise ValueError("invalid throttle policy")
        self.policy = policy
        self._key = key
        self.prefix = "siem:auth:" + namespace + ":"
        self.ready_key = self.prefix + "ready"
        self.registry_key = self.prefix + "registry"
        contract = {**asdict(policy), "version": 1, "source_burst": 30, "admin_burst": 5,
                    "pair_limit": 5, "accounts": MAX_ACCOUNTS, "bytes": MAX_PEER_BYTES,
                    "peers": MAX_PEERS, "registry_bytes": MAX_REGISTRY_BYTES, "cleanup": CLEANUP_BATCH}
        self.fingerprint = self._digest(b"policy", namespace.encode() + b"\0" +
                                        json.dumps(contract, sort_keys=True, separators=(",", ":")).encode())
        try:
            if not isinstance(url, str) or urlsplit(url).query or urlsplit(url).fragment:
                raise ValueError("URL options cannot override the resource contract")
            self._redis = redis.Redis.from_url(
                url, socket_connect_timeout=0.1, socket_timeout=0.1,
                retry_on_timeout=False, retry=Retry(NoBackoff(), 0), max_connections=16,
                decode_responses=False,
            )
        except (TypeError, ValueError):
            raise ValueError("invalid throttle connection configuration") from None
        self._operations = threading.BoundedSemaphore(16)
        self._closed = threading.Event()

    def _digest(self, domain, value):
        return hmac.new(self._key, b"siem.auth.v1\0" + domain + b"\0" + value, hashlib.sha256).hexdigest()

    def identity(self, peer, account):
        if not isinstance(peer, str) or len(peer) > 64:
            raise ValueError("invalid peer")
        address = ipaddress.ip_address(peer)
        if isinstance(address, ipaddress.IPv6Address):
            if address.scope_id is not None:
                raise ValueError("invalid peer")
            address = address.ipv4_mapped or address
        if not isinstance(account, str) or len(account) > 4096:
            # Bound allocation before stripping. Never turn excess whitespace
            # into a source-only bypass for an otherwise valid account.
            raise ValueError("invalid account input")
        normalized = account.strip()
        peer_id = self._digest(b"peer", str(address).encode())
        pair_id = ""
        if 0 < len(normalized) <= 254:
            pair_id = self._digest(b"pair", peer_id.encode() + b"\0" + normalized.casefold().encode())
        return peer_id, pair_id

    def peer_key(self, peer_id):
        return self.prefix + "peer:" + peer_id

    def _execute(self, script, peer, account, token, mode):
        # Leave 50ms of the 500ms caller budget for dispatch/scheduling overhead.
        deadline = time.monotonic() + 0.45
        if self._closed.is_set() or not self._operations.acquire(blocking=False):
            return None
        completed = threading.Event()
        replies = []

        def execute():
            try:
                if not self._closed.is_set():
                    replies.append(self._redis.eval(
                        script, 3, self.peer_key(peer), self.registry_key, self.ready_key,
                        self.fingerprint, peer, account, token, self.policy.lifetime_ms,
                        self.policy.source_period_ms, self.policy.admin_period_ms, mode,
                    ))
            except Exception:
                # The caller receives unavailable; never log exception contents.
                # Unknown writes are not retried or treated as rolled back.
                pass
            finally:
                self._operations.release()
                completed.set()

        try:
            # Daemon + bounded slots also cover DNS and progressing reads without
            # patching redis-py or creating an unbounded queue or exit-time join.
            threading.Thread(target=execute, daemon=True).start()
        except RuntimeError:
            self._operations.release()
            return None
        if not completed.wait(max(0, deadline - time.monotonic())) or time.monotonic() > deadline:
            return None
        response = replies[0] if replies else None
        if not isinstance(response, list) or len(response) not in (2, 3):
            return None
        if type(response[0]) is not int or response[0] not in (0, 1, 2):
            return None
        if type(response[1]) is not int or not 0 <= response[1] <= 900_000:
            return None
        return response

    def admit(self, peer, account, *, admin=False):
        try:
            peer_id, pair_id = self.identity(peer, account)
        except (ValueError, TypeError, UnicodeError):
            return Admission("unavailable", 30_000)
        if type(admin) is not bool:
            return Admission("unavailable", 30_000)
        token = secrets.token_hex(16)
        response = self._execute(ADMISSION_LUA, peer_id, pair_id, token, "1" if admin else "0")
        if response is None or response[0] == 2:
            return Admission("unavailable", 30_000)
        if response[0] == 1:
            return Admission("limited", response[1])
        if len(response) != 3 or type(response[2]) is not int or response[2] < 1:
            return Admission("unavailable", 30_000)
        ticket = Ticket(peer_id, pair_id, token, response[2]) if pair_id else None
        return Admission("admitted", ticket=ticket)

    def settle(self, ticket, outcome):
        if not isinstance(ticket, Ticket) or outcome not in ("success", "failure", "neutral"):
            return Settlement("unavailable")
        for value, length in ((ticket.peer, 64), (ticket.account, 64), (ticket.token, 32)):
            if not isinstance(value, str) or len(value) != length or not re.fullmatch(r"[0-9a-f]+", value):
                return Settlement("unavailable")
        response = self._execute(SETTLEMENT_LUA, ticket.peer, ticket.account, ticket.token, outcome)
        if response is None or response[0] == 2:
            return Settlement("unavailable")
        return Settlement("settled" if response[0] == 0 else "noop")

    def close(self):
        self._closed.set()
        self._redis.close()
        self._redis.connection_pool.disconnect()
