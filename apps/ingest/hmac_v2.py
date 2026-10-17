"""HMAC v2 primitives only: no authorization, replay admission or persistence.

Headers are an iterable of (name, value) strings, retaining duplicate fields.
Callers must preserve the original public request target and reject duplicates
at ingress before HTTP/WSGI normalization can hide them. Do not wire these
helpers into ingestion until durable nonce admission and receipts exist.
"""
import hashlib
import hmac
import re
from collections.abc import Iterable


_PATHS = frozenset({
    "/api/v1/ingest/haproxy/",
    "/api/v1/ingest/nginx/",
    "/api/v1/ingest/crowdsec/",
    "/api/v1/ingest/fail2ban/",
    "/api/v1/ingest/log/",
    "/api/v1/ingest/inventory/services/",
    "/api/v1/ingest/inventory/",
})
_PATTERNS = {
    "x-hmac-version": re.compile(r"2"),
    "x-agent-id": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    "x-timestamp": re.compile(r"[1-9][0-9]{0,18}"),
    "x-nonce": re.compile(r"[0-9a-f]{64}"),
    "x-delivery-id": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
}
_AUTH_HEADERS = frozenset(_PATTERNS) | {"x-signature", "x-api-key", "authorization"}
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEX_MAC = re.compile(r"[0-9a-f]{64}")
_API_KEY = re.compile(r"frc_[!-~]{6,}")


def _canonical_request(method, path, headers, body, *, require_signature=False):
    if method != "POST" or not isinstance(path, str) or path not in _PATHS:
        raise ValueError("Invalid HMAC v2 method or path")
    if not isinstance(body, bytes):
        raise ValueError("HMAC v2 body must be raw bytes")

    fields = {}
    try:
        for name, value in headers:
            if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
                raise ValueError("Invalid header name")
            name = name.lower()
            if name not in _AUTH_HEADERS:
                continue
            if name in fields:
                raise ValueError("Duplicate authentication header")
            if not isinstance(value, str) or not value.isascii() or len(value) > 1024 or "," in value:
                raise ValueError("Invalid authentication header value")
            fields[name] = value
    except (TypeError, ValueError):
        raise ValueError("Invalid HMAC v2 headers") from None

    for name, pattern in _PATTERNS.items():
        if not pattern.fullmatch(fields.get(name, "")):
            raise ValueError("Invalid HMAC v2 signed field")
    if int(fields["x-timestamp"]) > 2**63 - 1:
        raise ValueError("Invalid HMAC v2 timestamp")
    if require_signature or "x-signature" in fields:
        if not _HEX_MAC.fullmatch(fields.get("x-signature", "")):
            raise ValueError("Invalid HMAC v2 signature")

    if ("x-api-key" in fields) == ("authorization" in fields):
        raise ValueError("Exactly one HMAC v2 API-key carrier is required")
    if "authorization" in fields:
        authorization = fields["authorization"]
        if not authorization.startswith("Bearer "):
            raise ValueError("Invalid HMAC v2 API-key carrier")
        api_key = authorization[len("Bearer "):]
    else:
        api_key = fields["x-api-key"]
    if not _API_KEY.fullmatch(api_key):
        raise ValueError("Invalid HMAC v2 API key")

    canonical = (
        "SIEM-AGENT-HMAC\n"
        "version:2\n"
        f"method:{method}\n"
        f"path:{path}\n"
        f"agent:{fields['x-agent-id']}\n"
        f"timestamp:{fields['x-timestamp']}\n"
        f"nonce:{fields['x-nonce']}\n"
        f"delivery:{fields['x-delivery-id']}\n"
        f"api-key-sha256:{hashlib.sha256(api_key.encode('ascii')).hexdigest()}\n"
        f"body-sha256:{hashlib.sha256(body).hexdigest()}\n"
    ).encode("ascii")
    return canonical, fields


def _digest(secret, canonical):
    if not isinstance(secret, str) or not secret:
        raise ValueError("Invalid HMAC v2 secret")
    try:
        key = secret.encode("utf-8")
    except UnicodeError:
        raise ValueError("Invalid HMAC v2 secret") from None
    return hmac.new(key, canonical, hashlib.sha256).digest()


def canonicalize_v2(*, method: str, path: str, headers: Iterable[tuple[str, str]], body: bytes) -> bytes:
    """Return strict canonical bytes; malformed input raises ValueError."""
    canonical, _ = _canonical_request(method, path, headers, body)
    return canonical


def sign_v2(*, secret: str, method: str, path: str, headers: Iterable[tuple[str, str]], body: bytes) -> str:
    """Sign exact inputs; the signature header may be omitted when signing."""
    canonical = canonicalize_v2(method=method, path=path, headers=headers, body=body)
    return _digest(secret, canonical).hex()


def verify_v2(*, secret: str, method: str, path: str, headers: Iterable[tuple[str, str]], body: bytes, now: int) -> bool:
    """Check MAC/freshness only; malformed input raises ValueError.

    A True result does not authorize ingestion or consume the nonce. The future
    admission transaction must recheck freshness against authoritative DB time.
    """
    if type(now) is not int:
        raise ValueError("HMAC v2 verification requires integer Unix seconds")
    canonical, fields = _canonical_request(method, path, headers, body, require_signature=True)
    valid_mac = hmac.compare_digest(_digest(secret, canonical), bytes.fromhex(fields["x-signature"]))
    return valid_mac and abs(now - int(fields["x-timestamp"])) <= 300
