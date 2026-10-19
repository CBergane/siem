"""Disposable HTTP/1.1 byte observations, never authentication/ingress evidence.

Only synthetic generated fixtures can be probed by the CLI. No Django imports,
DNS, TLS, forwarding, application callbacks, persistent server or dependencies.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import errno
import hashlib
import hmac
import json
from pathlib import Path
import re
import socket
import time


MAX_ENTITY = 1048576
MAX_HEAD = 16384
TEST_SECRET = "test-only-agent-secret"
TEST_KEY = "frc_test_only_api_key"
TARGET = b"/api/v1/ingest/inventory/"
ENTITY = b'{"payload":{"x":1}}'
AUTH = (
    (b"X-HMAC-Version", b"2"), (b"X-Agent-Id", b"local-fixture"),
    (b"X-Timestamp", b"1792238400"),
    (b"X-Nonce", b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    (b"X-Delivery-Id", b"123e4567-e89b-42d3-a456-426614174000"),
    (b"X-API-Key", TEST_KEY.encode("ascii")),
)
TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"


@dataclass(frozen=True)
class Fixture:
    name: str
    wire: bytes
    entity: bytes
    writes: tuple[bytes, ...]


def _signature(target, body):
    # Fixture signing only; the receiver never verifies or trusts these values.
    canonical = (
        b"SIEM-AGENT-HMAC\nversion:2\nmethod:POST\npath:" + target + b"\n"
        b"agent:local-fixture\ntimestamp:1792238400\n"
        b"nonce:" + AUTH[3][1] + b"\ndelivery:" + AUTH[4][1] + b"\n"
        b"api-key-sha256:" + hashlib.sha256(TEST_KEY.encode("ascii")).hexdigest().encode("ascii") + b"\n"
        b"body-sha256:" + hashlib.sha256(body).hexdigest().encode("ascii") + b"\n"
    )
    return hmac.new(TEST_SECRET.encode("ascii"), canonical, hashlib.sha256).hexdigest().encode("ascii")


def _wire(*, target=TARGET, body=ENTITY, bearer=False, chunked=False):
    fields = list(AUTH)
    if bearer:
        fields[-1] = (b"Authorization", b"Bearer " + TEST_KEY.encode("ascii"))
    fields += [(b"X-Signature", _signature(target, body)), (b"Content-Type", b"application/json")]
    if chunked:
        fields.append((b"Transfer-Encoding", b"chunked"))
        transfer = f"{len(body):x}".encode("ascii") + b"\r\n" + body + b"\r\n0\r\n\r\n"
    else:
        fields.append((b"Content-Length", str(len(body)).encode("ascii")))
        transfer = body
    return (b"POST " + target + b" HTTP/1.1\r\nHost: fixture.invalid\r\n"
            + b"\r\n".join(name + b": " + value for name, value in fields)
            + b"\r\n\r\n" + transfer)


def fixtures():
    """Yield exact deterministic HTTP bytes, including intentionally illegal bytes."""
    def fixture(name, wire, entity=ENTITY, fragmented=False):
        cuts = (0, 1, 3, 17, 18, len(wire) - 7, len(wire) - 3, len(wire) - 1, len(wire))
        writes = tuple(wire[a:b] for a, b in zip(cuts, cuts[1:])) if fragmented else (wire,)
        return Fixture(name, wire, entity, writes)

    nginx = '192.0.2.10 - admin [18/Oct/2026:12:34:56 +0000] "GET /synthetic HTTP/1.1" 200 12'
    haproxy = ('192.0.2.11:54321 [18/Oct/2026:12:34:56.123] https-in app/server1 '
               '0/0/1/12/13 200 12 - - ---- 1/1/0/0/0 0/0 "GET /synthetic HTTP/1.1"')
    bodies = {
        "haproxy": {"log": haproxy}, "nginx": {"log": nginx},
        "crowdsec": {"value": "192.0.2.12", "type": "ban"},
        "fail2ban": {"log": "[sshd] Ban 192.0.2.13"},
        "log": {"source_type": "nginx", "message": nginx},
        "inventory/services": {"services": [{"name": "synthetic", "state": "running", "enabled": True}]},
        "inventory": {"payload": {"x": 1}},
    }
    for suffix, data in bodies.items():
        target = b"/api/v1/ingest/" + suffix.encode("ascii") + b"/"
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        for carrier in ("api-key", "bearer"):
            yield fixture(f"CF01.{suffix.replace('/', '-')}.{carrier}",
                          _wire(target=target, body=body, bearer=carrier == "bearer"), body)

    base = _wire()
    targets = {
        "bare-query": TARGET + b"?", "query": TARGET + b"?x=1",
        "percent": b"/%61pi/v1/ingest/inventory/",
        "percent-slash": b"/api%2fv1/ingest/inventory/",
        "percent-double": b"/api%252fv1/ingest/inventory/",
        "slashes": b"/api//v1/ingest/inventory/", "dot": b"/api/v1/./ingest/inventory/",
        "parent": b"/api/v1/ingest/../ingest/inventory/", "backslash": b"/api\\v1/ingest/inventory/",
        "no-slash": TARGET[:-1], "absolute": b"http://fixture.invalid" + TARGET,
        "fragment": TARGET + b"#synthetic", "prefix": b"/extra" + TARGET,
    }
    for name, target in targets.items():
        yield fixture(f"CF02.{name}", base.replace(b"POST " + TARGET, b"POST " + target, 1))
    for method in (b"POST", b"post", b"PoSt", b"GET", b"HEAD", b"PO\x01ST"):
        name = "malformed" if b"\x01" in method else method.decode("ascii")
        yield fixture(f"CF03.{name}", method + base[4:])

    for name, value in AUTH + ((b"X-Signature", _signature(TARGET, ENTITY)),
                               (b"Authorization", b"Bearer " + TEST_KEY.encode("ascii"))):
        wire = _wire(bearer=name == b"Authorization")
        line = name + b": " + value + b"\r\n"
        for kind, duplicate in (("equal", line), ("unequal", name + b": " + value + b"x\r\n"),
                                ("mixed-case", name.lower() + b": " + value + b"\r\n")):
            yield fixture(f"CF04.{name.decode('ascii')}.{kind}", wire.replace(line, line + duplicate, 1))
    yield fixture("CF04.literal-comma", base.replace(b"X-Agent-Id: local-fixture",
                                                    b"X-Agent-Id: local-fixture,local-fixture", 1))

    for name, value in AUTH + ((b"X-Signature", _signature(TARGET, ENTITY)),):
        line = name + b": " + value + b"\r\n"
        alias = name.replace(b"-", b"_") + b": " + value + b"\r\n"
        yield fixture(f"CF05.{name.decode('ascii')}.alias-alone", base.replace(line, alias, 1))
        yield fixture(f"CF05.{name.decode('ascii')}.alias-with-canonical", base.replace(line, line + alias, 1))
    yield fixture("CF05.empty-authorization", base.replace(b"Host: fixture.invalid\r\n",
                                                           b"Host: fixture.invalid\r\nAuthorization:\r\n", 1))
    yield fixture("CF05.empty-api-key", _wire(bearer=True).replace(b"Host: fixture.invalid\r\n",
                                                                 b"Host: fixture.invalid\r\nX-API-Key:\r\n", 1))
    for name, value in {
        "no-space": b"local-fixture", "two-spaces": b"  local-fixture",
        "tab": b"\tlocal-fixture", "trailing-space": b" local-fixture ",
        "fold": b" local-\r\n fixture", "fold-tab": b" local-\r\n\tfixture",
        "nul": b" local\x00fixture", "del": b" local\x7ffixture",
        "control": b" local\x01fixture", "bare-lf": b" local\nfixture",
        "oversized-value": b" " + b"a" * 1025,
    }.items():
        yield fixture(f"CF05.{name}", base.replace(b"X-Agent-Id: local-fixture\r\n",
                                                  b"X-Agent-Id:" + value + b"\r\n", 1))
    yield fixture("CF05.oversized-head", base.replace(b"Host: fixture.invalid\r\n",
                                                     b"Host: fixture.invalid\r\nX-Padding: " + b"a" * MAX_HEAD + b"\r\n", 1))

    chunked = _wire(chunked=True)
    length = b"Content-Length: 19\r\n"
    for name, wire in {
        "fixed": base, "cl-conflict": base.replace(length, length + b"Content-Length: 20\r\n", 1),
        "cl-equal": base.replace(length, length + length, 1),
        "cl-comma": base.replace(length, b"Content-Length: 19, 19\r\n", 1),
        "cl-te": chunked.replace(b"Transfer-Encoding:", b"Content-Length: 19\r\nTransfer-Encoding:", 1),
        "te-repeat": chunked.replace(b"Transfer-Encoding: chunked\r\n", b"Transfer-Encoding: chunked\r\n" * 2, 1),
        "te-unsupported": chunked.replace(b"Transfer-Encoding: chunked", b"Transfer-Encoding: gzip", 1),
        "chunked": chunked, "bad-chunk": chunked.replace(b"\r\n13\r\n", b"\r\nzz\r\n", 1),
        "bad-chunk-crlf": chunked.replace(ENTITY + b"\r\n", ENTITY + b"xx", 1),
        "truncated-chunk": chunked.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n13\r\n{\"pay",
        "truncated-fixed": base[:-14],
        "trailers": chunked[:-2] + b"X-Observation: synthetic\r\n\r\n",
    }.items():
        yield fixture(f"CF06.{name}", wire)
    yield fixture("CF06.fragmented", chunked, fragmented=True)

    utf8 = '{"payload":{"text":"café"}}'.encode("utf-8")
    entities = {
        "under-fixed": ENTITY + b" " * (MAX_ENTITY - 1 - len(ENTITY)),
        "exact-fixed": ENTITY + b" " * (MAX_ENTITY - len(ENTITY)),
        "over-fixed": ENTITY + b" " * (MAX_ENTITY + 1 - len(ENTITY)),
        "utf8": utf8, "escaped": b'{"payload":{"text":"caf\\u00e9"}}',
        "whitespace": b'{\r\n "payload": { "text": "caf\xc3\xa9" } }\n',
    }
    for name, body in entities.items():
        yield fixture(f"CF07.{name}", _wire(body=body), body)
    for name in ("exact", "over"):
        body = entities[name + "-fixed"]
        yield fixture(f"CF07.{name}-chunked", _wire(body=body, chunked=True), body)
    yield fixture("CF07.utf8-chunked", _wire(body=utf8, chunked=True), utf8)
    mutated = utf8.replace(b"caf", b"cat", 1)
    yield fixture("CF07.one-byte-mutation", _wire(body=utf8).replace(utf8, mutated, 1), mutated)


@dataclass
class Observation:
    status: str = "incomplete"
    reason: str = ""
    raw_head: bytes = b""
    method: bytes = b""
    target: bytes = b""
    framing: str = "unknown"
    body: bytearray = field(default_factory=bytearray)
    trailers: tuple[bytes, ...] = ()
    wire_bytes: int = 0
    wire_sha256: str = ""

    @property
    def body_sha256(self):
        """For invalid/incomplete observations this hashes only measured bytes."""
        return hashlib.sha256(self.body).hexdigest()

    def summary(self):
        return {"status": self.status, "reason": self.reason, "framing": self.framing,
                "body_bytes": len(self.body), "body_sha256": self.body_sha256,
                "wire_bytes": self.wire_bytes, "wire_sha256": self.wire_sha256}


class _Stop(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


class _Reader:
    def __init__(self, connection, timeout, end, wire_limit):
        self.connection, self.timeout, self.end = connection, timeout, end
        self.wire_limit = wire_limit
        self.buffer = bytearray()
        self.count = 0
        self.digest = hashlib.sha256()

    def receive(self, maximum=8192):
        remaining = self.end - time.monotonic()
        if remaining <= 0:
            raise _Stop("incomplete", "deadline")
        budget = self.wire_limit - self.count
        if budget <= 0:
            raise _Stop("invalid", "wire_limit")
        self.connection.settimeout(min(self.timeout, remaining))
        try:
            data = self.connection.recv(min(maximum, budget))
        except socket.timeout:
            reason = "deadline" if time.monotonic() >= self.end else "read_timeout"
            raise _Stop("incomplete", reason) from None
        if not data:
            raise _Stop("incomplete", "eof")
        self.buffer.extend(data)
        self.count += len(data)
        self.digest.update(data)

    def until(self, delimiter, limit, reason):
        while True:
            end = self.buffer.find(delimiter)
            if end >= 0:
                end += len(delimiter)
                if end > limit:
                    raise _Stop("invalid", reason)
                result = bytes(self.buffer[:end])
                del self.buffer[:end]
                return result
            if len(self.buffer) >= limit:
                raise _Stop("invalid", reason)
            self.receive(min(8192, limit - len(self.buffer)))

    def take(self, size):
        if not self.buffer:
            self.receive(min(8192, size))
        size = min(size, len(self.buffer))
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result


def listen(port=0):
    """Return a caller-owned one-shot IPv4 loopback listener; no host option."""
    if type(port) is not int or not (port == 0 or 1024 <= port <= 65535):
        raise ValueError("Use port 0 or an unprivileged local port")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
    except BaseException:
        listener.close()
        raise
    return listener


def _header(line):
    name, separator, value = line.partition(b":")
    if (not separator or not re.fullmatch(TOKEN, name)
            or any(byte < 32 and byte != 9 or byte == 127 for byte in value)):
        raise _Stop("invalid", "invalid_header")
    return name.lower(), value.strip(b" \t")


def _entity(reader, observation, length, limit):
    remaining = length
    while remaining:
        data = reader.take(min(remaining, limit + 1 - len(observation.body), 8192))
        observation.body.extend(data)
        remaining -= len(data)
        if len(observation.body) > limit:
            raise _Stop("invalid", "entity_limit")


def observe_once(listener, *, head_limit=MAX_HEAD, entity_limit=MAX_ENTITY, timeout=0.25, deadline=2.0):
    """Observe one connection, close it, return untrusted measurements in memory.

    shortcut: HTTP/1.1 single-message subset, use an independently approved parser
    and topology capture before any real Cloudflare or production-ingress test.
    """
    if (not 1 <= head_limit <= MAX_HEAD or not 0 <= entity_limit <= MAX_ENTITY
            or not 0 < timeout <= 5 or not 0 < deadline <= 10):
        raise ValueError("Invalid local observation bounds")
    if listener.getsockname()[0] != "127.0.0.1":
        raise ValueError("Only IPv4 loopback listeners are permitted")
    observation = Observation()
    end = time.monotonic() + deadline
    listener.settimeout(min(timeout, deadline))
    try:
        connection, _ = listener.accept()
    except socket.timeout:
        observation.reason = "accept_timeout"
        return observation
    with connection:
        reader = _Reader(connection, timeout, end, head_limit + 2 * entity_limit + MAX_HEAD)
        try:
            observation.raw_head = reader.until(b"\r\n\r\n", head_limit, "head_limit")
            lines = observation.raw_head[:-4].split(b"\r\n")
            match = re.fullmatch(rb"(" + TOKEN + rb") ([\x21-\x7e]+) HTTP/1\.1", lines[0])
            if not match:
                raise _Stop("invalid", "invalid_request_line")
            observation.method, observation.target = match.groups()
            fields = [_header(line) for line in lines[1:]]
            lengths = [value for name, value in fields if name == b"content-length"]
            transfers = [value for name, value in fields if name == b"transfer-encoding"]
            if lengths and transfers:
                observation.framing = "ambiguous"
                raise _Stop("invalid", "content_length_and_transfer_encoding")
            if lengths:
                observation.framing = "content-length"
                if len(lengths) != 1:
                    raise _Stop("invalid", "duplicate_content_length")
                if not re.fullmatch(rb"[0-9]{1,10}", lengths[0]):
                    raise _Stop("invalid", "invalid_content_length")
                length = int(lengths[0])
                if length > entity_limit:
                    raise _Stop("invalid", "entity_limit")
                _entity(reader, observation, length, entity_limit)
            elif transfers:
                observation.framing = "chunked" if transfers == [b"chunked"] else "unsupported"
                if len(transfers) != 1 or transfers[0].lower() != b"chunked":
                    raise _Stop("invalid", "unsupported_transfer_encoding")
                observation.framing = "chunked"
                for _ in range(4097):
                    line = reader.until(b"\r\n", min(head_limit, 128), "chunk_line_limit")[:-2]
                    if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", line):
                        raise _Stop("invalid", "invalid_chunk_size")
                    size = int(line, 16)
                    if size == 0:
                        trailers, used = [], 0
                        while True:
                            line = reader.until(b"\r\n", head_limit - used, "trailer_limit")
                            used += len(line)
                            if line == b"\r\n":
                                break
                            _header(line[:-2])
                            trailers.append(line[:-2])
                        observation.trailers = tuple(trailers)
                        break
                    if _ == 4096:
                        raise _Stop("invalid", "chunk_limit")
                    _entity(reader, observation, size, entity_limit)
                    if reader.until(b"\r\n", 2, "invalid_chunk_terminator") != b"\r\n":
                        raise _Stop("invalid", "invalid_chunk_terminator")
            else:
                observation.framing = "none"
            if reader.buffer:
                raise _Stop("invalid", "buffered_extra_bytes")
            observation.status, observation.reason = "complete", "framed_entity"
        except _Stop as error:
            observation.status, observation.reason = error.status, error.reason
            if not observation.raw_head:
                observation.raw_head = bytes(reader.buffer)
        except OSError:
            observation.status, observation.reason = "incomplete", "io_error"
            if not observation.raw_head:
                observation.raw_head = bytes(reader.buffer)
        observation.wire_bytes, observation.wire_sha256 = reader.count, reader.digest.hexdigest()
    return observation


def probe(fixture, *, port=0):
    """Send generated writes unchanged to our own short-lived loopback receiver."""
    with listen(port) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(observe_once, listener)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(listener.getsockname())
            try:
                for data in fixture.writes:
                    client.sendall(data)
                client.shutdown(socket.SHUT_WR)
            except OSError as error:
                if error.errno not in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN):
                    raise
            return future.result(timeout=3)


def manifest(fixture):
    return {"fixture": fixture.name, "wire_bytes": len(fixture.wire),
            "wire_sha256": hashlib.sha256(fixture.wire).hexdigest(),
            "entity_bytes": len(fixture.entity), "entity_sha256": hashlib.sha256(fixture.entity).hexdigest(),
            "write_sizes": [len(data) for data in fixture.writes]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", metavar="ID", help="observe one fixture, or 'all', on loopback only")
    parser.add_argument("--port", type=int, default=0, help="local receiver port (default: ephemeral)")
    parser.add_argument("--export-dir", type=Path, help="create a new disposable directory under /tmp")
    args = parser.parse_args()
    corpus = list(fixtures())
    if args.probe and args.probe != "all":
        corpus = [item for item in corpus if item.name == args.probe]
        if not corpus:
            parser.error("unknown fixture ID")
    if args.export_dir:
        directory = args.export_dir.resolve()
        if Path("/tmp") not in directory.parents:
            parser.error("exports must be disposable artifacts under /tmp")
        directory.mkdir(mode=0o700)
        for item in corpus:
            (directory / (item.name + ".http")).write_bytes(item.wire)
        (directory / "manifest.json").write_text(json.dumps([manifest(item) for item in corpus], indent=2) + "\n")
    for item in corpus:
        record = manifest(item)
        if args.probe:
            record["local_observation"] = probe(item, port=args.port).summary()
        print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main()
