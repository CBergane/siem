"""Local-only wire corpus regressions; no Django settings or real credentials."""
import hashlib
import errno
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import local_http_observation as harness


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = {item.name: item for item in harness.fixtures()}

    def test_deterministic_unique_wire_bytes(self):
        again = list(harness.fixtures())
        self.assertEqual(len(again), len(self.corpus))
        self.assertEqual(list(self.corpus.values()), again)
        manifest_bytes = json.dumps([harness.manifest(item) for item in again],
                                    sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(hashlib.sha256(manifest_bytes).hexdigest(),
                         "373fc3a17ef9dc717745a7edc8c4f97f8a1361dc42a5c76266d79170bc508c3a")
        for item in again:
            with self.subTest(item=item.name):
                self.assertIsInstance(item.wire, bytes)
                self.assertEqual(b"".join(item.writes), item.wire)

    def test_canonical_requests_cover_seven_routes_and_both_carriers(self):
        expected = {
            b"/api/v1/ingest/haproxy/", b"/api/v1/ingest/nginx/",
            b"/api/v1/ingest/crowdsec/", b"/api/v1/ingest/fail2ban/",
            b"/api/v1/ingest/log/", b"/api/v1/ingest/inventory/services/",
            b"/api/v1/ingest/inventory/",
        }
        canonical = [item for item in self.corpus.values() if item.name.startswith("CF01.")]
        self.assertEqual({item.wire.split(b" ")[1] for item in canonical}, expected)
        # Load only the pure existing primitive, never Django/bootstrap/.env.
        spec = importlib.util.spec_from_file_location(
            "fixture_primitive", Path(__file__).resolve().parents[1] / "apps/ingest/hmac_v2.py",
        )
        primitive = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(primitive)
        for item in canonical:
            with self.subTest(item=item.name):
                head, body = item.wire.split(b"\r\n\r\n", 1)
                method, target, version = head.split(b"\r\n")[0].split(b" ")
                fields = [tuple(part.decode("ascii") for part in line.split(b": ", 1))
                          for line in head.split(b"\r\n")[1:]]
                self.assertEqual((method, version), (b"POST", b"HTTP/1.1"))
                self.assertTrue(primitive.verify_v2(
                    secret=harness.TEST_SECRET, method="POST", path=target.decode("ascii"),
                    headers=fields, body=body, now=1792238400,
                ))
                self.assertIsInstance(json.loads(body), dict)
        self.assertTrue(any(b"Authorization: Bearer " in item.wire for item in canonical))

    def test_noncanonical_targets_are_not_normalized(self):
        targets = {
            "bare-query": b"/api/v1/ingest/inventory/?",
            "query": b"/api/v1/ingest/inventory/?x=1",
            "percent": b"/%61pi/v1/ingest/inventory/",
            "slashes": b"/api//v1/ingest/inventory/",
            "dot": b"/api/v1/./ingest/inventory/",
            "parent": b"/api/v1/ingest/../ingest/inventory/",
            "backslash": b"/api\\v1/ingest/inventory/",
            "no-slash": b"/api/v1/ingest/inventory",
            "absolute": b"http://fixture.invalid/api/v1/ingest/inventory/",
        }
        for name, target in targets.items():
            with self.subTest(name=name):
                self.assertTrue(self.corpus[f"CF02.{name}"].wire.startswith(
                    b"POST " + target + b" HTTP/1.1\r\n",
                ))

    def test_methods_include_original_spelling_and_illegal_byte(self):
        for name, method in (("POST", b"POST"), ("post", b"post"), ("PoSt", b"PoSt"),
                             ("GET", b"GET"), ("HEAD", b"HEAD"), ("malformed", b"PO\x01ST")):
            with self.subTest(name=name):
                self.assertEqual(self.corpus[f"CF03.{name}"].wire.split(b" ", 1)[0], method)

    def test_equal_unequal_and_mixed_case_duplicates_for_all_auth_names(self):
        names = (b"X-HMAC-Version", b"X-Agent-Id", b"X-Timestamp", b"X-Nonce",
                 b"X-Delivery-Id", b"X-Signature", b"X-API-Key", b"Authorization")
        for name in names:
            for kind in ("equal", "unequal", "mixed-case"):
                item = self.corpus[f"CF04.{name.decode()}.{kind}"]
                occurrences = [line for line in item.wire.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]
                               if line.split(b":", 1)[0].lower() == name.lower()]
                with self.subTest(name=name, kind=kind):
                    self.assertEqual(len(occurrences), 2)
                    if kind == "equal":
                        self.assertEqual(*occurrences)
                    elif kind == "unequal":
                        self.assertNotEqual(*occurrences)
                    else:
                        self.assertNotEqual(occurrences[0].split(b":")[0], occurrences[1].split(b":")[0])
        control = self.corpus["CF04.literal-comma"].wire
        self.assertEqual(control.count(b"\r\nX-Agent-Id:"), 1)
        self.assertIn(b"X-Agent-Id: local-fixture,local-fixture\r\n", control)

    def test_aliases_and_empty_carriers_preserve_presence(self):
        wire = self.corpus["CF05.X-Agent-Id.alias-with-canonical"].wire
        self.assertIn(b"\r\nX-Agent-Id: local-fixture\r\n", wire)
        self.assertIn(b"\r\nX_Agent_Id: local-fixture\r\n", wire)
        self.assertIn(b"\r\nAuthorization:\r\n", self.corpus["CF05.empty-authorization"].wire)
        self.assertIn(b"\r\nX-API-Key:\r\n", self.corpus["CF05.empty-api-key"].wire)

    def test_size_boundaries_and_mutations_are_entity_bytes(self):
        exact = self.corpus["CF07.exact-fixed"]
        over = self.corpus["CF07.over-fixed"]
        self.assertEqual(len(exact.entity), 1048576)
        self.assertEqual(len(over.entity), 1048577)
        self.assertEqual(exact.wire.split(b"\r\n\r\n", 1)[1], exact.entity)
        self.assertEqual(over.wire.split(b"\r\n\r\n", 1)[1], over.entity)
        self.assertIn(b"Content-Length: 1048576\r\n", exact.wire)
        self.assertIn(b"Content-Length: 1048577\r\n", over.wire)
        base = self.corpus["CF07.utf8"]
        mutation = self.corpus["CF07.one-byte-mutation"]
        self.assertEqual(sum(a != b for a, b in zip(base.entity, mutation.entity)), 1)
        variants = [self.corpus[f"CF07.{name}"] for name in ("utf8", "escaped", "whitespace", "one-byte-mutation")]
        self.assertEqual(len({hashlib.sha256(item.entity).digest() for item in variants}), 4)
        self.assertEqual(json.loads(base.entity), json.loads(self.corpus["CF07.escaped"].entity))
        self.assertEqual(base.wire.split(b"X-Signature: ")[1].split(b"\r\n")[0],
                         mutation.wire.split(b"X-Signature: ")[1].split(b"\r\n")[0])


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = {item.name: item for item in harness.fixtures()}

    def exchange(self, writes, *, half_close=True, **limits):
        with harness.listen() as listener, ThreadPoolExecutor(max_workers=1) as pool:
            port = listener.getsockname()[1]
            future = pool.submit(harness.observe_once, listener, **limits)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.connect(("127.0.0.1", port))
                try:
                    for data in writes:
                        client.sendall(data)
                    if half_close:
                        client.shutdown(socket.SHUT_WR)
                except OSError as error:
                    if error.errno not in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN):
                        raise
                observation = future.result(timeout=3)
        self.assertEqual(listener.fileno(), -1)
        return observation

    def test_original_head_and_spelling_survive_loopback(self):
        for name in ("CF02.bare-query", "CF02.absolute", "CF03.post", "CF03.PoSt",
                     "CF04.X-Agent-Id.equal", "CF05.X-Agent-Id.alias-with-canonical",
                     "CF05.two-spaces", "CF05.trailing-space"):
            fixture = self.corpus[name]
            with self.subTest(name=name):
                observed = self.exchange(fixture.writes)
                self.assertEqual(observed.status, "complete")
                self.assertEqual(observed.raw_head, fixture.wire.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n")
                self.assertEqual(observed.method, fixture.wire.split(b" ")[0])
                self.assertEqual(observed.target, fixture.wire.split(b" ")[1])

    def test_fixed_and_chunked_have_identical_entity_and_hash(self):
        for fixed, chunked in (("CF06.fixed", "CF06.chunked"), ("CF07.exact-fixed", "CF07.exact-chunked"),
                               ("CF07.utf8", "CF07.utf8-chunked")):
            with self.subTest(fixed=fixed):
                a = self.exchange(self.corpus[fixed].writes)
                b = self.exchange(self.corpus[chunked].writes)
                self.assertEqual((a.status, b.status), ("complete", "complete"))
                self.assertEqual((a.framing, b.framing), ("content-length", "chunked"))
                self.assertEqual(a.body, self.corpus[fixed].entity)
                self.assertEqual(a.body, b.body)
                self.assertEqual(a.body_sha256, b.body_sha256)

    def test_fragmented_writes_preserve_all_wire_bytes(self):
        fixture = self.corpus["CF06.fragmented"]
        self.assertGreater(len(fixture.writes), 5)
        observed = self.exchange(fixture.writes)
        self.assertEqual(observed.status, "complete")
        self.assertEqual(observed.wire_bytes, len(fixture.wire))
        self.assertEqual(observed.wire_sha256, hashlib.sha256(fixture.wire).hexdigest())
        self.assertEqual(observed.body, b'{"payload":{"x":1}}')

    def test_invalid_framing_is_not_repaired(self):
        cases = {
            "CF06.cl-conflict": "duplicate_content_length",
            "CF06.cl-equal": "duplicate_content_length",
            "CF06.cl-te": "content_length_and_transfer_encoding",
            "CF06.bad-chunk": "invalid_chunk_size",
            "CF06.bad-chunk-crlf": "invalid_chunk_terminator",
            "CF06.cl-comma": "invalid_content_length",
            "CF06.te-repeat": "unsupported_transfer_encoding",
            "CF06.te-unsupported": "unsupported_transfer_encoding",
            "CF03.malformed": "invalid_request_line",
            "CF05.fold": "invalid_header",
            "CF05.nul": "invalid_header",
        }
        for name, reason in cases.items():
            with self.subTest(name=name):
                observed = self.exchange(self.corpus[name].writes)
                self.assertEqual((observed.status, observed.reason), ("invalid", reason))
                self.assertTrue(observed.raw_head)

    def test_truncated_framing_is_incomplete_with_partial_hash(self):
        for name, expected in (("CF06.truncated-fixed", b'{"pay'), ("CF06.truncated-chunk", b'{"pay')):
            with self.subTest(name=name):
                observed = self.exchange(self.corpus[name].writes)
                self.assertEqual((observed.status, observed.reason), ("incomplete", "eof"))
                self.assertEqual(observed.body, expected)
                self.assertEqual(observed.body_sha256, hashlib.sha256(expected).hexdigest())

    def test_trailers_are_observations_not_authentication(self):
        observed = self.exchange(self.corpus["CF06.trailers"].writes)
        self.assertEqual(observed.status, "complete")
        self.assertEqual(observed.trailers, (b"X-Observation: synthetic",))
        self.assertEqual(observed.body, b'{"payload":{"x":1}}')

    def test_different_received_payloads_have_different_hashes(self):
        original = self.exchange(self.corpus["CF07.utf8"].writes)
        mutated = self.exchange(self.corpus["CF07.one-byte-mutation"].writes)
        self.assertEqual((original.status, mutated.status), ("complete", "complete"))
        self.assertNotEqual(original.body_sha256, mutated.body_sha256)

    def test_declared_and_streamed_entity_bounds(self):
        declared = self.exchange(self.corpus["CF07.over-fixed"].writes)
        streamed = self.exchange(self.corpus["CF07.over-chunked"].writes)
        self.assertEqual((declared.status, declared.reason, len(declared.body)), ("invalid", "entity_limit", 0))
        self.assertEqual((streamed.status, streamed.reason, len(streamed.body)), ("invalid", "entity_limit", 1048577))
        self.assertLessEqual(streamed.wire_bytes, 2 * 1048576 + 32768)

    def test_head_bound_and_partial_head_preservation(self):
        observed = self.exchange((b"POST / HTTP/1.1\r\nX: " + b"a" * 256,), head_limit=64)
        self.assertEqual((observed.status, observed.reason), ("invalid", "head_limit"))
        self.assertEqual(len(observed.raw_head), 64)
        self.assertEqual(observed.wire_bytes, 64)
        partial = self.exchange((b"PoSt /? HTTP/1.1\r\nX_Agent_Id:",))
        self.assertEqual((partial.status, partial.reason), ("incomplete", "eof"))
        self.assertEqual(partial.raw_head, b"PoSt /? HTTP/1.1\r\nX_Agent_Id:")

    def test_head_exact_bound_and_no_framing(self):
        wire = b"GET / HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n"
        observed = self.exchange((wire,), head_limit=len(wire))
        self.assertEqual((observed.status, observed.framing, observed.body), ("complete", "none", b""))

    def test_read_and_accept_timeouts_are_bounded(self):
        started = time.monotonic()
        observed = self.exchange((b"POST / HTTP/1.1\r\n",), half_close=False, timeout=0.05)
        self.assertEqual((observed.status, observed.reason), ("incomplete", "read_timeout"))
        self.assertLess(time.monotonic() - started, 1)
        body_timeout = self.exchange((b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nx",),
                                     half_close=False, timeout=0.05)
        self.assertEqual((body_timeout.status, body_timeout.reason, body_timeout.body),
                         ("incomplete", "read_timeout", b"x"))
        with harness.listen() as listener:
            started = time.monotonic()
            observed = harness.observe_once(listener, timeout=0.05)
            self.assertEqual((observed.status, observed.reason), ("incomplete", "accept_timeout"))
            self.assertLess(time.monotonic() - started, 1)

    def test_slow_trickle_hits_total_deadline(self):
        with harness.listen() as listener, ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(harness.observe_once, listener, timeout=0.1, deadline=0.16)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(listener.getsockname())
                for _ in range(8):
                    try:
                        client.sendall(b"P")
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    time.sleep(0.035)
                observed = future.result(timeout=1)
        self.assertEqual((observed.status, observed.reason), ("incomplete", "deadline"))

    def test_chunk_count_and_wire_overhead_are_bounded(self):
        head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        observed = self.exchange((head + b"1\r\nx\r\n" * 4097 + b"0\r\n\r\n",))
        self.assertEqual((observed.status, observed.reason), ("invalid", "chunk_limit"))
        self.assertLessEqual(len(observed.body), 4096)
        oversized_line = self.exchange((head + b"f" * 20000,), head_limit=64)
        self.assertEqual(oversized_line.status, "invalid")
        overhead = self.exchange((head + b"0000000000000001\r\nx\r\n" * 2000,),
                                 head_limit=64, entity_limit=4096)
        self.assertEqual((overhead.status, overhead.reason), ("invalid", "wire_limit"))
        self.assertEqual(overhead.wire_bytes, 64 + 2 * 4096 + 16384)

    def test_no_public_bind_external_connect_or_dns_and_no_leaked_threads(self):
        original_bind = socket.socket.bind
        original_connect = socket.socket.connect
        before = {thread.ident for thread in threading.enumerate()}
        listeners = []

        def checked_bind(sock, address):
            self.assertEqual(address[0], "127.0.0.1")
            self.assertTrue(address[1] == 0 or 1024 <= address[1] <= 65535)
            result = original_bind(sock, address)
            listeners.append(sock)
            return result

        def checked_connect(sock, address):
            self.assertEqual(address[0], "127.0.0.1")
            return original_connect(sock, address)

        with patch.object(socket.socket, "bind", checked_bind), patch.object(socket.socket, "connect", checked_connect), \
                patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")):
            invalid = {
                "CF03.malformed", "CF05.fold", "CF05.fold-tab", "CF05.nul", "CF05.del",
                "CF05.control", "CF05.bare-lf", "CF05.oversized-head", "CF06.cl-conflict",
                "CF06.cl-equal", "CF06.cl-comma", "CF06.cl-te", "CF06.te-repeat",
                "CF06.te-unsupported", "CF06.bad-chunk", "CF06.bad-chunk-crlf",
                "CF07.over-fixed", "CF07.over-chunked",
            }
            incomplete = {"CF06.truncated-fixed", "CF06.truncated-chunk"}
            for name, fixture in self.corpus.items():
                with self.subTest(fixture=name):
                    observed = harness.probe(fixture)
                    expected = "invalid" if name in invalid else "incomplete" if name in incomplete else "complete"
                    self.assertEqual(observed.status, expected)
                    if expected == "complete":
                        self.assertEqual(observed.wire_bytes, len(fixture.wire))
                        self.assertEqual(observed.wire_sha256, hashlib.sha256(fixture.wire).hexdigest())
                        self.assertEqual(observed.body, fixture.entity)
        self.assertEqual({thread.ident for thread in threading.enumerate()}, before)
        self.assertEqual(len(listeners), 110)
        self.assertTrue(all(listener.fileno() == -1 for listener in listeners))

    def test_listener_rejects_privileged_and_invalid_ports(self):
        for port in (-1, 1, 80, 443, 1023, 65536, True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                harness.listen(port)

    def test_invalid_limits_rejected_before_accept(self):
        with harness.listen() as listener:
            for kwargs in ({"head_limit": 0}, {"entity_limit": -1}, {"timeout": 0}, {"deadline": 0}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    harness.observe_once(listener, **kwargs)


class CommandTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(Path(__file__).with_name("local_http_observation.py")), *args],
            capture_output=True, text=True, timeout=10, check=False,
        )

    def test_export_contains_exact_wire_and_manifest_in_disposable_directory(self):
        with tempfile.TemporaryDirectory(prefix="siem-http-") as temporary:
            directory = Path(temporary) / "fixtures"
            result = self.run_cli("--export-dir", str(directory))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            manifest = json.loads((directory / "manifest.json").read_text())
            stdout = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual(manifest, stdout)
            self.assertEqual(len(manifest), 110)
            for fixture, entry in zip(harness.fixtures(), manifest):
                with self.subTest(fixture=fixture.name):
                    self.assertEqual((directory / (fixture.name + ".http")).read_bytes(), fixture.wire)
                    self.assertEqual(entry["write_sizes"], [len(data) for data in fixture.writes])
            repeated = self.run_cli("--export-dir", str(directory))
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual(json.loads((directory / "manifest.json").read_text()), manifest)

    def test_cli_rejects_external_targets_and_unsafe_export(self):
        for args in (("--host", "example.invalid"), ("--probe", "missing"),
                     ("--export-dir", "/var/siem-fixtures")):
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_cli_probe_reports_only_local_measurement_metadata(self):
        result = self.run_cli("--probe", "CF06.fragmented")
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(result.stdout)
        self.assertEqual(record["fixture"], "CF06.fragmented")
        self.assertEqual(record["local_observation"]["status"], "complete")
        self.assertEqual(record["local_observation"]["body_bytes"], 19)
        self.assertEqual(record["local_observation"]["wire_sha256"], record["wire_sha256"])
        self.assertNotIn(harness.TEST_KEY, result.stdout)
        self.assertNotIn(harness.TEST_SECRET, result.stdout)


if __name__ == "__main__":
    unittest.main()
