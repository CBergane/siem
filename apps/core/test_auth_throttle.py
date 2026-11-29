"""Opt-in storage tests: only a task-owned Redis URL may enable these cases."""

import importlib
import json
import os
import secrets
import socket
import statistics
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, urlunsplit

import redis


@unittest.skipUnless(os.environ.get("SIEM_THROTTLE_TEST_OPERATOR_URL"), "requires isolated throttle Redis")
class RedisThrottleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # EVAL's key declaration requires access to all three keys. Its selector
        # grants only EVAL; each command inside Lua still needs its own ACL.
        operator = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_OPERATOR_URL"])
        operator.execute_command("ACL", "SETUSER", "guard", "clearselectors", "(+eval ~siem:auth:*)")
        operator.close()

    def setUp(self):
        try:
            self.module = importlib.import_module("apps.core.auth_throttle")
        except ModuleNotFoundError:
            self.fail("The shared Redis admission engine has not been implemented")
        self.operator = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_OPERATOR_URL"])
        self.namespace = "t" + secrets.token_hex(6)
        self.key = secrets.token_bytes(32)
        self.store = self.module.ThrottleStore(
            os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"],
            self.key, self.namespace,
        )
        self.provision(self.store)
        self.addCleanup(self.cleanup)

    def provision(self, store):
        self.operator.set(store.ready_key, store.fingerprint, px=1_800_000)
        self.operator.set(store.registry_key, json.dumps({
            "fingerprint": store.fingerprint, "peers": {},
        }), px=1_800_000)

    def cleanup(self):
        keys = list(self.operator.scan_iter(match=self.store.prefix + "*"))
        if keys:
            self.operator.delete(*keys)
        self.store.close()
        self.operator.close()

    def test_pair_five_slot_cap_uses_real_redis(self):
        results = [self.store.admit("192.0.2.10", "fixture" + str(42)) for _ in range(6)]
        self.assertEqual([r.status for r in results], ["admitted"] * 5 + ["limited"])
        peer = results[0].ticket.peer
        state = json.loads(self.operator.get(self.store.peer_key(peer)))
        self.assertEqual(len(next(iter(state["pairs"].values()))), 5)

    def test_success_preserves_other_inflight_reservations(self):
        first, second, third = [self.store.admit("192.0.2.11", "fixture" + str(43)) for _ in range(3)]
        self.assertEqual(self.store.settle(first.ticket, "failure").status, "settled")
        self.assertEqual(self.store.settle(second.ticket, "success").status, "settled")
        state = json.loads(self.operator.get(self.store.peer_key(third.ticket.peer)))
        slots = next(iter(state["pairs"].values()))
        self.assertEqual([s["id"] for s in slots], [third.ticket.token])

    def test_missing_readiness_never_authorizes(self):
        self.operator.delete(self.store.ready_key)
        self.assertEqual(self.store.admit("192.0.2.12", "fixture" + str(44)).status, "unavailable")
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_application_acl_permits_atomic_admission(self):
        peer, account = self.store.identity("192.0.2.13", "fixture" + str(45))
        response = self.store._redis.eval(
            self.module.ADMISSION_LUA, 3, self.store.peer_key(peer),
            self.store.registry_key, self.store.ready_key,
            self.store.fingerprint, peer, account, secrets.token_hex(16),
            900_000, 1_000, 60_000, "0",
        )
        self.assertEqual(response[0], 0)
        with self.assertRaises(redis.exceptions.NoPermissionError):
            self.store._redis.set(self.store.ready_key, "rejected")
        with self.assertRaises(redis.exceptions.ResponseError):
            self.store._redis.eval("return redis.call('SET',KEYS[1],'rejected')", 1, self.store.ready_key)
        self.assertEqual(self.operator.get(self.store.ready_key).decode(), self.store.fingerprint)

    def state(self, peer="192.0.2.10", account=""):
        peer_id, _ = self.store.identity(peer, account)
        return json.loads(self.operator.get(self.store.peer_key(peer_id)))

    def fast_policy(self, lifetime=900_000):
        self.store.close()
        self.store = self.module.ThrottleStore(
            os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"], self.key, self.namespace,
            self.module.Policy(source_period_ms=1, admin_period_ms=1, lifetime_ms=lifetime),
        )
        self.provision(self.store)

    def test_source_thirty_burst_and_success_never_resets_tokens(self):
        for _ in range(30):
            result = self.store.admit("192.0.2.10", "fixture" + str(46))
            self.assertEqual(result.status, "admitted")
            self.assertEqual(self.store.settle(result.ticket, "success").status, "settled")
        self.assertEqual(self.store.admit("192.0.2.10", "").status, "limited")

    def test_admin_five_burst_is_additional_to_common_source(self):
        for n in range(5):
            self.assertEqual(self.store.admit("192.0.2.10", str(n), admin=True).status, "admitted")
        self.assertEqual(self.store.admit("192.0.2.10", "next", admin=True).status, "limited")
        self.assertEqual(self.store.admit("192.0.2.10", "next").status, "admitted")
        state = self.state()
        self.assertLess(state["source"], 24_000)

    def test_integer_refill_uses_server_time_without_rounding_up(self):
        result = self.store.admit("192.0.2.10", "")
        self.assertEqual(result.status, "admitted")
        state = self.state()
        seconds, micros = self.operator.time()
        state["time"] = seconds * 1000 + micros // 1000 - 2_500
        state["expires"] = state["time"] + 900_000
        state["source"] = 0
        key = self.store.peer_key(self.store.identity("192.0.2.10", "")[0])
        self.operator.set(key, json.dumps(state), pxat=state["expires"])
        self.assertEqual(self.store.admit("192.0.2.10", "").status, "admitted")
        after = self.state()
        self.assertEqual(after["source"], after["time"] - state["time"] - 1_000)
        self.assertIs(type(after["source"]), int)
        after["source"] = 0
        self.operator.set(key, json.dumps(after), pxat=after["expires"])
        denied = self.store.admit("192.0.2.10", "")
        self.assertEqual(denied.status, "limited")
        self.assertGreater(denied.retry_after_ms, 0)

    def test_admin_integer_refill_and_success_does_not_reset(self):
        result = self.store.admit("192.0.2.10", "sample", admin=True)
        self.store.settle(result.ticket, "success")
        state = self.state()
        self.assertEqual(state["admin"], 240_000)
        state["admin"] = 0
        state["time"] -= 60_001
        state["expires"] = state["time"] + 900_000
        key = self.store.peer_key(result.ticket.peer)
        self.operator.set(key, json.dumps(state), pxat=state["expires"])
        self.assertEqual(self.store.admit("192.0.2.10", "", admin=True).status, "admitted")
        after = self.state()
        self.assertEqual(after["admin"], after["time"] - state["time"] - 60_000)

    def test_pair_denials_still_charge_shared_source(self):
        for _ in range(5):
            self.assertEqual(self.store.admit("192.0.2.10", "pair").status, "admitted")
        self.assertEqual(self.store.admit("192.0.2.10", "pair").status, "limited")
        for _ in range(24):
            self.assertEqual(self.store.admit("192.0.2.10", "").status, "admitted")
        self.assertEqual(self.store.admit("192.0.2.10", "").status, "limited")

    def test_independent_clients_share_cross_route_pair_identity(self):
        clients = [self.module.ThrottleStore(
            os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"], self.key, self.namespace,
        ) for _ in range(3)]
        for client in clients:
            self.addCleanup(client.close)
        results = [clients[n % 3].admit("192.0.2.10", "  CaseVariant  " if n % 2 else "casevariant") for n in range(6)]
        self.assertEqual([r.status for r in results], ["admitted"] * 5 + ["limited"])
        self.assertEqual(len(self.state()["pairs"]), 1)

    def test_parallel_admission_reserves_at_most_five_slots(self):
        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(lambda _: self.store.admit("192.0.2.10", "parallel"), range(30)))
        self.assertEqual(sum(r.status == "admitted" for r in results), 5)
        self.assertEqual(len(next(iter(self.state()["pairs"].values()))), 5)

    def test_parallel_failure_settlements_do_not_lose_slots(self):
        results = [self.store.admit("192.0.2.10", "parallel") for _ in range(5)]
        with ThreadPoolExecutor(max_workers=5) as pool:
            settled = list(pool.map(lambda r: self.store.settle(r.ticket, "failure"), results))
        self.assertEqual([r.status for r in settled], ["settled"] * 5)
        self.assertEqual([s["status"] for s in next(iter(self.state()["pairs"].values()))], ["f"] * 5)

    def test_parallel_success_settlements_preserve_source_and_admin(self):
        results = [self.store.admit("192.0.2.10", "parallel", admin=True) for _ in range(5)]
        before = self.state()
        with ThreadPoolExecutor(max_workers=5) as pool:
            settled = list(pool.map(lambda r: self.store.settle(r.ticket, "success"), results))
        self.assertEqual([r.status for r in settled], ["settled"] * 5)
        after = self.state()
        self.assertEqual(after["pairs"], {})
        self.assertEqual((after["source"], after["admin"], after["expires"]), (before["source"], before["admin"], before["expires"]))

    def test_duplicate_settlement_cannot_clear_new_failures(self):
        old = self.store.admit("192.0.2.10", "duplicate")
        self.assertEqual(self.store.settle(old.ticket, "success").status, "settled")
        newer = self.store.admit("192.0.2.10", "duplicate")
        self.store.settle(newer.ticket, "failure")
        self.assertEqual(self.store.settle(old.ticket, "success").status, "noop")
        self.assertEqual(next(iter(self.state()["pairs"].values()))[0]["id"], newer.ticket.token)

    def test_neutral_removes_only_its_own_reservation(self):
        a, b = [self.store.admit("192.0.2.10", "neutral") for _ in range(2)]
        self.store.settle(a.ticket, "failure")
        self.store.settle(b.ticket, "neutral")
        self.assertEqual(next(iter(self.state()["pairs"].values()))[0]["id"], a.ticket.token)

    def test_expiry_and_abandoned_client_slots_do_not_extend_on_denial(self):
        self.fast_policy(lifetime=150)
        tickets = [self.store.admit("192.0.2.10", "abandoned").ticket for _ in range(5)]
        self.store.close()
        self.store = self.module.ThrottleStore(
            os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"], self.key, self.namespace,
            self.module.Policy(source_period_ms=1, admin_period_ms=1, lifetime_ms=150),
        )
        original = [s["expires"] for s in next(iter(self.state()["pairs"].values()))]
        time.sleep(0.03)
        self.assertEqual(self.store.admit("192.0.2.10", "abandoned").status, "limited")
        self.assertEqual([s["expires"] for s in next(iter(self.state()["pairs"].values()))], original)
        time.sleep(0.17)
        new = self.store.admit("192.0.2.10", "abandoned")
        self.assertEqual(new.status, "admitted")
        self.assertEqual(self.store.settle(tickets[0], "success").status, "noop")
        self.assertEqual(next(iter(self.state()["pairs"].values()))[0]["id"], new.ticket.token)

    def test_canonical_ip_and_unicode_folding_share_only_intended_pairs(self):
        self.assertEqual(self.store.identity("192.0.2.10", " STRASSE "), self.store.identity("::ffff:192.0.2.10", "Straße"))
        self.assertEqual(self.store.identity("2001:db8:0:0::1", "X"), self.store.identity("2001:db8::1", "x"))
        self.assertNotEqual(self.store.identity("192.0.2.10", "x"), self.store.identity("192.0.2.11", "x"))
        self.assertNotEqual(self.store.identity("192.0.2.10", "é"), self.store.identity("192.0.2.10", "e\u0301"))
        for n in range(6):
            self.assertEqual(self.store.admit("192.0.2.10", "Straße" if n % 2 else "STRASSE").status, "admitted" if n < 5 else "limited")

    def test_normalization_boundaries_do_not_drop_casefold_expansion(self):
        for _ in range(5):
            self.assertEqual(self.store.admit("192.0.2.10", " " + "ß" * 254 + " ").status, "admitted")
        self.assertEqual(self.store.admit("192.0.2.10", "ß" * 254).status, "limited")
        for account in ("", " " * 10, "x" * 255):
            result = self.store.admit("192.0.2.11", account)
            self.assertEqual(result.status, "admitted")
            self.assertIsNone(result.ticket)
        self.assertEqual(self.store.admit("192.0.2.10", " " * 4097 + "valid").status, "unavailable")

    def test_invalid_peers_inputs_and_scopes_never_create_state(self):
        for peer in (None, "", "invalid", "192.0.2.1,192.0.2.2", "fe80::1%eth0", " 192.0.2.1", 123):
            self.assertEqual(self.store.admit(peer, "fixture").status, "unavailable")
        self.assertEqual(self.store.admit("192.0.2.10", "\ud800").status, "unavailable")
        self.assertEqual(self.store.admit("192.0.2.10", "fixture", admin="yes").status, "unavailable")
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_hmac_domain_separation_and_key_value_privacy(self):
        account = "PrivateFixture" + chr(64) + "invalid.example"
        self.store.admit("192.0.2.10", account)
        values = b"".join(k + self.operator.get(k) for k in self.operator.scan_iter(match=self.store.prefix + "*"))
        for marker in (b"192.0.2.10", account.encode(), account.lower().encode(), self.key):
            self.assertNotIn(marker, values)
        peer, pair = self.store.identity("192.0.2.10", account)
        self.assertNotEqual(peer, pair)
        self.assertEqual(len(peer), 64)
        self.assertTrue(all(self.operator.pttl(k) > 0 for k in self.operator.scan_iter(match=self.store.prefix + "*")))

    def test_missing_mismatched_or_expired_control_state_fails_closed(self):
        for policy, key in ((self.module.Policy(), secrets.token_bytes(32)), (self.module.Policy(source_period_ms=2), self.key)):
            other = self.module.ThrottleStore(os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"], key, self.namespace, policy)
            self.addCleanup(other.close)
            self.assertEqual(other.admit("192.0.2.10", "fixture").status, "unavailable")
        self.operator.delete(self.store.registry_key)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
        self.provision(self.store)
        self.operator.pexpire(self.store.ready_key, 1)
        time.sleep(0.01)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")

    def test_corrupt_state_types_sizes_numbers_and_missing_ttl_fail_closed(self):
        result = self.store.admit("192.0.2.10", "fixture")
        key = self.store.peer_key(result.ticket.peer)
        original = self.operator.get(key)
        for corrupt in (b"{", b"", b"x" * 65537, b"[]"):
            self.operator.set(key, corrupt, px=900_000)
            self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
        state = json.loads(original)
        state["source"] = 0.5
        self.operator.set(key, json.dumps(state), px=900_000)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
        self.operator.set(key, original)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
        self.operator.delete(key)
        self.operator.rpush(key, "wrongtype")
        self.operator.pexpire(key, 900_000)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")

    def test_sixty_four_accounts_do_not_create_identifier_keys(self):
        self.fast_policy()
        for n in range(64):
            while True:
                result = self.store.admit("192.0.2.10", "field" + str(n))
                if result.status != "limited":
                    break
                time.sleep(0.002)
            self.assertEqual(result.status, "admitted")
        time.sleep(0.04)
        self.assertEqual(self.store.admit("192.0.2.10", "field65").status, "limited")
        self.assertEqual(len(self.state()["pairs"]), 64)
        self.assertEqual(len(list(self.operator.scan_iter(match=self.store.prefix + "*"))), 3)
        self.assertLessEqual(len(self.operator.get(self.store.peer_key(result.ticket.peer))), 65_536)

    def test_registry_corruption_or_capacity_above_hard_limit_fails_closed(self):
        now = self.operator.time()[0] * 1000
        peers = {format(n, "064x"): now + 900_000 for n in range(2001)}
        self.operator.set(self.store.registry_key, json.dumps({"fingerprint": self.store.fingerprint, "peers": peers}), px=900_000)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_real_redis_oom_write_refusal_never_authorizes(self):
        self.store._redis.ping()
        original = self.operator.get(self.store.registry_key)
        try:
            self.operator.config_set("maxmemory", 1)
            self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
            self.assertEqual(self.operator.get(self.store.registry_key), original)
        finally:
            self.operator.config_set("maxmemory", 268_435_456)

    def test_real_partial_script_write_retains_bounded_registry_reservation(self):
        self.fast_policy(lifetime=150)
        try:
            self.operator.execute_command("ACL", "SETUSER", "guard", "resetkeys", "%R~siem:auth:*:ready", "%RW~siem:auth:*:registry", "%R~siem:auth:*:peer:*")
            result = self.store.admit("192.0.2.10", "fixture")
            self.assertEqual(result.status, "unavailable")
            registry = json.loads(self.operator.get(self.store.registry_key))
            self.assertEqual(len(registry["peers"]), 1)
            self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])
            self.assertGreater(self.operator.pttl(self.store.registry_key), 0)
        finally:
            self.operator.execute_command("ACL", "SETUSER", "guard", "resetkeys", "%R~siem:auth:*:ready", "%RW~siem:auth:*:registry", "%RW~siem:auth:*:peer:*")
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")
        time.sleep(0.17)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "admitted")

    def test_application_cannot_flush_delete_or_rewrite_readiness(self):
        for command in (("FLUSHDB",), ("FLUSHALL",), ("DEL", self.store.registry_key), ("SET", self.store.ready_key, "bad")):
            with self.assertRaises(redis.exceptions.NoPermissionError):
                self.store._redis.execute_command(*command)

    def test_invalid_policy_cannot_expire_buckets_before_full_refill(self):
        with self.assertRaises(ValueError):
            self.module.Policy(lifetime_ms=1_000)
        with self.assertRaises(ValueError):
            self.module.Policy(source_period_ms=True)

    def uncertain_proxy(self, drip=False):
        upstream = redis.Redis.from_url(os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"])
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        committed = threading.Event()
        errors = []
        def proxy():
            try:
                with listener.accept()[0] as connection, connection.makefile("rb") as reader:
                    while True:
                        head = reader.readline()
                        if not head:
                            break
                        arguments = []
                        for _ in range(int(head[1:])):
                            length = int(reader.readline()[1:])
                            arguments.append(reader.read(length))
                            reader.read(2)
                        if arguments[0].upper() == b"EVAL":
                            response = upstream.execute_command(*arguments)
                            committed.set()
                            if drip:
                                encoded = b"*3\r\n" + b"".join(b":" + str(v).encode() + b"\r\n" for v in response)
                                for byte in encoded:
                                    connection.sendall(bytes([byte]))
                                    time.sleep(0.04)
                            else:
                                time.sleep(0.2)
                            break  # Drop the real committed response.
                        connection.sendall(b"+OK\r\n")
            except (BrokenPipeError, ConnectionResetError):
                if not committed.is_set():
                    errors.append("unexpected early disconnect")
            except Exception as exc:
                errors.append(type(exc).__name__)
        thread = threading.Thread(target=proxy)
        thread.start()
        parsed = urlsplit(os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"])
        local = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[0] + "@127.0.0.1:" + str(listener.getsockname()[1]))
        uncertain = self.module.ThrottleStore(urlunsplit(local), self.key, self.namespace)
        try:
            start = time.monotonic()
            result = uncertain.admit("192.0.2.10", "uncertain")
            elapsed = time.monotonic() - start
            self.assertEqual(result.status, "unavailable")
            self.assertLess(elapsed, 0.5)
            self.assertTrue(committed.wait(0.5))
            self.assertEqual(len(next(iter(self.state()["pairs"].values()))), 1)
            self._outcome.result.stream.write("THROTTLE_FAILURE_METRICS " + json.dumps({
                "mode": "progressing_reply" if drip else "dropped_reply", "caller_ms": elapsed * 1000,
                "actual_reserved_slots": 1, "status": result.status,
            }) + "\n")
        finally:
            uncertain.close()
            thread.join(2)
            listener.close()
            upstream.close()
        self.assertEqual(errors, [])

    def test_indeterminate_admission_is_unavailable_without_retry(self):
        self.uncertain_proxy()

    def test_progressing_network_response_cannot_exceed_total_deadline(self):
        self.uncertain_proxy(drip=True)

    def test_expired_current_peer_outside_cleanup_batch_recovers(self):
        now = self.operator.time()[0] * 1000
        peers = {}
        reverse = {}
        for n in range(100):
            address = "198.18.1." + str(n + 1)
            peer_id = self.store.identity(address, "")[0]
            peers[peer_id] = now - 1
            reverse[peer_id] = address
        self.operator.set(self.store.registry_key, json.dumps({"fingerprint": self.store.fingerprint, "peers": peers}), px=900_000)
        first = self.operator.eval("local r=cjson.decode(redis.call('GET',KEYS[1])); local ids={}; for id in pairs(r.peers) do if #ids<32 then ids[#ids+1]=id end end; return ids", 1, self.store.registry_key)
        selected = set(value.decode() for value in first)
        target = next(address for key, address in reverse.items() if key not in selected)
        self.assertEqual(self.store.admit(target, "returned").status, "admitted")
        self.assertEqual(len(json.loads(self.operator.get(self.store.registry_key))["peers"]), 69)

    def test_corrupt_registry_future_expiry_fails_closed(self):
        seconds, micros = self.operator.time()
        expiry = seconds * 1000 + micros // 1000 + 9_000_000
        self.operator.set(self.store.registry_key, json.dumps({
            "fingerprint": self.store.fingerprint, "peers": {"0" * 64: expiry},
        }), px=900_000)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "unavailable")

    def test_invalid_settlement_ticket_is_rejected_before_redis(self):
        for peer, account, token in ((None, "a" * 64, "b" * 32), ("a" * 64, "b" * 64, "c" * 4097)):
            ticket = self.module.Ticket(peer, account, token, 1)
            try:
                result = self.store.settle(ticket, "success")
            except (TypeError, ValueError):
                self.fail("Malformed settlement tickets must return unavailable")
            self.assertEqual(result.status, "unavailable")
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])

    def test_settlement_write_refusal_does_not_release_pending_slot(self):
        result = self.store.admit("192.0.2.10", "fixture")
        key = self.store.peer_key(result.ticket.peer)
        original = self.operator.get(key)
        try:
            self.operator.execute_command("ACL", "SETUSER", "guard", "resetkeys", "%R~siem:auth:*:ready", "%RW~siem:auth:*:registry", "%R~siem:auth:*:peer:*")
            self.assertEqual(self.store.settle(result.ticket, "success").status, "unavailable")
            self.assertEqual(self.operator.get(key), original)
        finally:
            self.operator.execute_command("ACL", "SETUSER", "guard", "resetkeys", "%R~siem:auth:*:ready", "%RW~siem:auth:*:registry", "%RW~siem:auth:*:peer:*")

    def test_registry_cleanup_removes_only_bounded_expired_batch(self):
        now = self.operator.time()[0] * 1000
        peers = {format(n, "064x"): now - 1 for n in range(2000)}
        self.operator.set(self.store.registry_key, json.dumps({"fingerprint": self.store.fingerprint, "peers": peers}), px=900_000)
        self.assertEqual(self.store.admit("192.0.2.10", "fixture").status, "admitted")
        registry = json.loads(self.operator.get(self.store.registry_key))
        self.assertEqual(len(registry["peers"]), 1969)
        self.assertEqual(len(list(self.operator.scan_iter(match=self.store.prefix + "*"))), 3)

    def test_two_thousand_peer_capacity_and_full_record_memory_headroom(self):
        self.fast_policy()
        first = None
        for n in range(64):
            for _ in range(5):
                while True:
                    result = self.store.admit("192.0.2.10", "full" + str(n))
                    if result.status != "limited":
                        break
                    time.sleep(0.002)
                self.assertEqual(result.status, "admitted")
                first = first or result
        template = self.state()
        self.assertEqual(sum(len(s) for s in template["pairs"].values()), 320)
        latencies = []
        for n in range(1999):
            peer = "198.18." + str(n // 254) + "." + str(n % 254 + 1)
            start = time.monotonic()
            result = self.store.admit(peer, "capacity")
            latencies.append((time.monotonic() - start) * 1000)
            self.assertEqual(result.status, "admitted")
        self.assertEqual(self.store.admit("198.19.255.254", "capacity").status, "unavailable")
        registry = json.loads(self.operator.get(self.store.registry_key))
        self.assertEqual(len(registry["peers"]), 2000)
        # Expand real admitted peers using one state produced by 320 actual
        # admissions; operator-only fixture writes measure full capacity cheaply.
        pipeline = self.operator.pipeline(transaction=False)
        record_sizes = []
        for n, peer_id in enumerate(registry["peers"]):
            state = {**template, "peer": peer_id}
            encoded = json.dumps(state, separators=(",", ":"))
            record_sizes.append(len(encoded))
            pipeline.set(self.store.peer_key(peer_id), encoded, pxat=state["expires"])
            registry["peers"][peer_id] = state["expires"]
            if n % 50 == 49:
                pipeline.execute()
        pipeline.execute()
        self.operator.set(self.store.registry_key, json.dumps(registry), px=1_800_000)
        self.assertEqual(self.store.admit("192.0.2.10", "full0").status, "limited")
        self.assertEqual(self.store.settle(first.ticket, "success").status, "settled")
        keys = list(self.operator.scan_iter(match=self.store.prefix + "*"))
        info = self.operator.info("memory")
        metrics = {"peer_states": 2000, "accounts_per_full_peer": 64, "slots_per_full_peer": 320,
                   "keys": len(keys), "largest_peer_record_bytes": max(record_sizes),
                   "registry_bytes": self.operator.strlen(self.store.registry_key),
                   "redis_used_memory": info["used_memory"], "redis_rss": info["used_memory_rss"],
                   "redis_maxmemory": info["maxmemory"], "container_memory_max": 536_870_912,
                   "admission_latency_ms_p50": statistics.median(latencies),
                   "admission_latency_ms_p95": sorted(latencies)[int(len(latencies) * 0.95)],
                   "admission_latency_ms_max": max(latencies)}
        self._outcome.result.stream.write("THROTTLE_METRICS " + json.dumps(metrics, sort_keys=True) + "\n")
        self.assertEqual(len(keys), 2002)
        self.assertLessEqual(max(record_sizes), 65_536)
        self.assertLessEqual(metrics["registry_bytes"], 262_144)
        self.assertLessEqual(info["used_memory"], 268_435_456 * 0.7)
        self.assertLessEqual(info["used_memory_rss"], 536_870_912 * 0.7)
        self.assertTrue(all(self.operator.pttl(key) > 0 for key in keys))

    def test_connection_url_cannot_override_bounded_timeouts_or_pool(self):
        for query in ("socket_timeout=5", "socket_connect_timeout=5", "max_connections=9999", "retry_on_timeout=True"):
            with self.assertRaises(ValueError):
                self.module.ThrottleStore(
                    os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"] + "?" + query,
                    self.key, self.namespace,
                )

    def test_actual_connection_refusal_fails_closed_with_bounded_latency(self):
        unused = socket.socket()
        unused.bind(("127.0.0.1", 0))
        parsed = urlsplit(os.environ["SIEM_THROTTLE_TEST_APPLICATION_URL"])
        local = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[0] + "@127.0.0.1:" + str(unused.getsockname()[1]))
        offline = self.module.ThrottleStore(urlunsplit(local), self.key, self.namespace)
        try:
            start = time.monotonic()
            self.assertEqual(offline.admit("192.0.2.10", "offline").status, "unavailable")
            self.assertLess(time.monotonic() - start, 0.5)
            self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])
        finally:
            offline.close()
            unused.close()

    def test_closed_store_does_not_start_new_operations(self):
        self.store.close()
        start = time.monotonic()
        self.assertEqual(self.store.admit("192.0.2.10", "closed").status, "unavailable")
        self.assertLess(time.monotonic() - start, 0.1)
        self.assertEqual(list(self.operator.scan_iter(match=self.store.prefix + "peer:*")), [])
