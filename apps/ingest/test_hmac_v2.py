"""Protocol fixtures and adversarial checks; these helpers never admit ingestion."""
from concurrent.futures import ThreadPoolExecutor

from django.test import SimpleTestCase

from apps.ingest.hmac_v2 import canonicalize_v2, sign_v2, verify_v2


SECRET = "test-only-agent-secret"
API_KEY = "frc_test_only_api_key"
BODY = b'{"log":"[sshd] Ban 10.0.0.1"}'
PATH = "/api/v1/ingest/fail2ban/"
NOW = 1792238400
SIGNATURE = "96db01f08609689ef24abfcf83a8cf3508abd74f66125151554acd0e0ce285de"
HEADERS = (
    ("X-HMAC-Version", "2"),
    ("X-Agent-Id", "agent-1"),
    ("X-Timestamp", "1792238400"),
    ("X-Nonce", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    ("X-Delivery-Id", "123e4567-e89b-42d3-a456-426614174000"),
    ("X-API-Key", API_KEY),
)
CANONICAL = (
    b"SIEM-AGENT-HMAC\n"
    b"version:2\n"
    b"method:POST\n"
    b"path:/api/v1/ingest/fail2ban/\n"
    b"agent:agent-1\n"
    b"timestamp:1792238400\n"
    b"nonce:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"
    b"delivery:123e4567-e89b-42d3-a456-426614174000\n"
    b"api-key-sha256:7827f612fd77aeaf27e84c4ce22a276db3dc72d5f22a6e7d4f4124b01de78917\n"
    b"body-sha256:2901b07b3a1b35cdded132fccf6b3f72e12bfce39ae25b362d2f72589e9e08a9\n"
)


class HMACV2Tests(SimpleTestCase):
    def _headers(self, changes=None, *, signature=SIGNATURE):
        fields = dict(HEADERS)
        if signature is not None:
            fields["X-Signature"] = signature
        fields.update(changes or {})
        return tuple(fields.items())

    def _verify(self, *, headers=HEADERS + (("X-Signature", SIGNATURE),), **changes):
        values = dict(secret=SECRET, method="POST", path=PATH, body=BODY, now=NOW)
        values.update(changes)
        return verify_v2(headers=headers, **values)

    def test_documented_canonical_bytes_and_mac(self):
        values = dict(method="POST", path=PATH, headers=HEADERS, body=BODY)
        self.assertEqual(canonicalize_v2(**values), CANONICAL)
        self.assertEqual(len(CANONICAL), 377)
        self.assertEqual(sign_v2(secret=SECRET, **values), SIGNATURE)
        self.assertTrue(self._verify())

    def test_openssl_fixture_with_empty_body_and_literal_base64_shaped_secret(self):
        values = dict(method="POST", path=PATH, headers=HEADERS, body=b"")
        # Independently checked with OpenSSL using this literal public test key.
        expected = "df924e03023ed13622c65e34ba582005f4d79e8f577f2189688faddfe90acbff"
        self.assertEqual(sign_v2(secret="YWJjZA==", **values), expected)
        self.assertTrue(self._verify(
            secret="YWJjZA==", body=b"", headers=self._headers(signature=expected),
        ))

    def test_wrong_mac_and_secret(self):
        self.assertFalse(self._verify(headers=self._headers(signature="0" * 64)))
        self.assertFalse(self._verify(secret="wrong-secret"))

    def test_every_signed_field_is_bound(self):
        changes = {
            "X-Agent-Id": "other-agent",
            "X-Timestamp": "1792238401",
            "X-Nonce": "f" * 64,
            "X-Delivery-Id": "123e4567-e89b-42d3-a456-426614174001",
            "X-API-Key": API_KEY + "_different_suffix",
        }
        for name, value in changes.items():
            with self.subTest(field=name):
                self.assertFalse(self._verify(headers=self._headers({name: value})))

    def test_stale_signature_cannot_be_refreshed_by_substituting_timestamp(self):
        self.assertFalse(self._verify(now=NOW + 1000))
        self.assertFalse(self._verify(
            now=NOW + 1000, headers=self._headers({"X-Timestamp": str(NOW + 1000)}),
        ))

    def test_timestamp_window_is_inclusive(self):
        for offset, expected in ((-301, False), (-300, True), (0, True), (300, True), (301, False)):
            with self.subTest(offset=offset):
                self.assertIs(self._verify(now=NOW + offset), expected)

    def test_route_substitution(self):
        for route in ("haproxy/", "nginx/", "crowdsec/", "log/", "inventory/", "inventory/services/"):
            with self.subTest(route=route):
                self.assertFalse(self._verify(path="/api/v1/ingest/" + route))

    def test_invalid_methods_and_original_paths(self):
        for method in ("GET", "PUT", "post", "POST ", "POST\n", None):
            with self.subTest(method=method), self.assertRaises(ValueError):
                self._verify(method=method)
        for path in (
            PATH[:-1], PATH.upper(), PATH + "?", PATH + "?a=1", PATH + "#fragment",
            "/api/v1/ingest/%66ail2ban/", "/api//v1/ingest/fail2ban/",
            "/api/v1/ingest/../ingest/fail2ban/", PATH.replace("/", "\\"),
            "https://example.test" + PATH, None,
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self._verify(path=path)

    def test_raw_body_bytes_are_bound_without_reserialization(self):
        for body in (BODY + b"\n", BODY.replace(b":", b": "), BODY + b" ", b"", b"\xff\x00"):
            with self.subTest(body=body):
                self.assertFalse(self._verify(body=body))
        with self.assertRaises(ValueError):
            self._verify(body=BODY.decode())

    def test_header_name_case_and_bearer_carrier(self):
        headers = tuple((name.lower(), value) for name, value in self._headers())
        self.assertTrue(self._verify(headers=headers))
        headers = tuple((name, value) for name, value in self._headers() if name != "X-API-Key")
        self.assertTrue(self._verify(headers=headers + (("Authorization", "Bearer " + API_KEY),)))

    def test_missing_authentication_headers(self):
        for name, _ in self._headers():
            headers = tuple(pair for pair in self._headers() if pair[0] != name)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._verify(headers=headers)

    def test_invalid_version_never_uses_legacy_verification(self):
        for value in ("", "1", "3", "02", "2 ", " 2", "2,2", "2\n", 2):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self._verify(headers=self._headers({"X-HMAC-Version": value}))

    def test_malformed_signed_field_grammars(self):
        malformed = {
            "X-Agent-Id": ("", "a" * 65, "-agent", "a b", "ågent", "agent\n", "a:b"),
            "X-Timestamp": ("", "0", "-1", "+1", "01", "1.0", "1e9", "١", "9" * 20,
                            "9223372036854775808"),
            "X-Nonce": ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64),
            "X-Delivery-Id": ("", "123E4567-e89b-42d3-a456-426614174000",
                              "123e4567e89b42d3a456426614174000",
                              "123e4567-e89b-12d3-a456-426614174000",
                              "123e4567-e89b-42d3-7456-426614174000"),
            "X-Signature": ("", SIGNATURE.upper(), SIGNATURE[:-1], SIGNATURE + "0", "g" * 64),
            "X-API-Key": ("", "frc_short", "wrong_prefix_key", "frc_hello world", "frc_åbcdefg"),
        }
        for name, values in malformed.items():
            for value in values:
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    self._verify(headers=self._headers({name: value}))

    def test_whitespace_controls_and_merged_values_are_rejected(self):
        for name, value in self._headers():
            for malformed in (" " + value, value + " ", value + "\n", value + "\r\n folded",
                              value + "\x00", value + "," + value, value + "\t"):
                with self.subTest(name=name, value=malformed), self.assertRaises(ValueError):
                    self._verify(headers=self._headers({name: malformed}))

    def test_duplicate_authentication_headers_are_rejected_case_insensitively(self):
        for name, value in self._headers():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._verify(headers=self._headers() + ((name.lower(), value),))
        bearer = tuple(pair for pair in self._headers() if pair[0] != "X-API-Key")
        with self.assertRaises(ValueError):
            self._verify(headers=bearer + (
                ("Authorization", "Bearer " + API_KEY),
                ("authorization", "Bearer " + API_KEY),
            ))

    def test_malformed_header_pairs_and_names(self):
        for headers in (None, (None,), (("X-Agent-Id",),), (("a", "b", "c"),),
                        self._headers() + ((b"X-Agent-Id", "agent-1"),),
                        self._headers() + (("X-Agent-Id ", "agent-1"),),
                        self._headers() + (("X-API-Key", API_KEY),)):
            with self.subTest(headers=headers), self.assertRaises(ValueError):
                self._verify(headers=headers)

    def test_both_key_carriers_are_rejected_even_if_one_is_empty(self):
        for value in ("Bearer " + API_KEY, "", "Bearer frc_other_api_key"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self._verify(headers=self._headers() + (("Authorization", value),))

    def test_malformed_bearer_values(self):
        headers = tuple(pair for pair in self._headers() if pair[0] != "X-API-Key")
        for value in (API_KEY, "bearer " + API_KEY, "Bearer  " + API_KEY, "Bearer ",
                      "Bearer " + API_KEY + ",Bearer " + API_KEY):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self._verify(headers=headers + (("Authorization", value),))

    def test_header_values_must_be_bounded_ascii_strings(self):
        for name, _ in self._headers():
            for value in (None, 2, ["2", "2"], b"2", "\ud800", "x" * 1025):
                with self.subTest(name=name, value=repr(value)), self.assertRaises(ValueError):
                    self._verify(headers=self._headers({name: value}))

    def test_signing_also_validates_inputs(self):
        for function in (canonicalize_v2, sign_v2):
            values = dict(method="POST", path=PATH, headers=(("X-HMAC-Version", "1"),), body=BODY)
            if function is sign_v2:
                values["secret"] = SECRET
            with self.subTest(function=function.__name__), self.assertRaises(ValueError):
                function(**values)

    def test_secret_is_used_as_exact_utf8_without_decoding_or_trimming(self):
        values = dict(method="POST", path=PATH, headers=HEADERS, body=BODY)
        for secret in (" " + SECRET, SECRET + "\n", "å" + SECRET, "YWJjZA=="):
            with self.subTest(secret=secret):
                signature = sign_v2(secret=secret, **values)
                self.assertNotEqual(signature, SIGNATURE)
                self.assertTrue(self._verify(secret=secret, headers=self._headers(signature=signature)))
        for secret in ("", None, b"secret", "\ud800"):
            with self.subTest(secret=repr(secret)), self.assertRaises(ValueError):
                sign_v2(secret=secret, **values)

    def test_freshness_requires_explicit_integer_clock(self):
        for now in (None, True, str(NOW), float(NOW)):
            with self.subTest(now=now), self.assertRaises(ValueError):
                self._verify(now=now)

    def test_inputs_are_not_mutated_and_single_pass_header_iterables_work(self):
        headers = list(self._headers())
        before = headers.copy()
        self.assertTrue(self._verify(headers=iter(headers)))
        self.assertEqual(headers, before)

    def test_concurrent_verification_is_stateless_and_does_not_consume_nonces(self):
        def verify(index):
            return self._verify(secret=SECRET if index % 2 == 0 else "wrong-secret")

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(verify, range(64)))
        self.assertEqual(results, [index % 2 == 0 for index in range(64)])
        self.assertTrue(self._verify())

    def test_rejection_errors_do_not_echo_supplied_credentials(self):
        value = "frc_sensitive_invalid_value\n"
        with self.assertRaises(ValueError) as error:
            self._verify(headers=self._headers({"X-API-Key": value}))
        self.assertNotIn(value, str(error.exception))
