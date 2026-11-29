"""Synthetic certificates only; no network or application/database setup."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import verify_build_trust as trust


class BuildTrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        for name, serial, key in [("first", "1", "shared"), ("reissued", "2", "shared"), ("unrelated", "3", "other")]:
            keyfile = cls.root / (key + ".key")
            if not keyfile.exists():
                subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(keyfile)], check=True, capture_output=True)
            subprocess.run(["openssl", "req", "-new", "-x509", "-key", str(keyfile), "-subj", "/CN=Synthetic same name", "-set_serial", serial, "-days", "1", "-out", str(cls.root / (name + ".pem"))], check=True, capture_output=True)
        cls.certificate, cls.public_key = trust.fingerprints(next(trust.certificates(cls.root / "first.pem")))

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_valid_bundle(self):
        self.assertEqual(trust.check_paths([self.root / "first.pem"])[0]["certificates"], 1)

    def test_blocked_certificate_fingerprint(self):
        with patch.object(trust, "BLOCKED_CERTIFICATE", self.certificate):
            with self.assertRaisesRegex(ValueError, "distrusted trust anchor"):
                trust.check_paths([self.root / "first.pem"])

    def test_reissued_certificate_with_same_key_is_blocked(self):
        with patch.object(trust, "BLOCKED_PUBLIC_KEY", self.public_key):
            with self.assertRaisesRegex(ValueError, "distrusted trust anchor"):
                trust.check_paths([self.root / "reissued.pem"])

    def test_name_alone_does_not_block_unrelated_key(self):
        with patch.object(trust, "BLOCKED_CERTIFICATE", self.certificate), patch.object(trust, "BLOCKED_PUBLIC_KEY", self.public_key):
            self.assertEqual(trust.check_paths([self.root / "unrelated.pem"])[0]["certificates"], 1)

    def test_hashed_directory_cannot_hide_stale_root(self):
        directory = self.root / "hashed"
        directory.mkdir()
        (directory / "0123abcd.0").symlink_to(self.root / "first.pem")
        with patch.object(trust, "BLOCKED_PUBLIC_KEY", self.public_key):
            with self.assertRaisesRegex(ValueError, "distrusted trust anchor"):
                trust.check_paths([directory])

    def test_empty_or_malformed_bundle_fails_closed(self):
        for name, data in [("empty", ""), ("malformed", "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n")]:
            path = self.root / name
            path.write_text(data)
            with self.subTest(name=name), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                trust.check_paths([path])

    def test_missing_bundle_fails_closed(self):
        with self.assertRaises(FileNotFoundError):
            trust.check_paths([self.root / "missing.pem"])


if __name__ == "__main__":
    unittest.main()
