"""Run the Dockerfile assets guard locally, using disposable release copies only."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = Path("scripts/reviewed-css.sha256")
VALIDATOR = Path("scripts/validate_css_manifest.py")
REQUIRED_PATHS = (
    "static/css/output.css",
    "static/css/public-auth.css",
    "static/css/public-landing.css",
    "static/css/production-compat.css",
)


class CSSManifestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="siem-css-manifest-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in (str(MANIFEST), *REQUIRED_PATHS):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        if (ROOT / VALIDATOR).exists():
            shutil.copyfile(ROOT / VALIDATOR, self.root / VALIDATOR)
        self.lines = (self.root / MANIFEST).read_text(encoding="ascii").splitlines()
        recipe = (ROOT / "Dockerfile").read_text().replace("\\\n", "")
        stage = recipe.split(" AS assets\n", 1)[1].split("\nFROM ", 1)[0]
        commands = re.findall(r"^RUN (.+)$", stage, re.MULTILINE)
        self.assertEqual(len(commands), 1, "Expected one assets verification RUN")
        self.command = commands[0]

    def write_manifest(self, lines):
        (self.root / MANIFEST).write_text("\n".join(lines) + "\n", encoding="ascii")

    def check(self):
        return subprocess.run(
            ["sh", "-c", self.command], cwd=self.root,
            capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"},
            check=False,
        )

    def assert_manifest_rejected(self):
        result = self.check()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Invalid reviewed CSS manifest", result.stderr)
        self.assertEqual(result.stdout, "", "Checksum verification must not run after invalid coverage")

    def test_correct_manifest_passes_both_guards(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in REQUIRED_PATHS:
            self.assertIn(name + ": OK", result.stdout)

    def test_standard_binary_marker_and_uppercase_hashes_pass(self):
        self.write_manifest([
            digest.upper() + " *" + name
            for digest, name in (line.split("  ") for line in reversed(self.lines))
        ])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_each_missing_required_entry_is_rejected(self):
        for index, name in enumerate(REQUIRED_PATHS):
            with self.subTest(path=name):
                self.write_manifest(self.lines[:index] + self.lines[index + 1:])
                self.assert_manifest_rejected()

    def test_each_duplicate_entry_is_rejected(self):
        for index, name in enumerate(REQUIRED_PATHS):
            with self.subTest(path=name):
                self.write_manifest(self.lines + [self.lines[index]])
                self.assert_manifest_rejected()

    def test_four_entries_with_a_duplicate_and_an_omission_are_rejected(self):
        for index, name in enumerate(REQUIRED_PATHS):
            with self.subTest(path=name):
                lines = self.lines.copy()
                lines[index] = lines[(index + 1) % 4]
                self.write_manifest(lines)
                self.assert_manifest_rejected()

    def test_extra_entry_with_a_valid_checksum_is_rejected(self):
        shutil.copyfile(self.root / REQUIRED_PATHS[0], self.root / "static/css/extra.css")
        self.write_manifest(self.lines + [self.lines[0].replace(REQUIRED_PATHS[0], "static/css/extra.css")])
        self.assert_manifest_rejected()

    def test_malformed_hashes_are_rejected(self):
        for digest in ("", "a" * 63, "a" * 65, "g" * 64):
            with self.subTest(digest=digest):
                self.write_manifest([digest + "  " + REQUIRED_PATHS[0], *self.lines[1:]])
                self.assert_manifest_rejected()

    def test_unexpected_and_noncanonical_paths_are_rejected(self):
        for name in (
            "./static/css/output.css", "static/css/../css/output.css",
            str(self.root / REQUIRED_PATHS[0]), "static/css/output.css ",
            "static/css/unreviewed.css", "static/css/OUTPUT.css",
        ):
            with self.subTest(path=name):
                self.write_manifest([self.lines[0].replace(REQUIRED_PATHS[0], name), *self.lines[1:]])
                self.assert_manifest_rejected()

    def test_empty_manifests_and_blank_entries_are_rejected(self):
        for lines in ([], ["", *self.lines], [*self.lines[:2], "", *self.lines[2:]], [*self.lines, ""]):
            with self.subTest(lines=lines):
                self.write_manifest(lines)
                self.assert_manifest_rejected()
        (self.root / MANIFEST).write_bytes(b"")
        self.assert_manifest_rejected()

    def test_malformed_entries_are_rejected(self):
        digest, name = self.lines[0].split("  ")
        for entry in (
            digest, name, "# comment", " " + self.lines[0],
            digest + " " + name, digest + "\t" + name,
            self.lines[0] + " extra-field",
        ):
            with self.subTest(entry=entry):
                self.write_manifest([entry, *self.lines[1:]])
                self.assert_manifest_rejected()

    def test_invalid_encoding_is_rejected(self):
        (self.root / MANIFEST).write_bytes(b"\xff\n")
        self.assert_manifest_rejected()

    def test_missing_manifest_is_rejected(self):
        (self.root / MANIFEST).unlink()
        self.assert_manifest_rejected()

    def test_each_tampered_css_file_is_rejected_by_sha256sum(self):
        for name in REQUIRED_PATHS:
            with self.subTest(path=name):
                target = self.root / name
                original = target.read_bytes()
                target.write_bytes(original + b"\n/* synthetic tamper */\n")
                result = self.check()
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(name + ": FAILED", result.stdout)
                target.write_bytes(original)


if __name__ == "__main__":
    unittest.main(verbosity=2)
