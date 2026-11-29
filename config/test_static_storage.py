"""Static/media storage compatibility using disposable files and the real middleware."""
import gzip
import io
import json
from pathlib import Path
import tempfile

from django.contrib.staticfiles.storage import staticfiles_storage
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage, FileSystemStorage
from django.core.management import call_command
from django.test import Client, override_settings, SimpleTestCase
from whitenoise.storage import CompressedManifestStaticFilesStorage


class StaticStorageCompatibilityTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        directory = tempfile.TemporaryDirectory(prefix="siem-r3-storage-")
        cls.addClassCleanup(directory.cleanup)
        cls.root = Path(directory.name)
        overrides = override_settings(DEBUG=False, STATIC_ROOT=cls.root / "static",
                                      MEDIA_ROOT=cls.root / "media")
        overrides.enable()
        cls.addClassCleanup(overrides.disable)
        call_command("collectstatic", interactive=False, verbosity=0, stdout=io.StringIO())

    def test_static_alias_generates_manifest_urls(self):
        self.assertIsInstance(staticfiles_storage, CompressedManifestStaticFilesStorage)
        manifest = json.loads((self.root / "static/staticfiles.json").read_text())
        for name in ("css/output.css", "js/dashboard.js", "vendor/leaflet/1.9.4/leaflet.css"):
            with self.subTest(asset=name):
                hashed = manifest["paths"][name]
                self.assertNotEqual(name, hashed)
                self.assertTrue((self.root / "static" / hashed).is_file())
                self.assertEqual(staticfiles_storage.url(name), "/static/" + hashed)

    def test_default_storage_keeps_media_files_and_urls(self):
        self.assertIsInstance(default_storage, FileSystemStorage)
        name = default_storage.save("r3-synthetic-upload.txt", ContentFile(b"Fictional upload"))
        self.assertEqual(Path(default_storage.path(name)).parent, self.root / "media")
        with default_storage.open(name) as uploaded:
            self.assertEqual(uploaded.read(), b"Fictional upload")
        self.assertEqual(default_storage.url(name), "/media/" + name)
        self.assertFalse((self.root / "static" / name).exists())

    def test_whitenoise_serves_fingerprinted_gzip_under_debug_false(self):
        url = staticfiles_storage.url("css/output.css")
        self.assertRegex(url, r"^/static/css/output\.[0-9a-f]{12}\.css$")
        response = Client().get(url, HTTP_ACCEPT_ENCODING="gzip")
        try:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Type"], "text/css; charset=\"utf-8\"")
            self.assertEqual(response["Content-Encoding"], "gzip")
            self.assertIn("immutable", response["Cache-Control"])
            body = b"".join(response.streaming_content)
            self.assertEqual(gzip.decompress(body), (self.root / "static" / url.removeprefix("/static/")).read_bytes())
        finally:
            response.close()
