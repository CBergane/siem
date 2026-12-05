"""Static/media storage compatibility using disposable files and the real middleware."""
from contextlib import closing
import gzip
import io
import json
import re
from pathlib import Path
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import urljoin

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

    def test_country_flag_stylesheet_and_preload_resolve_to_one_immutable_svg(self):
        sprite_url = staticfiles_storage.url("vendor/flag-icons/7.3.2/countries.svg")
        css_url = staticfiles_storage.url("css/country-flags.css")
        self.assertRegex(sprite_url, r"/countries\.[0-9a-f]{12}\.svg$")
        css = (self.root / "static" / css_url.removeprefix("/static/")).read_text()
        image = css.split('url("')[1].split('")')[0]
        self.assertEqual(urljoin(css_url, image), sprite_url)
        with closing(Client().get(sprite_url)) as response:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Type"], "image/svg+xml")
            self.assertIn("immutable", response["Cache-Control"])
            sprite = ET.fromstring(b"".join(response.streaming_content))
        codes = json.loads((Path(__file__).resolve().parents[1] /
                            "scripts/fixtures/iso_3166_1_alpha2.json").read_text())["assigned_codes"]
        tiles = {tile.get("id"): tile for tile in sprite}
        self.assertEqual(len(sprite), len(codes) + 2)
        for code in [*codes, "XK", "XX"]:
            tile = tiles["flag-icons-" + code.lower()]
            for letter, axis, name, size in [(code[0], "y", "row", 480), (code[1], "x", "col", 640)]:
                index = ord(letter) - ord("A")
                self.assertEqual(tile.get(axis), str(index * size))
                self.assertIn(f".flag-{name}-{letter} {{ background-position-{axis}: {index * 4}%; }}", css)
            self.assertEqual(tile.get("viewBox"), "0 0 640 480")
            self.assertGreater(len(tile), 0)

    def test_vendored_flag_sprite_contains_only_drawing_elements_and_local_references(self):
        with staticfiles_storage.open("vendor/flag-icons/7.3.2/countries.svg") as artwork:
            sprite = ET.parse(artwork)
        elements = {"svg", "defs", "g", "path", "use", "circle", "ellipse", "rect", "clipPath",
                    "linearGradient", "radialGradient", "stop", "marker"}
        allowed_tags = {"{http://www.w3.org/2000/svg}" + tag for tag in elements}
        ids = [e.get("id") for e in sprite.iter() if e.get("id")]
        local = {"#" + name for name in ids}
        self.assertEqual(len(local), len(ids))
        for element in sprite.iter():
            self.assertIn(element.tag, allowed_tags)
            for key, value in element.attrib.items():
                name = key.split("}")[-1].lower()
                self.assertFalse(name.startswith("on") or name in {"style", "base"})
                if name == "href":
                    self.assertIn(value, local)
                for target in re.findall(r"url\(([^)]*)\)", value, re.I):
                    self.assertIn(target, local)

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
