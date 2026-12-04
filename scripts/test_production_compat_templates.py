"""Render real templates with Django, synthetic URL fixtures and no database/apps."""
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
import re
import sys
import unittest

import django
from django.conf import settings
from django.http import QueryDict
from django.template import Context, Engine
from django.urls import include, path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TEMPLATE_DIRS = [ROOT / "templates", *sorted((ROOT / "apps").glob("*/templates"))]
# Task 1 approval, independent of production-compat.css and its implemented selectors.
REQUIRED_CLASSES = set("""
    gradient-bg card-hover animate-fade-in anim-delay-100 anim-delay-200
    h-20 w-56 min-w-full max-w-5xl max-w-6xl gap-1 hover:text-blue-200
    whitespace-pre-wrap break-words text-slate-200 text-slate-300 text-slate-400
    sm:flex-row sm:items-center sm:justify-between lg:flex-row lg:items-center lg:justify-between
""".split())

# Only URL reversal is needed; no view, project settings or app startup is invoked.
def unused_view(request):
    raise AssertionError("Template tests must not invoke views")


urlpatterns = [path(name + "/", unused_view, name=name) for name in (
    "landing", "login", "request_join", "org_settings_agents", "org_settings_keys",
    "super_join_requests", "super_tenants", "account_logout", "account_reset_password",
)]
urlpatterns.append(path("tenants/<slug:slug>/", unused_view, name="super_tenant_detail"))
for namespace, names in {
    "dashboard": ("overview", "inventory_overview", "agents_install"),
    "logs": ("list", "servers_list", "export_csv"),
    "alerts": ("alert_rules_list", "alert_history", "integrations_list"),
    "incidents": ("list",),
    "admin": ("index",),
}.items():
    urlpatterns.append(path(namespace + "/", include(([
        path(name + "/", unused_view, name=name) for name in names
    ], namespace))))


class Stylesheets(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.urls = []
        self.classes = set()
        self.has_cloak = False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.classes.update(attrs.get("class", "").split())
        self.has_cloak |= "x-cloak" in attrs
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.urls.append(attrs["href"])


class ProductionCompatTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = Engine(dirs=TEMPLATE_DIRS, libraries={
            "static": "django.templatetags.static",
            "mobile_navigation": "apps.core.templatetags.mobile_navigation",
        })

    def render(self, template, authenticated):
        user = SimpleNamespace(is_authenticated=authenticated, is_superuser=authenticated,
                               email="synthetic@example.invalid")
        context = Context({"user": user, "request": SimpleNamespace(user=user, GET=QueryDict()),
                           "csrf_token": "synthetic-template-token",
                           "rows": [{"org": SimpleNamespace(slug="synthetic-org")}],
                           "can_manage": True})
        return Stylesheets(template.render(context))

    def stylesheets(self, template, authenticated):
        return self.render(self.engine.get_template(template), authenticated).urls

    def assert_rules_loaded(self, consumer, page):
        self.assertIn("/static/css/production-compat.css", page.urls)
        css = "\n".join((ROOT / url.removeprefix("/")).read_text()
                        for url in page.urls if url.startswith("/static/css/"))
        css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
        for name in sorted(consumer.classes & REQUIRED_CLASSES):
            selector = "." + name.replace(":", r"\:")
            if name.startswith("hover:"):
                selector += ":hover"
            with self.subTest(required_class=name):
                self.assertTrue(re.search(r"(?:^|[{}])\s*" + re.escape(selector) + r"\s*\{", css),
                                "Required selector missing from loaded CSS: " + selector)
        if consumer.has_cloak:
            self.assertRegex(css, r"\[x-cloak\]\s*\{")

    def test_required_compatibility_rules_are_loaded_on_every_consumer_page(self):
        seen = set()
        for directory in TEMPLATE_DIRS:
            for filename in sorted(directory.rglob("*.html")):
                source = filename.read_text()
                consumer = Stylesheets(source)
                seen.update(consumer.classes & REQUIRED_CLASSES)
                if not (consumer.classes & REQUIRED_CLASSES or consumer.has_cloak):
                    continue
                # The app modal is a fragment; its legacy host is checked separately below.
                if filename == ROOT / "apps/logs/templates/logs/partials/log_detail_modal.html":
                    continue
                for authenticated in (False, True):
                    with self.subTest(template=str(filename.relative_to(ROOT)), authenticated=authenticated):
                        page = self.render(self.engine.from_string(source), authenticated)
                        self.assert_rules_loaded(consumer, page)
        self.assertEqual(seen, REQUIRED_CLASSES)

    def test_app_log_modal_rule_is_available_in_legacy_host_stylesheets(self):
        directory = ROOT / "apps/logs/templates/logs"
        fragment = self.render(self.engine.get_template("logs/partials/log_detail_modal.html"), True)
        self.assertIn("animate-fade-in", fragment.classes)
        host = self.render(self.engine.from_string((directory / "logs_list.html").read_text()), True)
        self.assert_rules_loaded(fragment, host)

    def test_base_and_inherited_pages_load_compatibility_once(self):
        for template in ("base.html", "core/landing.html", "registration/login.html",
                         "core/request_join.html", "organizations/org_keys.html"):
            for authenticated in (False, True):
                with self.subTest(template=template, authenticated=authenticated):
                    urls = self.stylesheets(template, authenticated)
                    self.assertEqual(urls.count("/static/css/production-compat.css"), 1)
                    self.assertEqual(urls[:2], ["/static/css/output.css", "/static/css/production-compat.css"])

    def test_authenticated_navigation_css_follows_compatibility(self):
        self.assertEqual(self.stylesheets("base.html", True), [
            "/static/css/output.css", "/static/css/production-compat.css", "/static/css/mobile-navigation.css",
        ])

    def test_public_and_siem_stylesheets_keep_priority_after_compatibility(self):
        for template, overlay in (
            ("core/landing.html", "public-landing.css"),
            ("registration/login.html", "public-auth.css"),
            ("core/request_join.html", "public-auth.css"),
            ("organizations/org_keys.html", "siem-ui.css"),
        ):
            for authenticated in (False, True):
                with self.subTest(template=template, authenticated=authenticated):
                    urls = self.stylesheets(template, authenticated)
                    self.assertEqual(urls[-1], "/static/css/" + overlay)
                    self.assertIn("/static/css/production-compat.css", urls[:-1])


if __name__ == "__main__":
    settings.configure(INSTALLED_APPS=[], DATABASES={}, ROOT_URLCONF=__name__,
                       STATIC_URL="/static/", USE_I18N=False, SECRET_KEY="synthetic-template-test-key")
    django.setup()
    unittest.main(verbosity=2)
