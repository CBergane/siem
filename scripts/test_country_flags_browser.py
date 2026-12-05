"""Offline Playwright smoke test. Run directly with Playwright and Chromium installed."""
from pathlib import Path
import unittest

try:
    from playwright.sync_api import sync_playwright
except ModuleNotFoundError:
    sync_playwright = None


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://flags.example.invalid"
SPRITE = "/static/vendor/flag-icons/7.3.2/countries.svg"
PAGE = f"""<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="htmx-config" content='{{"allowEval":false,"includeIndicatorStyles":false}}'>
<link rel="preload" as="image" type="image/svg+xml" href="{SPRITE}">
<link rel="stylesheet" href="/static/css/country-flags.css">
<script src="/static/vendor/htmx/1.9.10/htmx.min.js"></script>
<button hx-get="/next" hx-target="#rows">Next</button>
<div id="rows"><span class="flag-slot" data-cc="se"></span></div>
<script src="/static/js/flags.js"></script>"""


@unittest.skipUnless(sync_playwright, "Playwright is required for browser checks")
class CountryFlagBrowserTests(unittest.TestCase):
    def test_mobile_viewport_and_repeated_htmx_swaps_share_one_image(self):
        codes = iter(["XK", "../SE"])
        requests = []
        errors = []

        def serve(route):
            path = route.request.url.removeprefix(ORIGIN)
            if path == "/favicon.ico":
                route.fulfill(status=204)
                return
            requests.append(path)
            if path == "/":
                route.fulfill(content_type="text/html", body=PAGE, headers={
                    "Content-Security-Policy": "default-src 'self'; object-src 'none'; style-src 'self'; img-src 'self'",
                })
            elif path == "/next":
                route.fulfill(content_type="text/html", body=f'<span class="flag-slot" data-cc="{next(codes)}"></span>')
            elif path in (SPRITE, "/static/css/country-flags.css", "/static/js/flags.js",
                          "/static/vendor/htmx/1.9.10/htmx.min.js"):
                route.fulfill(path=ROOT / path.lstrip("/"))
            else:
                route.abort()

        with sync_playwright() as playwright:
            with playwright.chromium.launch(chromium_sandbox=True) as browser:
                page = browser.new_page(viewport={"width": 375, "height": 667})
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.add_init_script("""document.addEventListener('securitypolicyviolation', event => {
                    (window.violations ||= []).push(event.violatedDirective);
                })""")
                page.route("**/*", serve)
                page.goto(ORIGIN)
                images = []
                for index, label in enumerate(["SE flag", "XK flag", "Unknown country"]):
                    if index:
                        page.get_by_role("button", name="Next").click()
                    flag = page.get_by_role("img", name=label)
                    flag.wait_for()
                    self.assertIn(SPRITE, flag.evaluate("el => getComputedStyle(el).backgroundImage"))
                    images.append(flag.screenshot(caret="initial"))
                self.assertEqual(len(set(images)), 3)
                self.assertEqual(requests.count(SPRITE), 1)
                self.assertCountEqual(requests, ["/", SPRITE, "/static/css/country-flags.css",
                    "/static/vendor/htmx/1.9.10/htmx.min.js", "/static/js/flags.js", "/next", "/next"])
                self.assertEqual(page.evaluate("window.violations || []"), [])
                self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
