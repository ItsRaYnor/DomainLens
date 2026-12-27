"""What broke on a phone while every page still measured as wide as the screen."""

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import management

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "templates"
CSS = (ROOT / "static/css/style.css").read_text(encoding="utf-8")
REPORT_CSS = (ROOT / "static/css/report.css").read_text(encoding="utf-8")


def _rules(css, selector):
    return [body for head, body in re.findall(r"([^{}]+)\{([^{}]*)\}", re.sub(r"/\*.*?\*/", "", css, flags=re.S))
            if selector in [s.strip() for s in head.split(",")]]


class DestructiveFormTests(unittest.TestCase):
    def test_no_template_puts_a_script_in_an_attribute(self):
        """Deleting a user asked "Delete this user?" in an onsubmit attribute.
        The CSP blocks inline script, so nothing was asked: one tap on Delete,
        next to Reset, removed the account."""
        found = [f"{p.relative_to(ROOT)}: {m}" for p in sorted(TEMPLATES.rglob("*.html"))
                 for m in re.findall(r"<[^>]*\s(on[a-z]+)\s*=\s*[\"']", p.read_text(encoding="utf-8"))]
        self.assertEqual([], found)

    def test_a_form_with_a_question_is_on_a_page_that_asks_it(self):
        pages = [p for p in TEMPLATES.rglob("*.html") if "data-confirm=" in p.read_text(encoding="utf-8")]
        self.assertIn(TEMPLATES / "admin_users.html", pages)
        for page in pages:
            self.assertIn("/static/js/page_boot.js", page.read_text(encoding="utf-8"), page.name)
        boot = (ROOT / "static/js/page_boot.js").read_text(encoding="utf-8")
        self.assertIn("dataset.confirm", boot)
        self.assertIn("preventDefault", boot)


class WidthTests(unittest.TestCase):
    def test_a_long_option_does_not_push_a_form_out_of_its_card(self):
        """A grid column without minmax(0, …) is as wide as its widest content.
        The monitor filter (a list of host names) and the mail test (a file
        box) ran off the screen, and the page cut them off instead of scrolling."""
        for selector in (".lv-filters", ".mt-form", ".mt-form label"):
            self.assertTrue(any("minmax(0, 1fr)" in r for r in _rules(CSS, selector)), selector)

    def test_a_long_host_wraps_in_the_scan_history(self):
        self.assertTrue(any("overflow-wrap: anywhere" in r for r in _rules(CSS, ".history-domain")))
        self.assertTrue(any("white-space: normal" in r for r in _rules(CSS, ".rec-measured-open")))

    def test_the_report_logo_keeps_its_shape_next_to_a_long_title(self):
        self.assertTrue(any("flex: none" in r for r in _rules(REPORT_CSS, ".logo-mark")))

    def test_the_settings_form_has_the_width_of_the_phone(self):
        """The tabs stayed beside the form, 220px of a 390px screen. Above the
        form they would fill a screen and a half, so there it is one list."""
        self.assertIn('id="settingsPick"', (TEMPLATES / "admin_settings.html").read_text(encoding="utf-8"))
        self.assertTrue(any("minmax(0, 1fr)" in r for r in _rules(CSS, ".settings-layout")))
        self.assertIn("display: none", " ".join(_rules(CSS, ".settings-nav")))


class TouchTests(unittest.TestCase):
    TOUCH = CSS[CSS.index("@media (pointer: coarse)"):][:1600]

    def test_an_iphone_does_not_zoom_in_on_a_field(self):
        """Safari zooms in on a field under 16px and stays there. Search,
        number and date fields were 13 to 14px."""
        self.assertRegex(self.TOUCH, r'input:not\(\[type="checkbox"\]\)[^{]*textarea \{ font-size: 16px !important')

    def test_a_checkbox_can_be_hit_with_a_thumb(self):
        self.assertRegex(self.TOUCH, r'input\[type="radio"\] \{ width: 20px; height: 20px')


class DutchTests(unittest.TestCase):
    CATALOGUE = {}
    for _p in (ROOT / "i18n/nl_ui").glob("*.json"):
        _d = json.loads(_p.read_text(encoding="utf-8"))
        for _part in (_d.get("text"), _d.get("patterns"), _d):
            if isinstance(_part, dict):
                CATALOGUE.update({k: v for k, v in _part.items() if isinstance(v, str)})

    def test_the_explanation_of_the_ratings_is_the_one_in_use(self):
        """The ratings changed in 0.2.3 and the sentence that explains them
        under the chart was translated only in its old wording."""
        text = "Ratings: " + "; ".join(
            f"{r} — {management.RATING_TEXT[r].lower()}" for r in sorted(management.RATING_TEXT)) + "."
        self.assertIn(text, self.CATALOGUE)

    def test_the_password_rules_are_translated_part_by_part(self):
        partial = (TEMPLATES / "partials/password_policy.html").read_text(encoding="utf-8")
        for part in re.findall(r"· ([a-z ]+)\{%", partial):
            self.assertIn(part, self.CATALOGUE)

    def test_yes_and_no_in_the_report(self):
        self.assertEqual(("ja", "nee"), (self.CATALOGUE.get("yes"), self.CATALOGUE.get("no")))


class DateTests(unittest.TestCase):
    """Dates followed the browser, not the page: 12/27/2026, 11:30 AM in a
    Dutch page for whoever has an English browser."""

    def test_every_date_is_written_in_the_language_of_the_page(self):
        bare = [f"{p.name}: {m}" for p in sorted((ROOT / "static/js").glob("*.js"))
                for m in re.findall(r"toLocale(?:Date|Time)String\((?!DomainLensI18n)[^)]*\)"
                                    r"|\)\.toLocaleString\((?!DomainLensI18n)[^)]*\)", p.read_text(encoding="utf-8"))]
        self.assertEqual([], bare)

    def test_a_page_that_writes_dates_has_the_script_that_knows_the_language(self):
        users = [p.name for p in (ROOT / "static/js").glob("*.js")
                 if p.name != "i18n.js" and "dateLocale()" in p.read_text(encoding="utf-8")]
        self.assertTrue(users)
        for page in sorted(TEMPLATES.glob("*.html")):
            html = page.read_text(encoding="utf-8")
            for name in users:
                at = html.find(f"/static/js/{name}")
                if at >= 0:
                    self.assertTrue(0 <= html.find("/static/js/i18n.js") < at, f"{page.name}: {name}")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_regional_variant_is_kept_only_in_the_same_language(self):
        source = (ROOT / "static/js/i18n.js").read_text(encoding="utf-8")
        script = """
        const vm = require('vm'); const out = [];
        for (const [lang, languages] of [['nl', ['en-US']], ['nl', ['en-US', 'nl-BE']], ['en', ['nl-NL']], ['en', ['en-US']]]) {
            const box = { document: { documentElement: { lang }, addEventListener() {} }, navigator: { languages }, console };
            box.window = box; box.globalThis = box;
            vm.runInNewContext(SOURCE, box);
            out.push(box.DomainLensI18n.dateLocale());
        }
        console.log(out.join(' '));
        """.replace("SOURCE", json.dumps(source))
        done = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, encoding="utf-8")
        self.assertEqual("nl-NL nl-BE en-GB en-US", done.stdout.strip(), done.stderr)

    def test_a_scan_without_its_own_time_shows_when_it_was_stored(self):
        """It showed "Invalid Date" above the results."""
        app = (ROOT / "static/js/app.js").read_text(encoding="utf-8")
        self.assertIn("record.data.timestamp || record.created_at", app)
        self.assertRegex(app, r"resultTimestamp'\)\.textContent = data\.timestamp\s*\?")


class OneCopyTests(unittest.TestCase):
    def test_text_is_made_safe_in_one_place(self):
        """The function that keeps a scanned site's text from becoming markup
        stood in seven files. help.js has its own: it reads the manual, not a
        scan, and leaves quotes alone."""
        copies = [p.name for p in sorted((ROOT / "static/js").glob("*.js"))
                  if "replace(/&/g" in p.read_text(encoding="utf-8")]
        self.assertEqual(["common.js", "help.js"], copies)

    def test_a_page_that_uses_it_has_loaded_it(self):
        needs = [p.name for p in (ROOT / "static/js").glob("*.js") if p.name != "common.js"
                 and re.search(r"\b(escapeHtml|whenText|formatCacheAge)\b", p.read_text(encoding="utf-8"))]
        for page in sorted(TEMPLATES.glob("*.html")):
            html = page.read_text(encoding="utf-8")
            for name in needs:
                at = html.find(f"/static/js/{name}")
                if at >= 0:
                    self.assertTrue(0 <= html.find("/static/js/common.js") < at, f"{page.name}: {name}")


class LeftoverTests(unittest.TestCase):
    def test_no_separator_without_something_after_it(self):
        """The update status is empty until it is known, and its dot stayed."""
        footer = (TEMPLATES / "partials/footer.html").read_text(encoding="utf-8")
        self.assertNotRegex(footer, r'class="dot">·</span>\s*(\{#.*?#\}\s*)?<span id="updateStatus"')
        self.assertTrue(any("content" in r for r in _rules(CSS, ".update-status::before")))

    def test_no_line_above_the_first_section(self):
        login = (ROOT / "static/css/login.css").read_text(encoding="utf-8")
        self.assertTrue(any("border-top: 0" in r for r in _rules(login, ".account-section:first-of-type")))

    def test_the_example_in_the_search_field_fits_a_narrow_phone(self):
        """"(bijv. example.com)" lost its last letters at 390px."""
        for lang in ("en", "nl"):
            text = json.loads((ROOT / f"i18n/locales/{lang}.json").read_text(encoding="utf-8"))["search"]["placeholder"]
            self.assertLessEqual(len(text), 26, text)


if __name__ == "__main__":
    unittest.main()
