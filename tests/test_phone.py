"""What broke on a phone while every page still measured as wide as the screen."""

import json
import re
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


if __name__ == "__main__":
    unittest.main()
