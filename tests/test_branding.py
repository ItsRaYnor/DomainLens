"""An installation can carry its owner's colours, and stays readable in them.

The bar and the logo were fixed, so an organisation that runs DomainLens for
its own users could change the name but not the look. The colours end up in a
`style` attribute and are picked by somebody who does not check contrast, so
both are guarded: nothing but a hex colour gets through, and the words on a
colour follow from that colour.
"""

import re
from pathlib import Path

import theming
from enterprise_harness import EnterpriseAppTestCase


class BrandColourTests(EnterpriseAppTestCase):
    def test_the_words_on_any_bar_are_readable(self):
        # White words on a yellow bar is what a fixed text colour gives.
        for bar in ("#ffffff", "#ffd84a", "#777777", "#ff0000", "#00a0ff", "#000000"):
            brand = theming.brand({"brand_bar": bar})
            self.assertGreaterEqual(theming.contrast(brand["ink"], bar), 4.5, bar)
            self.assertGreaterEqual(theming.contrast(brand["on_marker"], brand["marker"]), 4.5, bar)

    def test_a_marker_the_same_colour_as_the_bar_is_replaced(self):
        # It is the only sign of which section is open.
        brand = theming.brand({"brand_bar": "#11233b", "brand_marker": "#12243c"})
        self.assertGreaterEqual(theming.contrast(brand["marker"], brand["bar"]), 3)

    def test_what_is_not_a_colour_never_reaches_the_page(self):
        brand = theming.brand({"brand_bar": "#fff;background:url(//evil.example)",
                               "brand_marker": "red", "brand_initials": None})
        self.assertEqual((theming.DEFAULT_BAR, theming.DEFAULT_MARKER, "DL"),
                         (brand["bar"], brand["marker"], brand["initials"]))
        self.assertEqual("", theming.brand_style(brand))

    def test_a_custom_accent_and_a_custom_bar_go_together(self):
        attributes = theming.html_attributes(theming.resolve(
            defaults={"brand_bar": "#663399", "accent": "#0f7a4d"}))
        self.assertEqual(1, attributes.count("style="))
        self.assertIn("--chrome:#663399", attributes)
        self.assertIn("--accent-h:", attributes)


class BrandSettingsTests(EnterpriseAppTestCase):
    def _save(self, **patch):
        return self.client.patch("/api/admin/settings/appearance", json=patch)

    def test_saved_branding_is_on_every_kind_of_page(self):
        self.login_as("admin")
        self.assertEqual(200, self._save(brand_bar="#663399", brand_initials="ACM").status_code)
        for client, path in ((self.client, "/"), (self.client, "/help"),
                             (self.app_module.app.test_client(), "/login")):
            html = client.get(path).get_data(as_text=True)
            self.assertIn("--chrome:#663399", html, path)
            self.assertRegex(html, r'class="logo-mark">\s*ACM\s*<', path)

    def test_the_logo_shows_until_letters_are_chosen(self):
        # Its colours are the branding's: fixed ones vanish on a light bar.
        login = self.client.get("/login").get_data(as_text=True)
        self.assertIn('class="logo-marked"', login)
        self.assertNotRegex(login, r'class="logo-mark[^>]*>\s*DL\s*<')
        self.login_as("admin")
        self._save(brand_initials="ACM")
        self.assertNotIn("logo-marked", self.client.get("/").get_data(as_text=True))

    def test_the_favicon_is_the_same_drawing(self):
        root = Path(__file__).parents[1]
        shapes = [re.findall(r'\bd="([^"]+)"', (root / name).read_text(encoding="utf-8"))
                  for name in ("static/favicon.svg", "templates/partials/logo.html")]
        self.assertEqual(shapes[0], shapes[1])

    def test_letters_are_escaped_and_limited(self):
        self.login_as("admin")
        self.assertEqual(400, self._save(brand_initials="TOOLONG").status_code)
        self.assertEqual(200, self._save(brand_initials="<b>").status_code)
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn('class="logo-mark">&lt;b&gt;<', html)

    def test_an_injection_in_a_colour_is_refused(self):
        self.login_as("admin")
        self.assertEqual(400, self._save(brand_bar="#fff;background:url(//evil.example)").status_code)

    def test_a_user_cannot_change_the_branding_for_themselves(self):
        self.client.set_cookie("dl_brand_bar", "#ff0000")
        html = self.client.get("/login").get_data(as_text=True)
        self.assertIsNone(re.search("--chrome", html))
