"""Theme resolution: which palette a page renders with, and in whose accent.

Two constraints shape this module.

The theme has to be on <html> before the first paint, or the page flashes the
wrong palette on every navigation. The usual trick is a tiny inline script in
<head>; this app serves `script-src 'self'` with no `unsafe-inline`, so that
script would simply never run. The server therefore renders the attribute
itself, and `resolve()` is what it asks.

The accent is a colour that ends up inside a `style` attribute. A colour
arriving from a cookie, a form or a settings file is untrusted text, and text
interpolated into CSS is an injection vector — `#fff;background:url(//evil)`
is a valid-looking string and a working exfiltration. So `normalize_accent()`
is strict: it returns a six-digit hex value or nothing at all, and everything
downstream only ever sees its output.
"""

from __future__ import annotations

import colorsys
import re

THEMES = ("auto", "light", "dark")
DEFAULT_THEME = "auto"
DEFAULT_ACCENT = "#5b8def"

# The house style. Repeated as --chrome and --marker in theme.css, which is what
# a page uses when nothing was changed; a test keeps the two equal.
DEFAULT_BAR = "#11233b"
DEFAULT_MARKER = "#ffd84a"
DEFAULT_INITIALS = "DL"
# In order of preference. White or black reads at 4.5:1 or better on any colour.
_INKS = ("#ffffff", "#11233b", "#000000")

THEME_COOKIE = "dl_theme"
ACCENT_COOKIE = "dl_accent"

# One year: a display preference is not security state and re-asking for it
# every session is the annoyance the setting existed to remove.
COOKIE_MAX_AGE = 365 * 24 * 3600

_HEX_LONG = re.compile(r"^#([0-9a-fA-F]{6})$")
_HEX_SHORT = re.compile(r"^#([0-9a-fA-F]{3})$")


def normalize_theme(value):
    """Return a known theme name, or None.

    None rather than a default on purpose: the caller needs to tell "this
    layer has no opinion" from "this layer says auto", so that a user who
    picked auto is not silently overridden by an admin default.
    """
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if value in THEMES else None


def normalize_accent(value):
    """Return a canonical `#rrggbb`, or None if it is not exactly that."""
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    match = _HEX_LONG.match(value)
    if match:
        return "#" + match.group(1)
    match = _HEX_SHORT.match(value)
    if match:
        # Expanded rather than passed through: half-accepting shorthand means
        # two spellings of one colour reaching storage and comparisons.
        return "#" + "".join(ch * 2 for ch in match.group(1))
    return None


def accent_hs(value):
    """Hue and saturation of a colour, as CSS units. None if it is not one.

    Lightness is deliberately dropped. It belongs to the theme: a colour
    picked while in light mode would otherwise stay dark in dark mode, where
    it is unreadable against the page. Keeping only hue and saturation is
    what lets one pick work in both.
    """
    normalized = normalize_accent(value)
    if not normalized:
        return None
    r = int(normalized[1:3], 16) / 255
    g = int(normalized[3:5], 16) / 255
    b = int(normalized[5:7], 16) / 255
    hue, _lightness, saturation = colorsys.rgb_to_hls(r, g, b)
    return round(hue * 360), round(saturation * 100)


def accent_style(value):
    """The `style` attribute body that applies a custom accent, or ""."""
    parts = accent_hs(value)
    if not parts:
        return ""
    hue, saturation = parts
    # A grey has no meaningful hue, and forcing saturation to 0 would leave
    # the interface with no accent at all — every state colour would read as
    # disabled. Below this point we keep the default accent instead.
    if saturation < 8:
        return ""
    return f"--accent-h:{hue};--accent-s:{saturation}%"


def contrast(one, other):
    """The WCAG contrast ratio of two #rrggbb colours, 1 to 21."""
    def luminance(colour):
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    light, dark = sorted((luminance(one), luminance(other)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def _ink_on(colour):
    """The first ink that is readable on this colour."""
    return next(ink for ink in _INKS if contrast(ink, colour) >= 4.5)


def brand(appearance):
    """The bar, marker and logo letters of this installation, made safe.

    An administrator picks two colours, not the text on them: that follows
    from the contrast, so a light bar gets dark words instead of white ones
    nobody can read. A marker that does not stand out from the bar would hide
    which section is open; the colour of the words takes its place.
    """
    appearance = appearance or {}
    bar = normalize_accent(appearance.get("brand_bar")) or DEFAULT_BAR
    marker = normalize_accent(appearance.get("brand_marker")) or DEFAULT_MARKER
    ink = _ink_on(bar)
    if contrast(marker, bar) < 3:
        marker = ink
    initials = str(appearance.get("brand_initials") or "").strip()[:3] or DEFAULT_INITIALS
    return {"bar": bar, "marker": marker, "ink": ink, "on_marker": _ink_on(marker),
            "initials": initials}


def brand_style(resolved):
    """The `style` body for a changed house style, or "" for the default.

    Every value comes out of brand(): a six-digit hex colour or one of the
    constants above, never text somebody typed.
    """
    if (resolved["bar"], resolved["marker"]) == (DEFAULT_BAR, DEFAULT_MARKER):
        return ""
    return (f"--chrome:{resolved['bar']};--marker:{resolved['marker']};"
            f"--on-chrome:{resolved['ink']};--on-marker:{resolved['on_marker']}")


def resolve(*, user=None, cookies=None, defaults=None):
    """Work out the theme and accent for this request.

    Order: what the signed-in user chose, then what this browser chose, then
    what the administrator set as the default. The cookie is not merely a
    fallback for anonymous visitors — running with authentication disabled
    entirely is a supported configuration, and there is no user record to
    read in that case.
    """
    cookies = cookies or {}
    defaults = defaults or {}

    prefs = (user or {}).get("prefs") or {}
    if not isinstance(prefs, dict):
        prefs = {}

    theme = (normalize_theme(prefs.get("theme"))
             or normalize_theme(cookies.get(THEME_COOKIE))
             or normalize_theme(defaults.get("theme"))
             or DEFAULT_THEME)

    accent = (normalize_accent(prefs.get("accent"))
              or normalize_accent(cookies.get(ACCENT_COOKIE))
              or normalize_accent(defaults.get("accent"))
              or DEFAULT_ACCENT)

    return {"theme": theme, "accent": accent, "brand": brand(defaults)}


def html_attributes(resolved):
    """The attributes for <html>, ready to render.

    "auto" produces no `data-theme` at all. That absence is what hands the
    decision to `prefers-color-scheme`; stamping `data-theme="auto"` would be
    a fourth state that matches none of the CSS blocks and would leave the
    page on the light palette regardless of the operating system.
    """
    out = ""
    theme = resolved.get("theme")
    if theme in ("light", "dark"):
        out += f' data-theme="{theme}"'
    styles = []
    if resolved.get("brand"):
        styles.append(brand_style(resolved["brand"]))
    if resolved.get("accent") != DEFAULT_ACCENT:
        styles.append(accent_style(resolved.get("accent")))
    style = ";".join(filter(None, styles))
    if style:
        out += f' style="{style}"'
    return out
