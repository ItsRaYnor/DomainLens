"""Text from outside is made safe for attributes too, not only between tags.

lookup.js, compare.js and the settings page escaped <, > and & but not ".
Their result also went into attribute values -- title="${esc(url)}" for a
link found in an analysed mail -- so a " in a link or a file name written
by whoever sent the mail ended the attribute and added one of its own. The
CSP stopped scripts; a style or a second attribute still got through.

There is one function now (common.js); test_phone.py keeps it that way.
"""

import pathlib
import shutil
import subprocess
import unittest

COMMON = pathlib.Path(__file__).resolve().parent.parent / "static" / "js" / "common.js"


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class EscapeTests(unittest.TestCase):
    def test_every_character_that_can_end_a_text_or_an_attribute_is_escaped(self):
        script = COMMON.read_text(encoding="utf-8") + """
            console.log([escapeHtml(`<a title="x" id='y'>&`), escapeHtml(null), escapeHtml(undefined), escapeHtml(0)].join('|'));"""
        done = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, encoding="utf-8")
        self.assertEqual("&lt;a title=&quot;x&quot; id=&#39;y&#39;&gt;&amp;|||0", done.stdout.strip(), done.stderr)


if __name__ == "__main__":
    unittest.main()
