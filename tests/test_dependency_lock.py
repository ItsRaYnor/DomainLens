"""Every package the image installs is pinned, with its hashes.

requirements.txt pinned the direct dependencies only. Flask's werkzeug and
jinja2, requests' urllib3, idna and certifi, cryptography's cffi: each build
took whatever was newest that day, so the image could hold versions CI never
tested or audited, and a package replaced on the index would have been
installed without anyone noticing. The lock now holds all of them, each with
its hashes, and the image refuses anything that does not match.
"""

import pathlib
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)", re.M)


def _entries(text):
    """{name: block} for each pinned package in a pip-compile lock."""
    out = {}
    for block in re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text):
        match = _PIN.match(block.strip())
        if match:
            out[match.group(1).lower().replace("_", "-")] = block
    return out


class LockTests(unittest.TestCase):
    def setUp(self):
        self.lock = ROOT.joinpath("requirements.txt").read_text(encoding="utf-8")
        self.direct = ROOT.joinpath("requirements.in").read_text(encoding="utf-8")

    def test_every_package_in_the_lock_carries_a_hash(self):
        entries = _entries(self.lock)
        self.assertGreater(len(entries), 20, "the lock should hold the transitive packages too")
        missing = sorted(name for name, block in entries.items() if "--hash=sha256:" not in block)
        self.assertEqual([], missing)

    def test_every_direct_dependency_is_in_the_lock_at_its_version(self):
        locked = {name: _PIN.match(block.strip()).group(2) for name, block in _entries(self.lock).items()}
        for name, version in _PIN.findall(self.direct):
            key = name.lower().replace("_", "-")
            self.assertEqual(version, locked.get(key), f"{name} in requirements.in vs the lock")

    def test_the_transitive_packages_are_pinned_too(self):
        locked = _entries(self.lock)
        for name in ("werkzeug", "jinja2", "urllib3", "idna", "certifi", "cffi"):
            self.assertIn(name, locked)

    def test_the_image_and_ci_install_with_the_hashes_checked(self):
        docker = ROOT.joinpath("Dockerfile").read_text(encoding="utf-8")
        self.assertIn("pip install --no-cache-dir --require-hashes -r requirements.txt", docker)
        ci = ROOT.joinpath(".github", "workflows", "tests.yml").read_text(encoding="utf-8")
        self.assertIn("pip install --require-hashes -r requirements.txt", ci)
        self.assertIn("pip-audit -r requirements.txt --require-hashes --strict", ci)

    def test_the_image_itself_is_scanned_before_it_is_published(self):
        ci = ROOT.joinpath(".github", "workflows", "tests.yml").read_text(encoding="utf-8")
        self.assertIn("docker build -t domainlens:ci .", ci)
        # The scanner image is pinned in .github/scanners/Dockerfile.
        self.assertRegex(ci, r"\$\{\{ steps\.scanner\.outputs\.trivy \}\} image \\\n\s+--scanners vuln .*--exit-code 1 domainlens:ci")

    def test_the_base_images_debian_packages_are_brought_up_to_date(self):
        # The python base image lagged Debian's fixes for PAM and zstd; the
        # image scan failed and 0.2.0 was not published until this was added.
        docker = ROOT.joinpath("Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(docker, r"apt-get update \\\s+&& apt-get upgrade -y")

    def test_the_base_image_is_the_debian_release_that_still_gets_the_fixes(self):
        # On Debian 12 the image scan showed 36 high and critical vulnerabilities
        # (SQLite, zlib, curl) that Debian left open there; Debian 13 has 19.
        docker = ROOT.joinpath("Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(docker, r"(?m)^FROM python:3\.12-slim-trixie\b")
        # The lock is compiled on the interpreter the image runs.
        self.assertIn("python:3.12-slim-trixie", self.direct)

    def test_the_image_does_not_ship_the_package_installer(self):
        # The base image's pip 25.0.1 had five known vulnerabilities, for a
        # tool the running application never calls.
        docker = ROOT.joinpath("Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(docker, r"-r requirements\.txt \\\s+&& pip uninstall -y [^\n]*\bpip\b")

    def test_updates_arrive_for_packages_base_image_and_actions(self):
        dependabot = ROOT.joinpath(".github", "dependabot.yml").read_text(encoding="utf-8")
        for ecosystem in ("pip", "docker", "github-actions"):
            self.assertIn(f"package-ecosystem: {ecosystem}", dependabot)

    def test_starting_up_does_not_warn_about_dnspythons_dsa_support(self):
        # With cryptography 51 every start logged four deprecation warnings
        # about code in dnspython, above the lines that do mean something.
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            env = {**os.environ, "DOMAINLENS_DB": os.path.join(tmp, "t.db"),
                   "DOMAINLENS_MONITOR_AUTORUN": "0"}
            env.pop("PYTHONWARNINGS", None)
            run = subprocess.run([sys.executable, "-c", "import app"], cwd=ROOT, env=env,
                                 capture_output=True, text=True, timeout=120)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertNotIn("DSA is deprecated", run.stderr)


if __name__ == "__main__":
    unittest.main()
