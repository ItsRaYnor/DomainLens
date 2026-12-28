"""Which secret signs what, and refusing the ones printed in our own docs.

The compose files and the README ship an example DOMAINLENS_SECRET_KEY. An
installation started from them unchanged signed its session cookies and its
SCIM access tokens with a value anyone can read on GitHub: forge a cookie
naming an admin and you are one, forge a SCIM token and you can provision
your own account.

For signing, a published example is therefore treated as no key at all and
the persisted random secret is used instead. That signs everyone out once and
costs nothing else: a signature only has to be checked by this installation.

Encryption of stored credentials is different. Those were encrypted with the
example value, and switching keys would make them unreadable, so encryption
keeps using it -- and the settings page says plainly that the key is public.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sqlite3

log = logging.getLogger("domainlens.app_secret")

# Every example value this repository has published for the key.
PUBLISHED_EXAMPLES = frozenset({
    "change-me-openssl-rand-hex-32",
    "long-random-string",
})


def configured_key() -> str:
    """DOMAINLENS_SECRET_KEY (or its old alias) exactly as the operator set it."""
    return (os.environ.get("DOMAINLENS_SECRET_KEY")
            or os.environ.get("FLASK_SECRET_KEY") or "").strip()


def is_published(value: str) -> bool:
    return (value or "").strip().lower() in PUBLISHED_EXAMPLES


_HOW_TO = """
  1. Make a key:   openssl rand -hex 32
  2. Set it as DOMAINLENS_SECRET_KEY in your compose file, or in a .env file
     beside it (Portainer: "Environment variables" of the stack).
  3. Keep the key somewhere safe. Stored credentials cannot be read without it."""

_LINE = "=" * 72


def key_problem() -> str:
    """Why DOMAINLENS_SECRET_KEY is no key of the operator's own, or ""."""
    value = (os.environ.get("DOMAINLENS_SECRET_KEY") or "").strip()
    if not value:
        return "DOMAINLENS_SECRET_KEY is not set."
    if is_published(value):
        return ("DOMAINLENS_SECRET_KEY is still the example value from the documentation, "
                "which anyone can read.")
    return ""


def is_new_installation(db_path: str) -> bool:
    """True when the database has no tables yet, so stopping loses nothing.

    Whether the file exists says nothing: reading the settings opens the
    database, and that alone makes one. A database that cannot be read counts
    as an existing one; this check must not be what stops it.
    """
    if not os.path.exists(db_path):
        return True
    try:
        with contextlib.closing(sqlite3.connect(db_path, timeout=10)) as conn:
            return conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 0
    except sqlite3.Error:
        return False


def check_at_startup(db_path: str) -> bool:
    """Whether DomainLens may start; the log says what to do when it may not.

    Runs before the tables are made: after a refused start the next one must
    not pass for an existing installation.

    An existing installation keeps running. Stopping it would turn an update
    into an outage, and its stored credentials need the key it has now. Run
    without Docker, a missing key is allowed too: that is somebody trying it
    out on their own computer. A published example is not, anywhere.
    """
    problem = key_problem()
    if not problem:
        return True
    in_docker = (os.environ.get("DOMAINLENS_IN_DOCKER") or "").strip().lower() in {"1", "true", "yes", "on"}
    published = is_published(os.environ.get("DOMAINLENS_SECRET_KEY") or "")
    if is_new_installation(db_path) and (in_docker or published):
        log.critical("\n%s\nDOMAINLENS DID NOT START: it needs a secret key of your own.\n\n%s\n%s\n\n"
                     "Then start DomainLens again.\n%s", _LINE, problem, _HOW_TO, _LINE)
        return False
    if in_docker or published:
        log.error("\n%s\nACTION NEEDED: DomainLens has no secret key of your own.\n\n%s\n"
                  "Integration passwords and API keys in the database are not protected.\n%s\n\n"
                  "With a new key the stored passwords and API keys cannot be read any more:\n"
                  "enter them again under Settings. Was the key an example value? Then replace\n"
                  "them at the service they belong to as well.\n%s", _LINE, problem, _HOW_TO, _LINE)
    return True


def signing_secret(*, override: str = "") -> str:
    """The key to sign with: a configured one unless it is a published example.

    `override` is a purpose-specific key (SCIM_TOKEN_SIGNING_KEY) tried first,
    under the same rule. Falls back to the random secret persisted in the
    database; raises when that cannot be had either, so nothing ever signs
    with a guessable value.
    """
    for candidate, name in ((override.strip(), "signing key"),
                            (configured_key(), "DOMAINLENS_SECRET_KEY")):
        if not candidate:
            continue
        if is_published(candidate):
            log.error("%s is the example value from the DomainLens documentation; "
                      "it is not used for signing. Generate your own: openssl rand -hex 32",
                      name)
            continue
        return candidate
    import db as _db
    return _db.get_or_create_app_secret()
