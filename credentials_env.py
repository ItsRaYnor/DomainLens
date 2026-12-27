"""One way to read a credential, for every integration.

It stood in four modules, word for word: a change to where secrets may come
from had to be made four times, and one forgotten copy would keep the old rule.
"""

from __future__ import annotations

import os


def managed_secret(*env_names):
    """Resolve a credential: environment first, then the encrypted store.

    Falls back to a plain environment read if the settings package is
    unavailable, so this can never be the reason an integration breaks.
    """
    try:
        from settings import api_keys
        return api_keys.resolve_first(*env_names)
    except Exception:
        for name in env_names:
            value = (os.environ.get(name) or "").strip()
            if value:
                return value
        return ""
