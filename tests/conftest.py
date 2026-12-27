"""Shared pytest setup for the unittest-style test modules."""

import hashlib
import os

import pytest

# Hashing a password is slow on purpose, and most tests make three accounts
# before they start: two thirds of the suite's time went to that. One round is
# enough here. The number of rounds stored in a hash is still the real one, and
# test_password_cost.py checks the real function against it.
REAL_PBKDF2 = hashlib.pbkdf2_hmac


def _one_round(name, password, salt, iterations, dklen=None):
    return REAL_PBKDF2(name, password, salt, 1, dklen)


hashlib.pbkdf2_hmac = _one_round


@pytest.fixture(autouse=True, scope="module")
def _restore_environment():
    """Undo whatever a test module did to os.environ.

    Modules set DOMAINLENS_DB, DOMAINLENS_DISABLE_SCHEDULER and the like for
    their own run. One that forgot to put a value back changed what every
    later module saw, so a test passed or failed depending on the order the
    files ran in.
    """
    before = dict(os.environ)
    yield
    for key in set(os.environ) - set(before):
        del os.environ[key]
    for key, value in before.items():
        if os.environ.get(key) != value:
            os.environ[key] = value
