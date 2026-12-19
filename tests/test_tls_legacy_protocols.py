"""A server that still accepts TLS 1.0 was reported as having it switched off.

OpenSSL refuses TLS 1.0 and 1.1 on the client side by default, so the probe's
handshake failed before the server had a say, and that failure was shown as
"not supported": a clean result for exactly the finding the check exists for.
These tests run against a real server, because mocking the handshake is what
let it go unnoticed.
"""

import contextlib
import datetime
import os
import socket
import ssl
import tempfile
import threading
import unittest
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


_tempdir = None
_saved = {}


def setUpModule():
    global _tempdir
    _tempdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    for key, value in (("DOMAINLENS_DB", os.path.join(_tempdir.name, "test.db")),
                       ("DOMAINLENS_MONITOR_AUTORUN", "0")):
        _saved[key] = os.environ.get(key)
        os.environ[key] = value


def tearDownModule():
    for key, value in _saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    _tempdir.cleanup()


def _self_signed(folder):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    path = os.path.join(folder, "server.pem")
    with open(path, "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.TraditionalOpenSSL,
                                       serialization.NoEncryption()))
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


class LegacyProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app
        cls.app = app
        cls.pem = _self_signed(_tempdir.name)

    @contextlib.contextmanager
    def _server(self, lowest, highest, ciphers="DEFAULT:@SECLEVEL=0"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.pem)
        ctx.set_ciphers(ciphers)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = lowest
            ctx.maximum_version = highest
        listener = socket.create_server(("127.0.0.1", 0))

        def serve():
            while True:
                try:
                    raw, _ = listener.accept()
                except OSError:
                    return
                try:
                    raw.settimeout(5)
                    ctx.wrap_socket(raw, server_side=True).close()
                except OSError:
                    raw.close()

        threading.Thread(target=serve, daemon=True).start()
        try:
            yield listener.getsockname()[1]
        finally:
            listener.close()

    def _supported(self, port):
        version = ssl.TLSVersion
        found = {name: self.app._test_protocol("127.0.0.1", getattr(version, const), port)["supported"]
                 for name, const in (("1.0", "TLSv1"), ("1.1", "TLSv1_1"), ("1.2", "TLSv1_2"))}
        found["1.3"] = self.app._test_tls13("127.0.0.1", port)["supported"]
        return found

    def test_a_server_that_accepts_tls_1_0_and_1_1_is_reported_as_such(self):
        with self._server(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_3) as port:
            self.assertEqual({"1.0": True, "1.1": True, "1.2": True, "1.3": True},
                             self._supported(port))

    def test_a_server_with_the_old_versions_off_is_not_accused_of_them(self):
        with self._server(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3) as port:
            self.assertEqual({"1.0": False, "1.1": False, "1.2": True, "1.3": True},
                             self._supported(port))

    def test_tls_1_2_with_only_an_outdated_suite_is_still_tls_1_2(self):
        # Python leaves AES128-SHA out of what it offers, so a server with
        # nothing better was reported as having no TLS 1.2 at all.
        with self._server(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2,
                          "AES128-SHA:@SECLEVEL=0") as port:
            self.assertTrue(self._supported(port)["1.2"])


if __name__ == "__main__":
    unittest.main()
