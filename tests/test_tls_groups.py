"""The guidelines rate key exchange, and the scan never looked at it.

In TLS 1.3 a cipher suite does not name the key exchange, so every server got
"Good" for it: the one that offers post-quantum groups and the one that offers
ffdhe2048, which is Insufficient. The groups are asked for in the protocol, and
these tests answer in it: a real server for the ordinary groups, and a scripted
one for groups the OpenSSL of the test machine may not know.
"""

import contextlib
import datetime
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import ncsc_tls
import recommendations
import tls_groups

BY_NAME = {name: number for number, (name, _level) in tls_groups.GROUPS.items()}


def _offered(record):
    """The groups in a ClientHello, read the way a server reads them."""
    at = 5 + 4 + 2 + 32
    at += 1 + record[at]
    at += 2 + int.from_bytes(record[at:at + 2], "big")
    at += 1 + record[at] + 2
    while at < len(record):
        kind, size = int.from_bytes(record[at:at + 2], "big"), int.from_bytes(record[at + 2:at + 4], "big")
        if kind == 0x000A:
            data = record[at + 6:at + 4 + size]
            return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]
        at += 4 + size
    return []


def _hello(random, extensions):
    ext = b"".join(k.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v for k, v in extensions)
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + len(ext).to_bytes(2, "big") + ext
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


def _alert(number):
    return b"\x15\x03\x03\x00\x02\x02" + bytes([number])


@contextlib.contextmanager
def _scripted(answer):
    """A server that sends answer(groups offered) and hangs up."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)       # closing it does not wake up accept()
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(3)
            with conn, contextlib.suppress(OSError):
                reply = answer(_offered(conn.recv(4096)))
                if reply:
                    conn.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        listener.close()
        thread.join(2)


def _choosing(*names):
    accepted = [BY_NAME[n] for n in names]

    def answer(groups):
        for group in accepted:
            if group in groups:
                return _hello(tls_groups._RETRY_RANDOM, [(0x002B, b"\x03\x04"), (0x0033, group.to_bytes(2, "big"))])
        return _alert(40)
    return answer


@contextlib.contextmanager
def _real(minimum, maximum):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2)).sign(key, hashes.SHA256()))
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "pair.pem")
        with open(path, "wb") as out:
            out.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
            out.write(cert.public_bytes(serialization.Encoding.PEM))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(path)
        ctx.minimum_version, ctx.maximum_version = minimum, maximum
    listener = socket.create_server(("127.0.0.1", 0))

    def handle(conn):
        with contextlib.suppress(OSError):
            conn.settimeout(5)
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(100)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


class RealServerTests(unittest.TestCase):
    def test_a_real_server_names_its_groups_without_a_handshake(self):
        with _real(ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3) as port:
            found, complete = tls_groups.accepted_groups("localhost", port)
        self.assertTrue(complete)
        self.assertIn(BY_NAME["X25519"], found)
        self.assertIn(BY_NAME["secp256r1"], found)

    def test_a_real_server_confirms_the_tls12_extensions(self):
        with _real(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2) as port:
            result = tls_groups.check("localhost", port, tls13=False, tls12=True)
        self.assertIs(True, result["extended_master_secret"])
        self.assertIs(True, result["secure_renegotiation"])
        self.assertEqual("not_applicable", result["tls13"]["state"])
        self.assertIsNone(result["post_quantum"])


class Tls12SettingsTests(unittest.TestCase):
    """The extensions a server confirms, and the curve it really uses."""

    def _measure(self, reply):
        def hello(record):
            offered = {}
            at = 5 + 4 + 2 + 32
            at += 1 + record[at]
            size = int.from_bytes(record[at:at + 2], "big")
            suites = {int.from_bytes(record[i:i + 2], "big") for i in range(at + 2, at + 2 + size, 2)}
            at += 2 + size
            at += 1 + record[at] + 2
            while at < len(record):
                size = int.from_bytes(record[at + 2:at + 4], "big")
                offered[int.from_bytes(record[at:at + 2], "big")] = record[at + 4:at + 4 + size]
                at += 4 + size
            return reply(suites, offered)
        with mock.patch(f"{__name__}._offered", side_effect=lambda record: record), _scripted(hello) as port:
            return tls_groups.check("localhost", port, tls13=False, tls12=True, timeout=2)

    @staticmethod
    def _key(curve):
        body = b"\x03" + curve.to_bytes(2, "big") + b"\x01\x04"
        message = b"\x0c" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message

    def test_an_old_server_that_does_everything_wrong(self):
        def reply(suites, offered):
            ext = [(k, b"\x01" if k == 0x000F else b"") for k in (0x000F, 0x0004) if k in offered]
            return _hello(b"\x07" * 32, ext) + self._key(0x0015)
        result = self._measure(reply)
        self.assertEqual((True, True, False, True, True, False), tuple(result[k] for k in (
            "heartbeat", "cbc", "encrypt_then_mac", "truncated_hmac", "other_curve", "extended_master_secret")))

    def test_a_server_that_knows_only_an_unlisted_curve_is_still_measured(self):
        """It refuses the ordinary question, and that ended the measurement:
        the worst server got no finding at all."""
        def reply(suites, offered):
            return (_hello(b"\x07" * 32, []) + self._key(0x0015)
                    if offered[0x000A][2:4] == b"\x00\x15" else _alert(40))
        self.assertIs(True, self._measure(reply)["other_curve"])

    def test_without_cbc_the_two_extensions_do_not_apply(self):
        def reply(suites, offered):
            return _hello(b"\x07" * 32, [(0x0017, b"")]) + self._key(0x0017) if 0xC02F in suites else _alert(40)
        result = self._measure(reply)
        self.assertIs(False, result["cbc"])
        self.assertIsNone(result["encrypt_then_mac"])
        self.assertIsNone(result["truncated_hmac"])
        # It used secp256r1 without being offered it: that is no bad curve.
        self.assertIs(False, result["other_curve"])

    def test_no_answer_is_not_a_no(self):
        result = self._measure(lambda suites, offered: b"")
        for key in ("heartbeat", "cbc", "encrypt_then_mac", "truncated_hmac", "other_curve"):
            self.assertIsNone(result[key], key)

    def test_a_real_server_has_encrypt_then_mac(self):
        with _real(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2) as port:
            result = tls_groups.check("localhost", port, tls13=False, tls12=True)
        self.assertIs(False, result["heartbeat"])
        self.assertIsNot(True, result["truncated_hmac"])
        if result["cbc"]:
            self.assertIs(True, result["encrypt_then_mac"])


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
class EarlyDataTests(unittest.TestCase):
    def _measure(self, *options):
        with tempfile.TemporaryDirectory() as folder:
            key, cert = os.path.join(folder, "k.pem"), os.path.join(folder, "c.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                            "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
            with socket.create_server(("127.0.0.1", 0)) as free:
                port = free.getsockname()[1]
            server = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-key", key, "-cert", cert, *options],
                                      stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    result = tls_groups.early_data("localhost", port)
                    if result is not None:
                        return result
                    time.sleep(0.1)
                return None
            finally:
                server.kill()
                server.communicate()

    def test_on_is_seen_at_a_server_that_keeps_the_connection_open(self):
        """The client was killed when time ran out and took its output with
        it, so 0-RTT that was on came back as "not measured"."""
        self.assertIs(True, self._measure("-early_data", "-max_early_data", "16384"))

    def test_off_is_off(self):
        self.assertIs(False, self._measure())


class MeasuredOrNotTests(unittest.TestCase):
    def _check(self, answer):
        with _scripted(answer) as port, mock.patch.object(tls_groups, "early_data", return_value=None):
            return tls_groups.check("localhost", port, tls13=True, tls12=None, timeout=2)

    def test_post_quantum_is_found_whatever_openssl_is_installed(self):
        result = self._check(_choosing("X25519MLKEM768", "X25519"))
        self.assertIs(True, result["post_quantum"])
        self.assertEqual(["X25519MLKEM768", "X25519"], [g["name"] for g in result["tls13"]["groups"]])

    def test_a_server_without_it_says_so(self):
        result = self._check(_choosing("X25519", "secp256r1"))
        self.assertIs(False, result["post_quantum"])
        self.assertEqual("measured", result["tls13"]["state"])

    def test_silence_is_not_a_no(self):
        for name, answer in (("nothing", lambda groups: b""),
                             ("not TLS", lambda groups: b"HTTP/1.1 400 Bad Request\r\n\r\n"),
                             ("refuses the question itself", lambda groups: _alert(40)),
                             ("another alert", lambda groups: _alert(80)),
                             ("a truncated hello", lambda groups: _choosing("X25519")(groups)[:30])):
            with self.subTest(name):
                result = self._check(answer)
                self.assertIsNone(result["post_quantum"])
                self.assertEqual("unmeasured", result["tls13"]["state"])

    def test_groups_found_before_the_answers_stopped_still_count(self):
        normal = _choosing("X25519", "secp256r1")
        result = self._check(lambda groups: normal(groups) if BY_NAME["X25519"] in groups else b"")
        self.assertEqual("partial", result["tls13"]["state"])
        self.assertEqual(["X25519"], [g["name"] for g in result["tls13"]["groups"]])
        self.assertIsNone(result["post_quantum"])

    def test_a_server_that_repeats_itself_does_not_keep_the_scan_busy(self):
        asked = []

        def always(groups):
            asked.append(groups)
            return _hello(tls_groups._RETRY_RANDOM, [(0x0033, BY_NAME["X25519"].to_bytes(2, "big"))])
        result = self._check(always)
        self.assertEqual(["X25519"], [g["name"] for g in result["tls13"]["groups"]])
        self.assertLess(len(asked), 5)


def _deep(**kx):
    base = {"tls13": {"state": "measured", "groups": [{"name": "X25519", "level": "sufficient"}]},
            "post_quantum": True, "early_data": False, "extended_master_secret": True, "secure_renegotiation": True}
    return {"success": True, "protocols": [{"name": "TLS 1.3", "supported": True}, {"name": "TLS 1.2", "supported": True}],
            "ciphers": [{"name": "TLS_AES_256_GCM_SHA384", "protocol": "TLSv1.3", "bits": 256}],
            "certificate": {"key_type": "EC", "key_bits": 256, "key_curve": "prime256v1"},
            "key_exchange": {**base, **kx}}


class AssessmentTests(unittest.TestCase):
    def _found(self, deep):
        return {f["id"]: f for f in ncsc_tls.assess(deep)["findings"]}

    def test_a_good_server_gets_no_finding(self):
        report = ncsc_tls.assess(_deep())
        self.assertEqual([], report["findings"])
        self.assertTrue(report["pass"])

    def test_no_post_quantum_is_a_note_and_does_not_fail_the_server(self):
        """ECDHE is Sufficient: a server without ML-KEM meets the guidelines."""
        report = ncsc_tls.assess(_deep(post_quantum=False))
        self.assertEqual([("kx-no-post-quantum", "info")], [(f["id"], f["severity"]) for f in report["findings"]])
        self.assertTrue(report["pass"])

    def test_what_was_not_measured_is_no_finding(self):
        unknown = dict.fromkeys(("post_quantum", "early_data", "extended_master_secret", "secure_renegotiation"))
        self.assertEqual({}, self._found(_deep(tls13={"state": "unmeasured", "groups": []}, **unknown)))
        old = _deep()
        del old["key_exchange"]
        self.assertEqual({}, self._found(old), "a scan stored by an earlier version")

    def test_ffdhe_groups_get_the_level_of_table_7(self):
        groups = [{"name": n, "level": tls_groups.GROUPS[BY_NAME[n]][1]} for n in ("X25519", "ffdhe2048", "ffdhe3072")]
        report = ncsc_tls.assess(_deep(tls13={"state": "measured", "groups": groups}))
        found = {f["id"]: f for f in report["findings"]}
        self.assertIn("ffdhe2048", found["kx-group-insufficient"]["problem"])
        self.assertNotIn("ffdhe3072", found["kx-group-insufficient"]["problem"])
        self.assertIn("ffdhe3072", found["kx-group-phased-out"]["problem"])
        self.assertEqual("insufficient", report["overall_level"])
        self.assertEqual({"low"}, {f["severity"] for f in found.values()})

    def test_the_other_settings_are_reported(self):
        found = self._found(_deep(early_data=True, extended_master_secret=False, secure_renegotiation=False))
        self.assertEqual({"tls13-early-data", "tls12-extended-master-secret", "tls12-renegotiation"}, set(found))

    def test_only_tls12_is_to_be_phased_out(self):
        """Sufficient in 2025-05. A server without TLS 1.3 kept that level
        after the guidelines of 2026-12 had lowered it."""
        deep = _deep()
        deep["ciphers"] = [{"name": "ECDHE-ECDSA-AES256-GCM-SHA384", "protocol": "TLSv1.2", "bits": 256}]
        both = ncsc_tls.assess(deep)
        self.assertEqual("sufficient", both["overall_level"])
        for state, level in ((False, "phased_out"), (None, "sufficient")):
            deep["protocols"][0]["supported"] = state
            report = ncsc_tls.assess(deep)
            self.assertEqual(level, report["overall_level"], state)
            self.assertEqual(level, report["protocols"][1]["level"], state)

    def test_the_settings_2026_12_calls_insufficient_lower_the_level(self):
        for key, value, fid in (("extended_master_secret", False, "tls12-extended-master-secret"),
                                ("encrypt_then_mac", False, "tls12-encrypt-then-mac"),
                                ("truncated_hmac", True, "tls12-truncated-hmac"),
                                ("heartbeat", True, "tls12-heartbeat"),
                                ("other_curve", True, "tls12-other-curve")):
            with self.subTest(key):
                report = ncsc_tls.assess(_deep(**{key: value}))
                self.assertEqual([fid], [f["id"] for f in report["findings"]])
                self.assertEqual("insufficient", report["overall_level"])
                self.assertEqual([], ncsc_tls.assess(_deep(**{key: not value}))["findings"])
                self.assertEqual([], ncsc_tls.assess(_deep(**{key: None}))["findings"])

    def test_one_version_of_the_guidelines_is_named_everywhere(self):
        """The levels were of 2025-05 while 2026-12 was out, and the name stood
        in a dozen places. Old versions may stay in the release notes and in
        the translations of old scans."""
        root = pathlib.Path(__file__).resolve().parent.parent
        files = [*root.glob("*.py"), *root.glob("static/js/*.js"), *root.glob("templates/**/*.html"),
                 *root.glob("docs/*.md"), root / "README.md"]
        named = {(p.name, v) for p in files
                 for v in re.findall(r"(?:NCSC|guidelines)[^\n]{0,40}?\b(20\d\d-\d\d)\b(?!-)", p.read_text(encoding="utf-8"))}
        self.assertTrue(named)
        self.assertEqual({ncsc_tls.GUIDELINE_VERSION}, {v for _name, v in named}, named)

    def test_the_findings_reach_the_advice(self):
        deep = _deep(post_quantum=False)
        titles = [r["title"] for r in recommendations.generate(
            {"domain": "example.com", "tls_deep": deep, "ncsc_tls": ncsc_tls.assess(deep)})]
        self.assertIn("No post-quantum key exchange", titles)

    def test_a_certificate_is_judged_by_its_curve_and_not_by_size_alone(self):
        level = lambda **cert: ncsc_tls.assess_certificate_key(cert)["level"]  # noqa: E731
        self.assertEqual("sufficient", level(key_type="ED25519", key_bits=256))
        self.assertEqual("sufficient", level(key_type="EC", key_bits=384, key_curve="secp384r1"))
        self.assertEqual("insufficient", level(key_type="EC", key_bits=256, key_curve="secp256k1"))
        self.assertEqual("insufficient", level(key_type="EC", key_bits=224, key_curve="secp224r1"))


if __name__ == "__main__":
    unittest.main()
