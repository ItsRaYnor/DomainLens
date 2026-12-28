"""Post-quantum key exchange as a check and a tile of its own.

It is a yes or a no per server, not a score, and never a red tile: a domain
that does not offer it still meets the guidelines, and its mail servers are
often somebody else's. "No" has to be proven, because the servers that do not
understand the question look the same as the ones that refuse.
"""

import contextlib
import socket
import threading
import unittest
from unittest import mock

import overview
import post_quantum
import recommendations
import scan_diff
import tls_groups
from tests.test_tls_groups import BY_NAME, _alert, _choosing, _hello, _offered


def _tls12(knows_tls13):
    random = b"\x07" * 24 + (b"DOWNGRD\x01" if knows_tls13 else b"\x07" * 8)

    def answer(groups, tls13):
        return _alert(70) if tls13 else _hello(random, [])
    return answer


@contextlib.contextmanager
def _server(answer, smtp=None):
    """Answers a ClientHello; with `smtp`, after an SMTP greeting that offers
    those extensions."""
    listener = socket.create_server(("127.0.0.1", 0))
    said = []

    def talk(conn):
        conn.settimeout(3)
        if smtp is not None:
            conn.sendall(b"220-mail.example.com\r\n220 ready\r\n")
            said.append(conn.recv(200))
            lines = ["mail.example.com", *smtp]
            conn.sendall("".join(f"250{'-' if i < len(lines) - 1 else ' '}{t}\r\n" for i, t in enumerate(lines)).encode())
            command = conn.recv(200)
            said.append(command)
            if command != b"STARTTLS\r\n":
                return
            conn.sendall(b"220 go ahead\r\n")
        hello = conn.recv(4096)
        conn.sendall(answer(_offered(hello), b"\x00\x2b\x00\x03\x02\x03\x04" in hello))

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn, contextlib.suppress(OSError):
                talk(conn)

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1], said
    finally:
        listener.close()


def _groups(*names):
    choose = _choosing(*names)
    return lambda groups, tls13: choose(groups)


class MeasureTests(unittest.TestCase):
    def _state(self, answer, smtp=None):
        with _server(answer, smtp) as (port, _said):
            return post_quantum.measure("localhost", port, starttls=smtp is not None, timeout=3)

    def test_yes_names_the_group(self):
        self.assertEqual({"state": "yes", "group": "X25519MLKEM768"}, self._state(_groups("X25519MLKEM768", "X25519")))

    def test_no_only_when_the_same_question_got_an_answer(self):
        self.assertEqual("no", self._state(_groups("X25519"))["state"])
        self.assertEqual("unmeasured", self._state(lambda groups, tls13: _alert(40))["state"])

    def test_a_server_without_tls13_cannot_offer_it(self):
        self.assertEqual("no_tls13", self._state(_tls12(False))["state"])

    def test_a_server_that_has_tls13_but_refuses_the_question_is_not_a_no(self):
        """Its TLS 1.2 answer carries the mark of a server that knows 1.3."""
        self.assertEqual("unmeasured", self._state(_tls12(True))["state"])

    def test_the_reason_nothing_was_measured_is_kept(self):
        """Three mail servers "not measured", and no way to tell a port the
        network blocks from a server that turned the scan away."""
        def reason(handle):
            listener = socket.create_server(("127.0.0.1", 0))

            def serve():
                with contextlib.suppress(OSError):
                    conn, _ = listener.accept()
                    with conn:
                        handle(conn)
            threading.Thread(target=serve, daemon=True).start()
            with contextlib.closing(listener):
                result = post_quantum.measure("localhost", listener.getsockname()[1], starttls=True, timeout=2)
            self.assertEqual("unmeasured", result["state"])
            return result["reason"], result["code"]

        def no_ehlo(conn):
            conn.sendall(b"220 ready\r\n")
            conn.recv(200)
            conn.sendall(b"550 not you\r\n")

        def no_tls(conn):
            conn.sendall(b"220 ready\r\n")
            conn.recv(200)
            conn.sendall(b"250 STARTTLS\r\n")
            conn.recv(200)
            conn.sendall(b"220 go\r\n")
            conn.recv(4096)

        self.assertEqual(("smtp_refused", "554"), reason(lambda conn: conn.sendall(b"554 go away\r\n")))
        self.assertEqual(("smtp_refused", "550"), reason(no_ehlo))
        self.assertEqual(("no_greeting", ""), reason(lambda conn: None))
        self.assertEqual(("no_answer", ""), reason(no_tls))
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        closed = post_quantum.measure("localhost", port, starttls=True, timeout=2)
        self.assertEqual("no_connection", closed["reason"])

    def test_nobody_there(self):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        self.assertEqual("unmeasured", post_quantum.measure("localhost", port, timeout=2)["state"])

    def test_a_mail_server_is_asked_after_starttls_and_gets_no_message(self):
        with _server(_groups("X25519MLKEM768"), ["SIZE 1000", "STARTTLS"]) as (port, said):
            self.assertEqual("yes", post_quantum.measure("localhost", port, starttls=True, timeout=3)["state"])
        self.assertEqual([b"EHLO [127.0.0.1]\r\n", b"STARTTLS\r\n"], said)

    def test_a_mail_server_without_encryption(self):
        self.assertEqual("no_starttls", self._state(_groups("X25519"), ["SIZE 1000"])["state"])


class CheckTests(unittest.TestCase):
    def test_an_internal_mail_server_is_not_contacted(self):
        with mock.patch.object(post_quantum, "mail_hosts", return_value=(["mail.example.com"], True)), \
                mock.patch.object(post_quantum.net_guard, "addresses", return_value=["10.0.0.5"]), \
                mock.patch.object(post_quantum, "measure", return_value={"state": "no", "group": None}) as asked:
            result = post_quantum.check("example.com")
        self.assertEqual("unmeasured", result["mail"][0]["state"])
        asked.assert_called_once_with("example.com")

    def test_dns_that_fails_is_not_a_domain_without_mail(self):
        with mock.patch.object(post_quantum.dns.resolver, "resolve", side_effect=post_quantum.dns.exception.Timeout()):
            self.assertEqual(([], False), post_quantum.mail_hosts("example.com"))


def _result(web, *mail, known=True):
    return {"post_quantum": {"success": True, "web": {"state": web},
                             "mail": [{"host": f"mx{i}.example.com", "state": s} for i, s in enumerate(mail)],
                             "mail_known": known}}


class TileTests(unittest.TestCase):
    def test_every_outcome(self):
        for results, state, note in (
                (_result("yes", "yes"), "pass", None),
                (_result("yes"), "pass", None),
                (_result("no", "no"), "absent", "Web: no · Mail: no"),
                (_result("no_tls13"), "absent", "Web: no"),
                (_result("yes", "no"), "partial", "Web: yes · Mail: no"),
                (_result("yes", "yes", "no"), "partial", "Web: yes · Mail: in part"),
                (_result("yes", "unmeasured"), "partial", "Web: yes · Mail: not measured"),
                (_result("yes", known=False), "partial", "Web: yes · Mail: not measured"),
                (_result("unmeasured", "no"), "absent", "Mail: no · Web: not measured"),
                (_result("unmeasured", "unmeasured"), "not_tested", "No server gave a usable answer.")):
            with self.subTest(note=note, state=state):
                self.assertEqual({"state": state, "note": note}, overview.post_quantum(results))
        self.assertIsNone(overview.post_quantum({}))

    def test_it_is_never_a_failure(self):
        states = ("yes", "no", "no_tls13", "no_starttls", "unmeasured")
        for web in states:
            for mail in states:
                self.assertNotEqual("fail", overview.post_quantum(_result(web, mail))["state"])


class AdviceTests(unittest.TestCase):
    def _advice(self, results):
        return [r for r in recommendations.generate({"domain": "example.com", **results})
                if "ost-quantum" in r["title"]]

    def test_a_no_is_a_note(self):
        found = self._advice(_result("no", "no", "yes"))
        self.assertEqual({"info"}, {r["severity"] for r in found})
        self.assertEqual(2, len(found))
        self.assertIn("mx0.example.com", " ".join(r["problem"] for r in found))
        self.assertNotIn("mx1.example.com", " ".join(r["problem"] for r in found))

    def test_not_measured_gives_no_advice(self):
        self.assertEqual([], self._advice(_result("unmeasured", "unmeasured", "no_starttls")))

    def test_the_site_is_not_reported_twice(self):
        ncsc = {"ncsc_tls": {"success": True, "findings": [
            {"id": "kx-no-post-quantum", "severity": "info", "title": "No post-quantum key exchange"}]}}
        self.assertEqual(1, len(self._advice({**_result("no"), **ncsc})))


class ComparisonTests(unittest.TestCase):
    def _change(self, before, after):
        row = next(f for f in scan_diff._FIELDS if f[0] == "post_quantum")
        return [row[3](_result(state)["post_quantum"]) for state in (before, after)]

    def test_losing_it_is_a_change_and_not_being_able_to_ask_is_not_a_no(self):
        self.assertEqual([True, False], self._change("yes", "no"))
        self.assertEqual([True, None], self._change("yes", "unmeasured"))


class ClientHelloTests(unittest.TestCase):
    def test_the_question_carries_no_key(self):
        hello = tls_groups.client_hello("example.com", tls_groups.POST_QUANTUM)
        self.assertEqual([BY_NAME["X25519MLKEM768"], BY_NAME["SecP256r1MLKEM768"], BY_NAME["SecP384r1MLKEM1024"]],
                         _offered(hello))
        self.assertIn(b"\x00\x33\x00\x02\x00\x00", hello)


if __name__ == "__main__":
    unittest.main()
