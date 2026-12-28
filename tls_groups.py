"""How a server agrees on keys: the part of the NCSC TLS guidelines 2026-12
that the name of a cipher suite does not show.

In TLS 1.3 the suite says nothing about key exchange, so a scan that reads
suites cannot tell a server with post-quantum key exchange (the only kind the
guidelines rate Good) from one without. OpenSSL can, from version 3.5, but the
answer must not depend on the version this happens to run on: "not supported"
would then mean "not supported here".

So the question is asked in the protocol itself. A ClientHello may list groups
without sending a key for any of them; the server then answers with the group it
wants (HelloRetryRequest, RFC 8446 section 4.1.4), or refuses. Nothing is
encrypted, no handshake is completed, and no cryptographic library is involved.
The same goes for TLS 1.2, where the ServerHello lists the two extensions the
guidelines ask for.

Every function separates what was measured from what was not: None is "no
usable answer", never "no".
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import socket
import subprocess

# Table 6, 3 and 7. Curve25519 and the NIST curves are Sufficient: secure now,
# not against a quantum computer.
GOOD, SUFFICIENT, PHASED_OUT, INSUFFICIENT = "good", "sufficient", "phased_out", "insufficient"
GROUPS = {
    0x11EC: ("X25519MLKEM768", GOOD),
    0x11EB: ("SecP256r1MLKEM768", GOOD),
    0x11ED: ("SecP384r1MLKEM1024", GOOD),
    0x001D: ("X25519", SUFFICIENT),
    0x0017: ("secp256r1", SUFFICIENT),
    0x0018: ("secp384r1", SUFFICIENT),
    0x0019: ("secp521r1", SUFFICIENT),
    0x001E: ("X448", SUFFICIENT),
    0x001F: ("brainpoolP256r1", SUFFICIENT),
    0x0020: ("brainpoolP384r1", SUFFICIENT),
    0x0021: ("brainpoolP512r1", SUFFICIENT),
    0x0104: ("ffdhe8192", PHASED_OUT),
    0x0103: ("ffdhe6144", PHASED_OUT),
    0x0102: ("ffdhe4096", PHASED_OUT),
    0x0101: ("ffdhe3072", PHASED_OUT),
    0x0100: ("ffdhe2048", INSUFFICIENT),
}
POST_QUANTUM = (0x11EC, 0x11EB, 0x11ED)
NO_STARTTLS = "no STARTTLS"
# Why nothing could be asked. A blocked port and a server that turns the scan
# away call for different things from whoever reads it.
NO_CONNECTION = "no_connection"     # nothing answered on the port
NO_GREETING = "no_greeting"         # connected, and then silence
SMTP_REFUSED = "smtp_refused"       # the mail server answered, and declined

# handshake_failure and insufficient_security: "none of these".
_REFUSED = (40, 71)
_RETRY_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
# RFC 8446 4.1.3: how a server says it knows TLS 1.3 while it answers in 1.2.
_DOWNGRADE = b"DOWNGRD\x01"
_SIGNATURES = (0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
               0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201)
# Suites with a separate MAC: encrypt_then_mac and truncated_hmac are only
# answered when one of these is chosen.
_SUITES_CBC = (0xC024, 0xC028, 0xC023, 0xC027, 0xC00A, 0xC014, 0xC009, 0xC013, 0x006B, 0x0067, 0x0039, 0x0033,
               0x003D, 0x003C, 0x0035, 0x002F, 0x000A)
_SUITES_ECDHE = (0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC024, 0xC028, 0xC023, 0xC027,
                 0xC00A, 0xC014, 0xC009, 0xC013)
# Table 8, "other curves": secp224r1, secp256k1, secp192r1, secp224k1.
_OTHER_CURVES = (0x0015, 0x0016, 0x0013, 0x0014)
_SUITES_13 = (0x1302, 0x1303, 0x1301, 0x1304)
_SUITES_12 = (0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC0AD, 0xC0AC, 0x009F, 0x009E, 0xCCAA,
              0xC024, 0xC028, 0xC023, 0xC027, 0xC00A, 0xC014, 0xC009, 0xC013, 0x006B, 0x0067, 0x0039,
              0x0033, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x000A)


def _u16(*values):
    return b"".join(v.to_bytes(2, "big") for v in values)


def _sized(data, width=2):
    return len(data).to_bytes(width, "big") + data


def _extension(kind, data):
    return _u16(kind) + _sized(data)


def client_hello(domain, groups, tls13=True, suites12=_SUITES_12):
    """One ClientHello record that offers `groups` and a key for none of them."""
    suites = _u16(*(_SUITES_13 if tls13 else suites12))
    ext = b""
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        name = domain.encode("idna")
        ext += _extension(0x0000, _sized(b"\x00" + _sized(name)))
    ext += _extension(0x000A, _sized(_u16(*groups)))
    ext += _extension(0x000B, b"\x01\x00")
    ext += _extension(0x000D, _sized(_u16(*_SIGNATURES)))
    if tls13:
        ext += _extension(0x002B, _sized(_u16(0x0304), 1))
        ext += _extension(0x002D, b"\x01\x01")
        ext += _extension(0x0033, _u16(0))
    else:
        ext += _extension(0x0017, b"")          # extended_master_secret
        ext += _extension(0xFF01, b"\x00")      # renegotiation_info
        ext += _extension(0x000F, b"\x01")      # heartbeat
        if suites12 is _SUITES_CBC:
            ext += _extension(0x0016, b"")      # encrypt_then_mac
            ext += _extension(0x0004, b"")      # truncated_hmac
    body = (_u16(0x0303) + os.urandom(32) + _sized(os.urandom(32), 1)
            + _sized(suites) + b"\x01\x00" + _sized(ext))
    return b"\x16" + _u16(0x0301) + _sized(b"\x01" + _sized(body, 3))


def _read(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def _parse_server_hello(body):
    """{retry, extensions, knows_tls13} from the body of a ServerHello."""
    random, at = body[2:34], 34
    at += 1 + body[at] + 3                      # session id, suite, compression
    ext, end = {}, at + 2 + int.from_bytes(body[at:at + 2], "big")
    at += 2
    while at + 4 <= min(end, len(body)):
        kind, size = int.from_bytes(body[at:at + 2], "big"), int.from_bytes(body[at + 2:at + 4], "big")
        ext[kind] = body[at + 4:at + 4 + size]
        at += 4 + size
    return {"retry": random == _RETRY_RANDOM, "extensions": ext, "knows_tls13": random[24:] == _DOWNGRADE}


def _smtp_reply(sock):
    """One reply of a mail server; the code, and its text in capitals."""
    data = b""
    while len(data) < 16384:
        data += _read(sock, 1)
        if data.endswith(b"\n"):
            last = data.splitlines()[-1]
            if last[:3].isdigit() and last[3:4] != b"-":
                return int(last[:3]), data.upper()
    raise ConnectionError("endless reply")


class _SmtpRefused(ConnectionError):
    pass


def _start_tls(sock):
    """Bring a mail connection to the point where TLS begins; False when the
    server does not offer that. No message is started."""
    try:
        code = _smtp_reply(sock)[0]
    except OSError as exc:
        raise TimeoutError(NO_GREETING) from exc
    if code != 220:
        raise _SmtpRefused(code)
    sock.sendall(b"EHLO [127.0.0.1]\r\n")
    code, text = _smtp_reply(sock)
    if code != 250:
        raise _SmtpRefused(code)
    if b"STARTTLS" not in text:
        return False
    sock.sendall(b"STARTTLS\r\n")
    code = _smtp_reply(sock)[0]
    if code != 220:
        raise _SmtpRefused(code)
    return True


def ask(domain, port, groups, tls13=True, timeout=6, starttls=False, suites12=_SUITES_12, curve=False):
    """The first thing the server says: ("hello", {...}), ("alert", number), or
    ("none", reason) when it said nothing that can be read. With `curve` it reads
    on to the key the server sends in TLS 1.2: ("curve", number)."""
    try:
        connection = socket.create_connection((domain, port), timeout=timeout)
    except (OSError, UnicodeError):
        return "none", NO_CONNECTION
    try:
        with connection as sock:
            if starttls:
                # Mail servers may let a stranger wait before they greet.
                sock.settimeout(max(timeout, 20))
                if not _start_tls(sock):
                    return "none", NO_STARTTLS
            sock.settimeout(timeout)
            sock.sendall(client_hello(domain, groups, tls13, suites12))
            message = b""
            for _ in range(24 if curve else 8):
                head = _read(sock, 5)
                payload = _read(sock, int.from_bytes(head[3:5], "big"))
                if head[0] == 0x15 and len(payload) >= 2:
                    if payload[0] == 1:         # a warning, such as unrecognized_name
                        continue
                    return "alert", payload[1]
                if head[0] != 0x16:
                    return "none", "not a TLS answer"
                message += payload
                while curve and len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
                    size = 4 + int.from_bytes(message[1:4], "big")
                    if message[0] == 12:        # ServerKeyExchange: named_curve, number
                        if message[4] != 3:
                            return "none", "no named curve"
                        return "curve", int.from_bytes(message[5:7], "big")
                    message = message[size:]
                if curve:
                    continue
                if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
                    if message[0] != 2:
                        return "none", "unexpected message"
                    return "hello", _parse_server_hello(message[4:4 + int.from_bytes(message[1:4], "big")])
            return "none", "no ServerHello"
    except _SmtpRefused as exc:
        return "none", f"{SMTP_REFUSED} {exc}"
    except (OSError, IndexError, UnicodeError) as exc:
        if str(exc) == NO_GREETING:
            return "none", NO_GREETING
        return "none", type(exc).__name__


def selected(answer):
    """The group a TLS 1.3 answer asks for, or None when it asks for none."""
    kind, hello = answer
    if kind != "hello" or not hello["retry"]:
        return None
    share = hello["extensions"].get(0x0033) or b""
    return int.from_bytes(share[:2], "big") if len(share) == 2 else None


def accepted_groups(domain, port=443, timeout=6):
    """Every group the server accepts in TLS 1.3, by taking away its choice
    until it refuses. `complete` is False when an attempt went unanswered:
    the groups found then stand, but a missing one proves nothing.
    """
    left, found = list(GROUPS), []
    while left:
        answer = ask(domain, port, left, timeout=timeout)
        if answer[0] == "none":                 # once more: one lost packet is not an answer
            answer = ask(domain, port, left, timeout=timeout)
        group = selected(answer)
        if group in left:
            found.append(group)
            left.remove(group)
            continue
        refused = answer[0] == "alert" and answer[1] in _REFUSED
        return found, bool(refused and found)
    return found, True


def early_data(domain, port=443, timeout=8):
    """Whether the server hands out tickets that allow 0-RTT; None if unknown."""
    try:
        client = subprocess.Popen(
            ["openssl", "s_client", "-connect", f"{domain}:{port}", "-servername", domain, "-tls1_3"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except (OSError, ValueError):
        return None
    try:
        client.stdin.write(f"HEAD / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
        client.stdin.flush()
        # The tickets come right after the handshake. Closing its input then
        # makes the client stop by itself: killed, it loses what it had read,
        # and a server that keeps the connection open was never measured.
        with contextlib.suppress(subprocess.TimeoutExpired):
            client.wait(2)
        text = client.communicate(timeout=timeout)[0]
    except (OSError, ValueError, subprocess.TimeoutExpired):
        client.kill()
        client.communicate()
        return None
    sizes = [int(n) for n in re.findall(rb"Max Early Data:\s*(\d+)", text)]
    return any(sizes) if sizes else None


def check(domain, port=443, tls13=None, tls12=None, timeout=6):
    """All of it. tls13 and tls12 are what the protocol check found, so that a
    version the server does not have is "not applicable" and not "no"."""
    result = {"tls13": {"state": "not_applicable" if tls13 is False else "unmeasured", "groups": []},
              "post_quantum": None, "early_data": None,
              "extended_master_secret": None, "secure_renegotiation": None, "heartbeat": None,
              "encrypt_then_mac": None, "truncated_hmac": None, "cbc": None, "other_curve": None}
    if tls13:
        found, complete = accepted_groups(domain, port, timeout)
        pq = [g for g in found if g in POST_QUANTUM]
        if found:
            result["tls13"] = {
                "state": "measured" if complete else "partial",
                "groups": [{"name": GROUPS[g][0], "level": GROUPS[g][1]} for g in found]}
        result["post_quantum"] = True if pq else False if complete else None
        result["early_data"] = early_data(domain, port)
    if tls12:
        listed = [g for g in GROUPS if g not in POST_QUANTUM]
        kind, hello = ask(domain, port, listed, tls13=False, timeout=timeout)
        if kind == "hello":
            result["extended_master_secret"] = 0x0017 in hello["extensions"]
            result["secure_renegotiation"] = 0xFF01 in hello["extensions"]
            result["heartbeat"] = 0x000F in hello["extensions"]
        kind, hello = ask(domain, port, listed, tls13=False, timeout=timeout, suites12=_SUITES_CBC)
        if kind == "hello":
            result["cbc"] = True
            result["encrypt_then_mac"] = 0x0016 in hello["extensions"]
            result["truncated_hmac"] = 0x0004 in hello["extensions"]
        elif kind == "alert" and hello in _REFUSED:
            result["cbc"] = False           # neither extension has a use then
        # The curve the server names itself: some servers do not read the
        # list and use secp256r1 whatever was offered.
        kind, number = ask(domain, port, _OTHER_CURVES, tls13=False, timeout=timeout,
                           suites12=_SUITES_ECDHE, curve=True)
        if kind == "curve":
            result["other_curve"] = number in _OTHER_CURVES
        elif kind == "alert" and number in _REFUSED:
            result["other_curve"] = False
    return result
