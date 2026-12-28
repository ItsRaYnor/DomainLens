"""Does this domain offer post-quantum key exchange, on its site and its mail?

A check of its own, so it can be run and monitored alone: it needs a few
connections, where the full TLS scan needs dozens.

There is no score. From outside there is one thing to measure per host, whether
it offers a hybrid group with ML-KEM, and that is a yes or a no. A number would
claim to know how far an organisation is with its migration, which depends on
its VPN, its backups and its suppliers: nothing a scan can see. For the same
reason a "no" is never a failure here; the NCSC guidelines rate the classical
key exchange Sufficient.
"""

from __future__ import annotations

import concurrent.futures

import dns.exception
import dns.resolver

import net_guard
import tls_groups

YES, NO, NO_TLS13, NO_STARTTLS, UNMEASURED = "yes", "no", "no_tls13", "no_starttls", "unmeasured"
# Measured, and not offered. Without TLS 1.3 there is no place for it.
ABSENT = (NO, NO_TLS13)
_MAX_MAIL_HOSTS = 5
_CLASSICAL = [g for g in tls_groups.GROUPS if g not in tls_groups.POST_QUANTUM]


def measure(host, port=443, starttls=False, timeout=8):
    """{"state", "group"} for one host. A "no" needs proof: the same question
    about ordinary groups has to be answered, or the server may simply not
    have understood it."""
    def ask(groups, tls13=True):
        return tls_groups.ask(host, port, groups, tls13=tls13, timeout=timeout, starttls=starttls)

    answer = ask(tls_groups.POST_QUANTUM)
    group = tls_groups.selected(answer)
    if group in tls_groups.POST_QUANTUM:
        return {"state": YES, "group": tls_groups.GROUPS[group][0]}
    if answer == ("none", tls_groups.NO_STARTTLS):
        return {"state": NO_STARTTLS, "group": None}
    if answer[0] == "none":
        reason, _, code = str(answer[1]).partition(" ")
        if reason not in (tls_groups.NO_CONNECTION, tls_groups.NO_GREETING, tls_groups.SMTP_REFUSED):
            reason, code = "no_answer", ""
        return {"state": UNMEASURED, "group": None, "reason": reason, "code": code}
    if tls_groups.selected(ask(_CLASSICAL)) in _CLASSICAL:
        return {"state": NO, "group": None}
    kind, hello = ask(_CLASSICAL, tls13=False)
    if kind == "hello" and not hello["knows_tls13"]:
        return {"state": NO_TLS13, "group": None}
    return {"state": UNMEASURED, "group": None}


def mail_hosts(domain):
    """(hosts, known): known is False when DNS gave no answer."""
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=8)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], True
    except dns.exception.DNSException:
        return [], False
    ordered = sorted(answers, key=lambda r: r.preference)
    hosts = [str(r.exchange).rstrip(".").lower() for r in ordered]
    return list(dict.fromkeys(h for h in hosts if h)), True


def _mail(host):
    if not net_guard.safe_host(host):
        return {"host": host, "state": UNMEASURED, "group": None}
    return {"host": host, **measure(host, 25, starttls=True)}


def check(domain, mail_domain=None):
    hosts, known = mail_hosts(mail_domain or domain)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        web = pool.submit(measure, domain)
        mail = list(pool.map(_mail, hosts[:_MAX_MAIL_HOSTS]))
        web = web.result()
    return {"success": True, "web": web, "mail": mail, "mail_known": known,
            "mail_not_asked": max(0, len(hosts) - _MAX_MAIL_HOSTS)}
