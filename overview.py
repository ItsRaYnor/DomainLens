"""States for the security-overview tiles that need more than one field.

The tiles were decided in the browser from a single field each, and three of
them turned red for things that were not the scanned domain's defect:

* Weak auth showed "Fail" for a scan that never ran it: the missing result
  compared as "not false", which the tile read as a failure.
* Blacklist showed "Fail" for a shared CDN edge address -- an IP hundreds of
  other sites use, that sends none of this domain's mail -- and counted the
  one Spamhaus XBL listing twice, once through CBL and once through ZEN.
* IPv6 Mail showed "Fail" because the mail provider's MX hosts have no AAAA
  record, which the domain owner cannot change short of changing provider.

Each tile gets one of: "pass", "fail", "context" (measured and true, but not
a defect of this domain), "not_applicable" (deliberately so: MTA-STS for a
domain that takes no mail), "absent" and "partial" (measured, and not a defect:
post-quantum key exchange), "not_tested", or None when there is nothing to
show. The note says why, in words the operator can check.
"""

from __future__ import annotations

# Spamhaus ZEN answers by sub-list. CBL is published as part of the XBL, so
# a CBL hit and a ZEN answer in the XBL range are one listing, not two.
_ZEN_XBL = {"127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7"}
# The PBL lists address ranges that should not send mail directly (end-user
# and hosting ranges). It says nothing about the reputation of a web server.
_ZEN_PBL = {"127.0.0.10", "127.0.0.11"}
ZEN_PBL = _ZEN_PBL
_CBL = "cbl.abuseat.org"


def _tile(state, note=None):
    return {"state": state, "note": note}


def weak_auth(results):
    data = results.get("weak_auth")
    if not isinstance(data, dict):
        # Not part of this scan. Absent is not a failure of the domain.
        return None
    if data.get("skipped") or data.get("state") == "not_applicable":
        return _tile("not_tested", data.get("detail") or "Weak-auth did not run for this scan.")
    found = data.get("weak_credentials_found")
    if found is True:
        return _tile("fail", "Default or weak credentials were accepted.")
    if found is False:
        return _tile("pass")
    return _tile("not_tested", data.get("error") or "Weak-auth returned no result.")


def distinct_listings(blacklist):
    """Listed zones with the CBL/XBL double count folded into one."""
    listed = list(blacklist.get("listed") or [])
    codes = blacklist.get("codes") or {}
    zen = next((z for z in listed if z.startswith("zen.")), None)
    if _CBL in listed and zen and codes.get(zen) in _ZEN_XBL:
        listed.remove(_CBL)
    return listed


def _only_pbl(blacklist, listed):
    codes = blacklist.get("codes") or {}
    return bool(listed) and all(codes.get(z) in _ZEN_PBL for z in listed)


def blacklist(results):
    data = results.get("blacklist")
    if not isinstance(data, dict) or data.get("error"):
        return None
    if not data.get("is_listed"):
        if not data.get("ip"):
            return None
        # Not listed on lists that did not answer is not "not listed".
        if data.get("measured") == 0:
            return _tile("not_tested", "No blocklist could be asked for this address.")
        return _tile("pass")
    listed = distinct_listings(data)
    names = ", ".join(listed)
    # A listing without the address it was for is still a listing: it is
    # reported, never dropped for want of context.
    address = data.get("ip") or "The address"
    if _only_pbl(data, listed):
        return _tile("context", f"{address} is only on the Spamhaus PBL, a list of ranges that "
                                "should not send mail directly. It is not a reputation listing.")
    cdn = results.get("cdn") or {}
    a_records = ((results.get("dns") or {}).get("A") or [])
    if cdn.get("id") and data.get("ip") and data["ip"] in a_records:
        return _tile("context", f"{address} is a shared {cdn.get('name') or 'CDN'} edge address, "
                                f"listed on {names}. Other sites use it too; it is not this "
                                "domain's mail server, and only the CDN can have it delisted.")
    return _tile("fail", f"{address} is listed on {names}.")


def _mx_hosts(results):
    ipv6 = results.get("ipv6") or {}
    if isinstance(ipv6.get("mx_hosts"), list):
        return ipv6["mx_hosts"]
    hosts = []
    for record in (results.get("dns") or {}).get("MX") or []:
        host = str(record).split()[-1].rstrip(".").lower()
        if host:
            hosts.append(host)
    return hosts


def ipv6_mail(results):
    data = results.get("ipv6")
    if not isinstance(data, dict):
        return None
    if data.get("mail_pass"):
        return _tile("pass")
    hosts = [h for h in _mx_hosts(results) if h]
    if not hosts:
        # No MX, or a null MX: the domain receives no mail to reach over IPv6.
        return None
    apex = str(results.get("apex_domain") or results.get("domain") or "").lower().rstrip(".")
    own = [h for h in hosts if apex and (h == apex or h.endswith("." + apex))]
    if not own:
        providers = sorted({".".join(h.split(".")[-2:]) for h in hosts})
        return _tile("context", f"The MX hosts belong to {', '.join(providers)} and have no IPv6 "
                                "address. That is the mail provider's choice, not this domain's.")
    return _tile("fail", "The domain's own MX hosts have no IPv6 address.")


def _null_mx(results):
    """RFC 7505: a single `0 .` is the operator saying the domain takes no mail."""
    records = [str(r).split() for r in ((results.get("dns") or {}).get("MX") or [])]
    return len(records) == 1 and records[0][-1:] in (["."], [])


def _sends_no_mail(results):
    record = " ".join(str((results.get("spf") or {}).get("record") or "").lower().split())
    return record == "v=spf1 -all"


def _unmeasured(data):
    return data.get("state") not in (None, "measured")


def _inbound(results, key, name):
    """MTA-STS and TLS-RPT protect mail on its way in; a null MX has none."""
    data = results.get(key)
    if not isinstance(data, dict):
        return None
    if _unmeasured(data):
        return _tile("not_tested", data.get("error") or f"The {name} record could not be looked up.")
    if data.get("pass"):
        return _tile("pass")
    if _null_mx(results):
        return _tile("not_applicable", f"The domain publishes a null MX (0 .): it receives no mail, "
                                       f"so {name} has no inbound mail to protect.")
    return _tile("fail")


def mta_sts(results):
    return _inbound(results, "mta_sts", "MTA-STS")


def tlsrpt(results):
    return _inbound(results, "tlsrpt", "TLS-RPT")


def dkim(results):
    """Revoked keys on a domain that sends nothing are the intended setup."""
    data = results.get("dkim")
    if not isinstance(data, dict):
        return None
    if _unmeasured(data):
        return _tile("not_tested", data.get("error") or "The DKIM selectors could not be looked up.")
    if data.get("pass"):
        return _tile("pass")
    selectors = data.get("selectors") or []
    if not data.get("found") or not selectors:
        # Only a fixed list of selector names can be asked; the one in use
        # may be another. Nothing found is not the same as nothing signed.
        return _tile("not_tested", "No DKIM key under the selectors that were tried. A recent "
                                   "message's DKIM-Signature header names the one in use.")
    if all(s.get("revoked") for s in selectors):
        if _sends_no_mail(results):
            return _tile("not_applicable", "Every DKIM key found is revoked, and SPF says the "
                                           "domain sends no mail (v=spf1 -all): nothing is meant "
                                           "to be signed.")
        return _tile("context", "Every DKIM key found is revoked. Mail may be signed under a "
                                "selector that was not tried; a recent message's "
                                "DKIM-Signature header names the one in use.")
    return _tile("fail")


def post_quantum(results):
    """Yes, no, or in part. Never "fail": the guidelines rate the classical
    key exchange Sufficient, and a mail provider's servers are not the
    domain owner's to change."""
    data = results.get("post_quantum")
    if not isinstance(data, dict):
        return None
    absent = ("no", "no_tls13")
    web = (data.get("web") or {}).get("state")
    mail = [m.get("state") for m in data.get("mail") or []]
    places = []
    if web == "yes" or web in absent:
        places.append(("Web", "yes" if web == "yes" else "no"))
    seen = [s for s in mail if s == "yes" or s in absent]
    if seen:
        places.append(("Mail", "yes" if all(s == "yes" for s in seen) else "in part" if "yes" in seen else "no"))
    if not places:
        return _tile("not_tested", data.get("error") or "No server gave a usable answer.")
    words = {word for _place, word in places}
    unknown = (["Web"] if web == "unmeasured" else []) + (
        ["Mail"] if mail and not seen or data.get("mail_known") is False else [])
    note = " · ".join([f"{place}: {word}" for place, word in places] + [f"{place}: not measured" for place in unknown])
    if words == {"yes"}:
        # Green only for what was seen: half a measurement says which half.
        return _tile("partial", note) if unknown else _tile("pass")
    return _tile("absent" if words == {"no"} else "partial", note)


def tile_states(results):
    """The overview states the browser shows instead of deciding them itself."""
    results = results or {}
    return {
        "weak_auth": weak_auth(results),
        "blacklist": blacklist(results),
        "ipv6_mail": ipv6_mail(results),
        "dkim": dkim(results),
        "mta_sts": mta_sts(results),
        "tlsrpt": tlsrpt(results),
        "post_quantum": post_quantum(results),
    }
