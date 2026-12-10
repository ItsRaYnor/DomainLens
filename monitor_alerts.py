"""Per-monitor alert settings and the security regressions a monitor names.

Two gaps in monitoring, both in what reached a person:

- A DMARC record that disappeared, a DMARC policy taken from reject back to
  none, a removed SPF record or a certificate about to expire all ended up as
  "Observed changes" with severity medium. Notifications go out from high
  upward by default, so none of these was ever sent anywhere. They are now
  events of their own, named for what happened, at the severity they carry.
- How loud a monitor is could only be set for all monitors at once. A noisy
  test domain and the main web shop got the same threshold. Each monitor now
  has its own: the general setting, a severity of its own, or off.

Only measured values on both sides count. A lookup that failed is "could not
be measured", never a record that disappeared (CLAUDE.md, Reporting).
"""

from __future__ import annotations

from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low", "info")
NOTIFY_CHOICES = ("default", *SEVERITIES, "off")
DEFAULT_CERT_DAYS = 30
CERT_DAYS_RANGE = (1, 90)

_DMARC_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}


def settings(monitor) -> dict:
    """{"notify": one of NOTIFY_CHOICES, "cert_days": int} for a monitor."""
    raw = ((monitor or {}).get("metadata") or {}).get("alerts") or {}
    notify = str(raw.get("notify") or "default").lower()
    if notify not in NOTIFY_CHOICES:
        notify = "default"
    try:
        cert_days = int(raw.get("cert_days", DEFAULT_CERT_DAYS))
    except (TypeError, ValueError):
        cert_days = DEFAULT_CERT_DAYS
    low, high = CERT_DAYS_RANGE
    return {"notify": notify, "cert_days": min(max(cert_days, low), high)}


def parse(data, current=None) -> tuple[dict | None, str | None]:
    """Validate alert settings from a request. Returns (settings, error)."""
    if not isinstance(data, dict):
        return None, "alerts must be an object"
    merged = dict(current or {"notify": "default", "cert_days": DEFAULT_CERT_DAYS})
    if "notify" in data:
        notify = str(data.get("notify") or "").lower()
        if notify not in NOTIFY_CHOICES:
            return None, "notify must be one of: " + ", ".join(NOTIFY_CHOICES)
        merged["notify"] = notify
    if "cert_days" in data:
        low, high = CERT_DAYS_RANGE
        try:
            days = int(data.get("cert_days"))
        except (TypeError, ValueError):
            return None, f"cert_days must be a whole number from {low} to {high}"
        if not low <= days <= high:
            return None, f"cert_days must be a whole number from {low} to {high}"
        merged["cert_days"] = days
    return merged, None


def notify_threshold(monitor):
    """None for the general setting, "off", or this monitor's own severity."""
    notify = settings(monitor)["notify"]
    return None if notify == "default" else notify


# ---------------------------------------------------------------------------
# Regressions
# ---------------------------------------------------------------------------

def cert_days_left(results):
    """Days until the site's certificate expires, or None when not measured.

    An expired certificate fails verification, so its dates come from the
    certificate the server presented rather than from the verified one.
    """
    cert = ((results or {}).get("tls_deep") or {}).get("certificate") or {}
    days = cert.get("days_until_expiry")
    if days is not None:
        try:
            return int(days)
        except (TypeError, ValueError):
            return None
    not_after = (cert.get("presented") or {}).get("not_after")
    if not not_after:
        return None
    try:
        moment = datetime.fromisoformat(str(not_after))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return (moment - datetime.now(timezone.utc)).days


def _measured(section):
    return isinstance(section, dict) and section.get("state", "measured") == "measured" \
        and section.get("found") is not None


def _dmarc_policy(section):
    return str((section or {}).get("policy") or "").strip().lower() or None


def regressions(monitor, results, previous_results):
    """[(severity, summary)] for what got worse since the previous scan,
    most severe first. Empty when nothing did, or nothing comparable."""
    target = (monitor or {}).get("target") or (results or {}).get("domain") or "this domain"
    previous_results = previous_results or {}
    found = []

    days, was = cert_days_left(results), cert_days_left(previous_results)
    if days is not None and was is not None:
        limit = settings(monitor)["cert_days"]
        if days < 0 <= was:
            found.append(("critical", f"The certificate of {target} has expired"))
        elif 0 <= days <= limit < was:
            found.append(("high", f"The certificate of {target} expires in {days} days"))

    dmarc, dmarc_was = results.get("dmarc"), previous_results.get("dmarc")
    if _measured(dmarc) and _measured(dmarc_was) and dmarc_was.get("found"):
        if not dmarc.get("found"):
            found.append(("high", f"The DMARC record of {target} was removed"))
        else:
            now, before = _dmarc_policy(dmarc), _dmarc_policy(dmarc_was)
            if now in _DMARC_STRENGTH and before in _DMARC_STRENGTH \
                    and _DMARC_STRENGTH[now] < _DMARC_STRENGTH[before]:
                found.append(("high", f"The DMARC policy of {target} was weakened from {before} to {now}"))

    spf, spf_was = results.get("spf"), previous_results.get("spf")
    if _measured(spf) and _measured(spf_was) and spf_was.get("found") and not spf.get("found"):
        found.append(("high", f"The SPF record of {target} was removed"))

    found.sort(key=lambda item: SEVERITIES.index(item[0]))
    return found
