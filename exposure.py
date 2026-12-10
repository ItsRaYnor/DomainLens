"""Which domains run software a known, exploited vulnerability is about.

For some vulnerabilities nothing outside the server can tell a patched host
from an unpatched one. NemesIIS (CVE-2026-142748, pre-authentication code
execution in IIS with ASP.NET Framework) is one: the server banner reads
"Microsoft-IIS/10.0" either way, and the only published test is the exploit
itself, which runs code on the server. A scanner that tried it would attack
the hosts it is meant to protect; a rule on the version would call every
IIS host vulnerable, patched or not.

What can be seen is whether a host is within reach: whether it runs the
software the vulnerability needs. That is what this module reports, in four
states kept apart (CLAUDE.md, Reporting):

  in_scope      the response shows the software (here: ASP.NET Framework)
  possible      a sign of the platform, not of the vulnerable part itself
  not_seen      the response shows neither; a CDN in front can hide both,
                so this is not "not affected"
  not_measured  no web response was measured

Never "vulnerable" and never "safe": the patch level is not measured, and
every result says so. It is read from the newest stored scan of each domain;
nothing is sent to any host.
"""

from __future__ import annotations

from urllib.parse import urlparse

IN_SCOPE = "in_scope"
POSSIBLE = "possible"
NOT_SEEN = "not_seen"
NOT_MEASURED = "not_measured"
STATES = (IN_SCOPE, POSSIBLE, NOT_SEEN, NOT_MEASURED)

PROFILES = {
    "nemesiis": {
        "id": "nemesiis",
        "name": "NemesIIS: IIS with ASP.NET Framework",
        "cves": ["CVE-2026-142748"],
        "summary": ("Code execution without signing in, in one HTTP request, on IIS with ASP.NET "
                    "Framework in its default configuration (Windows Server 2012 to 2025). Exploited, "
                    "with public exploit code. ASP.NET Core is not affected."),
        "action": ("Install Microsoft's December 2026 .NET Framework security update and restart the "
                   "server. Whether that is done can only be checked on the server itself."),
        "advisory": "NCSC-2026-0550",
        "advisory_url": "https://advisories.ncsc.nl/2026/ncsc-2026-0550.html",
        "msrc_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
    },
}

# Extensions only ASP.NET Framework serves (Web Forms, web services, handlers).
_FRAMEWORK_EXTENSIONS = (".aspx", ".asmx", ".ashx", ".axd", ".svc")


def _headers(results):
    """Lower-cased response headers of the scan's web request, or None."""
    deep = (results or {}).get("http_deep") or {}
    merged = {}
    for source in ((results or {}).get("http_headers") or {}).get("notable_headers") or {}, \
            deep.get("all_headers") or {}:
        for key, value in source.items():
            merged[str(key).lower()] = str(value)
    server = ((results or {}).get("http_headers") or {}).get("server")
    if server and "server" not in merged:
        merged["server"] = str(server)
    measured = bool(deep.get("success")) or bool(((results or {}).get("http_headers") or {}).get("success"))
    return merged if measured else None


def nemesiis(results):
    """{"state", "evidence": [str]} for IIS with ASP.NET Framework."""
    headers = _headers(results)
    if headers is None:
        return {"state": NOT_MEASURED, "evidence": ["No web response was measured in this scan."]}
    deep = (results or {}).get("http_deep") or {}
    server = headers.get("server", "")
    lower_server = server.lower()
    cookies = headers.get("set-cookie", "").lower()
    path = urlparse(str(deep.get("final_url") or "")).path.lower()

    strong = []
    if headers.get("x-aspnet-version"):
        strong.append(f"X-AspNet-Version: {headers['x-aspnet-version']} (sent only by ASP.NET Framework)")
    if headers.get("x-aspnetmvc-version"):
        strong.append(f"X-AspNetMvc-Version: {headers['x-aspnetmvc-version']}")
    if "asp.net_sessionid=" in cookies:
        strong.append("ASP.NET_SessionId cookie (ASP.NET Framework session state)")
    if path.endswith(_FRAMEWORK_EXTENSIONS):
        strong.append(f"The site answers on {path.rsplit('/', 1)[-1]} (an ASP.NET Framework page type)")
    if (deep.get("body_fingerprint") or {}).get("aspnet_webforms"):
        strong.append("The page carries __VIEWSTATE (ASP.NET Web Forms)")

    platform = []
    if "microsoft-iis" in lower_server:
        platform.append(f"Server: {server}")
    elif "microsoft-httpapi" in lower_server:
        platform.append(f"Server: {server} (Windows HTTP.sys)")
    if "asp.net" in headers.get("x-powered-by", "").lower():
        # IIS adds this header by default, with or without ASP.NET installed.
        platform.append("X-Powered-By: ASP.NET (IIS sends it by default)")

    if strong:
        return {"state": IN_SCOPE, "evidence": strong + platform}
    if "kestrel" in lower_server:
        return {"state": NOT_SEEN, "evidence": [f"Server: {server} (ASP.NET Core, which is not affected)"]}
    if platform:
        return {"state": POSSIBLE, "evidence": platform + [
            "IIS is visible but ASP.NET Framework is not; it may be installed without showing itself."]}
    return {"state": NOT_SEEN, "evidence": [
        "Neither IIS nor ASP.NET Framework shows in the response. A CDN or proxy in front can hide both."]}


_EVALUATORS = {"nemesiis": nemesiis}


def evaluate(profile_id, scans):
    """The overview for one profile over the newest scan per domain.

    scans: [{"domain", "scan_id", "created_at", "results"}]. Returns the
    profile, the counts per state and one row per domain, most urgent first.
    """
    profile = PROFILES[profile_id]
    judge = _EVALUATORS[profile_id]
    rows = []
    for scan in scans:
        verdict = judge(scan.get("results") or {})
        rows.append({"domain": scan["domain"], "scan_id": scan.get("scan_id"),
                     "scanned_at": scan.get("created_at"), **verdict})
    rows.sort(key=lambda r: (STATES.index(r["state"]), r["domain"]))
    counts = {state: sum(1 for r in rows if r["state"] == state) for state in STATES}
    return {"profile": profile, "counts": counts, "rows": rows,
            "patch_level": "not measured: only the server itself can show it"}
