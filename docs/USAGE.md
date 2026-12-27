# Usage guide

The manual for people who use DomainLens, in Dutch, is in the app under **Help**
(`static/help/handleiding.md`). This guide is the technical reference: what each part measures,
its limits, and the API.

## Ad-hoc scan

1. Open the web UI (`http://127.0.0.1:5000` or Docker port `5050`).
2. Enter a domain (e.g. `example.com`).
3. Select checks, or leave **All Checks** enabled.
4. Click **Scan**.
5. Read the **Security overview**: one tile per check, grouped as the tabs are (Registration
   & DNS, Email security, Transport & web, Platform, External signals). A tile opens its
   details: the tab they are in, scrolled to that check's card. Its tooltip names that card.
   A mail tile reads **Not applicable** when the domain has said in DNS that it takes or sends
   no mail (a null MX, or revoked DKIM keys with `v=spf1 -all`); the tile says which.
6. Review tabs: **Advies** (fix + retest steps), DNS, E-mail, SSL/TLS, Web, Network, OSINT.

### API scan

```bash
curl -s -X POST http://127.0.0.1:5000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","checks":["dns","tls_deep","ncsc_tls","http_headers"]}'
```

Available checks: `whois`, `dns`, `dnssec`, `spf`, `dmarc`, `dkim`, `mta_sts`, `tlsrpt`, `ssl`, `tls_deep`, `ncsc_tls`, `post_quantum`, `http_headers`, `https_redirect`, `http_deep`, `ipv6`, `blacklist`, `ports`, `osint`, `hubspot_cf`, `weak_auth`, `all`.

### Printable report

After a saved scan: **Report** button or `GET /report/<scan_id>`.

---

## Advies (remediation)

The **Advies** tab lists every finding with:

- **Probleem** — what is wrong
- **Advies (oplossen)** — how to fix it
- **Hertesten** — how to verify (re-scan in DomainLens, internet.nl, dig, curl, …)
- **Wat de scan heeft gemeten** — the measured lines the finding rests on: the cipher suites by
  name with both verdicts, the header as it was (not) sent and the URL it was read from, the
  record as found or the name it was looked up under. Below it, a button opens the card in the
  tab that shows the whole measurement, and **Ruwe uitvoer van de check** shows the check's raw
  output as JSON, for when you need to drill down further.

The critical, high and medium items are listed first, at the top, as links to the item.

The other way round, every card in the tabs ends with **Advies uit deze meting**: the findings
that measurement led to, each a link to its item under Advies.

A certificate is graded **T** only for a fault of its own: expired, not yet valid, self-signed or
issued for another name. When the scanner cannot trace the chain to a CA it trusts, the TLS
check reports **could not be verified from this scanner**. That happens behind TLS inspection
or a firewall, in a container without CA certificates, or with a server that leaves out its
intermediate. The check then gives no grade and names who issued the certificate that
answered. Behind inspection, the whole SSL/TLS tab describes the inspecting device, so scan
from a network without it.

On **SSL/TLS** the accepted cipher suites are in one table under **Cipher Suites**, with
DomainLens's own strength rating and the NCSC level side by side, and the cipher order above
it. The NCSC card keeps the overall verdict; the level of each protocol is under **Protocol
Support**.

The NCSC card also shows how keys are agreed: whether the server offers **post-quantum key
exchange** (a hybrid group with ML-KEM), every group it accepts in TLS 1.3, whether 0-RTT is on,
and two extensions in TLS 1.2. The scan sends a ClientHello without a key and reads which group the
server asks for, so it needs no post-quantum support itself. "Not measured" means the server gave
no usable answer.

**Post-quantum** is also a check of its own, with a tile in the overview. It asks the site and up to
five mail servers (over STARTTLS on port 25, without sending a message), and can be run or monitored
alone. It answers yes, no or in part. There is no score: how far a migration is depends on systems a
scan cannot see. A "no" does not lower the rating.

### Web security & CSP

The **HTTP Headers** check now also analyses:

- **CSP quality** — `'unsafe-inline'` / `'unsafe-eval'`, wildcards, missing `frame-ancestors` / `base-uri` / `form-action`
- **Cookies** — missing `Secure` / `HttpOnly` / `SameSite` on session-like cookies
- **CORS** — `Access-Control-Allow-Origin: *` (especially with credentials)
- **Clickjacking** — no CSP `frame-ancestors` and no `X-Frame-Options`
- **Info disclosure** — versioned `Server` / `X-Powered-By`

When CSP is missing or weak, Advies includes **step-by-step build guidance**: start with Report-Only, baseline `default-src 'self'`, add hosts, prefer nonces/hashes, then enforce.

### JavaScript: libraries, secrets and source maps

Pick **JS Dependency & Secrets** under *Security Audit* in the scan options (a full scan includes
it). It only fetches what the page itself loads, and never runs it:

- the page's scripts, inline and linked;
- the code chunks those scripts name literally (Vite's `assets/<name>-<hash>.js`, Next.js's
  `/_next/static/chunks/…`, webpack's `<id>.<hash>.chunk.js`), up to 15 more files from the same
  site, where a modern app keeps most of its code;
- the source maps they point to (`//# sourceMappingURL=…`): a public map is reported, and the
  original source in it is searched too.

It looks for known-vulnerable libraries, missing Subresource Integrity, and keys and tokens:
cloud and AI providers (AWS, Google, Azure Storage and SAS, OpenAI, Anthropic), payment and mail
(Stripe, SendGrid, Mailchimp, Mailgun), code hosting (GitHub, GitLab, npm), chat webhooks (Slack,
Discord, Teams, Telegram), Shopify, Mapbox, private key blocks and credentials in URLs. A JWT is
decoded: a Supabase **service_role** key is *critical* (it bypasses every row-level security
policy), an **anon** key is *info* (meant for the browser, with row-level security on). A generic
`apiKey: "…"` counts only when its value looks random. Values are masked and never stored whole;
the same key in several files is one finding.

**Where to see it:** the **Security Audit** tab, card *JS Dependencies & Secrets*: what was
analysed (files, chunks, files that could not be fetched), the keys found with their severity,
masked value and file, and the public source maps. Each also appears under **Advies**, in the
categories *Exposed Secret*, *Exposed Source Map*, *Vulnerable JS Library* and *Subresource
Integrity*, with the file it was found in. In the printed report it is under *JS Dependencies &
Secrets*. When nothing could be fetched the result says so, rather than "nothing found".

---

## Third-party sources and their limits

The OSINT lookups ask services DomainLens does not run: crt.sh, the Internet Archive, abuse.ch
(ThreatFox, URLhaus), AlienVault OTX, VirusTotal and, when switched on, ip-api.com (see *IP address:
where the data comes from*). Their free tiers limit how often
they may be asked, so DomainLens keeps a budget per service, set under **Settings → Integrations →
API limits** (defaults are the free tiers: VirusTotal 4 a minute and 500 a day, ip-api.com 45 a
minute; raise them for a paid key). The VirusTotal budget is shared with the link lookups of the
mail analysis.

- A lookup waits up to *wait seconds* (20) for a free slot; when none comes, or the day's quota is
  used up, it is not made and the source says so -- *not measured*, never *0 hits*.
- A service that answers *429 Too Many Requests* is not asked again for as long as it says
  (`Retry-After`), or a minute.
- A failed lookup says what happened in words (DNS on this server, a timeout, a rate limit, an
  HTTP error). When several sources fail on DNS at once, the OSINT summary says the server's own
  DNS did not answer.
- Answers are reused for a day (see *Force fresh third-party lookups*), but a result in which a
  source failed for a passing reason -- DNS, a timeout, a rate limit -- is not kept, so the next
  scan asks again.

## DNS monitoring & scheduling

### Create a monitor (UI)

1. Open **Monitoring → Monitors** and fold open **Add monitors**.
2. Enter domain, target, record type, schedule (minutes), and checks.
3. Optionally a time of day ("at 03:00").
4. Save — without a time the first scan runs at once; with one, at that time.

### Time of day

Without a time a monitor runs one interval after its last run, so its hour drifts with every
late or manual run. With a time (**Schedule…** on the monitor, or the field when adding one)
daily and weekly scans run at that time, in the time zone of the browser that set it; shorter
intervals count from it (every 6 hours at 02:00: 02:00, 08:00, 14:00, 20:00). A weekly scan
keeps the weekday of its first run. The row shows the schedule and the next scan. Over the API:
`PATCH /api/monitors/{id}` with `{"scan_time": "03:00", "scan_tz": "Europe/Amsterdam"}`, or
`"scan_time": ""` to drop it; `POST /api/monitors` takes the same two fields.

### Planning all scans one after another

Under **Scheduler**, **Plan all scans** gives every monitor its own time from a start time, a
set number of minutes apart (by default 2): 10:00, 10:02, 10:04 ... -- monitors of one domain
next to each other, domains alphabetical -- so they do not all run at once. Each keeps its own
frequency. A monitor added later (by hand, from the portfolio, a unit, an import or a
discovered hostname) takes the first free time of the plan. **Remove the times** drops the plan
and every monitor's time.

Once planned, the button reads **Re-plan all scans**: one batch that puts every monitor, of
every unit, back in line from the start time -- closing the gaps of removed monitors and taking
in monitors added out of order or given their own time. The status under it says when that is
needed. The list next to it sets one frequency for all monitors in the same batch (hourly,
every 6 or 12 hours, daily, weekly), or keeps each monitor's own.

Over the API: `POST /api/monitors/plan` with
`{"start": "10:00", "spacing_minutes": 2, "scan_tz": "Europe/Amsterdam"}` (plus
`"schedule_minutes": 1440` for one frequency for all), and `DELETE /api/monitors/plan`;
`GET /api/monitors` says how it is planned under `plan` (`monitors`, `outside`, `in_order`,
`last`).

### Create via API

```bash
curl -s -X POST http://127.0.0.1:5000/api/monitors \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "example.com",
    "domain": "example.com",
    "target": "example.com",
    "record_type": "A",
    "schedule_minutes": 1440,
    "checks": ["all"]
  }'
```

### Removing wrong events

An event raised in error -- an outage of the scanner read as a change of the domain -- can be
removed: tick it under **Monitoring → Monitor events** and choose **Delete selected**. It leaves the
history and the counts; the report it points to stays. Each removal is kept in the audit log
(`monitor_event.delete`, with what was removed). Over the API: `POST /api/monitor-events/delete`
with `{"ids": [...]}`. Viewers cannot remove events.

A server that gives no TLS connection at all (DNS down, a timeout, the port closed) is reported
as *TLS was not measured*, not graded. Grade T is only a certificate that was seen and failed
verification, or has expired.

### Scheduler

- Background thread polls every `scheduler.poll_seconds` (default 60s).
- Due monitors run with configurable **concurrency** (default 2).
- Manual batch: **Run due** in UI or `POST /api/monitors/run-due`.
- Status: `GET /health` or `GET /api/reporting/scheduler`.

### A dangling CNAME

When the scanned name is a CNAME whose target does not exist, the resolver answers NXDOMAIN for
the whole chain. That NXDOMAIN belongs to the target, not to the name: the scan reports the
dangling record as the takeover audit does -- *Possible subdomain takeover* when the target is at
a provider where a name can be claimed again, *Dangling CNAME* otherwise -- with the target and
the registration. Mail, web and TLS checks are not run, since the name resolves to nothing. Once
the target resolves again the name is scanned as usual.

Whether a dangling CNAME can be claimed is judged from DNS, by the providers' own rules: a target
name only its owner can create (an App Service unique default hostname, a Front Door
Standard/Premium endpoint, a hashed public IP label, an S3 account regional namespace bucket, an
AWS-assigned Amplify, API Gateway or App Runner id) is a stale record, not a takeover. A classic
`<app>.azurewebsites.net` name is not claimable when the TXT record `asuid.<name>` holds the
domain verification ID, and the finding says when it is missing. The DNS lookup page asks the
same question through `GET /api/dns/dangling?name=…`.

### When DNS does not answer

A scan without DNS finds nothing, and every "nothing" would become a finding and an F. So a
scan whose first lookup gets no answer (a timeout or SERVFAIL; NXDOMAIN is a name that does not
exist, reported as such) asks again, then tells apart:

- **This server's DNS does not answer** (the container's network or its resolver): every due
  scan waits, and runs as soon as DNS answers again. The monitoring page says since when.
  Nothing is counted as a failure and no events are made.
- **Only the domain's name servers do not answer**: the scan is tried again after 15 minutes.
  After four tries one event (*No answer from the name servers of …*, medium) says so, and the
  monitor waits for its next regular run. No scan is stored, so no rating either.

A scan started by hand says why it was not run (`POST /api/scan` answers 503). The retry
interval and number of tries are `scheduler.dns_retry_minutes` (15) and
`scheduler.dns_max_retries` (4) in the configuration file.

### Zone / OVH import

Import many targets from a zone file or OVHcloud DNS API (see README).

### Rapid7 InsightVM / Nexpose

**Do not import a full ~1GB vulnerability dump.** Prefer API sync or a Critical/Severe-only export.

See **[INTEGRATIONS_RAPID7_SERVICENOW.md](INTEGRATIONS_RAPID7_SERVICENOW.md)** for Console/Cloud API setup and ServiceNow CMDB CI ↔ Vulnerable Item linking.

1. Settings → Rapid7 → `source_mode` = `console_api` or `cloud_api` (or upload a lean CSV).
2. Set API min severity to **high** (Critical + Severe).
3. **Monitoring → Monitors** → **Sync via InsightVM API**, or upload a filtered file.
4. Optional: enable ServiceNow CMDB bridge to match `cmdb_ci` and create `sn_vul_vulnerable_item`.
5. Set `DOMAINLENS_PUBLIC_URL` so each VI includes a link back to DomainLens Advies / retest (`/remediate/vuln/<id>`). Ownership stays in ServiceNow.
5. Scan a domain — matching hosts appear under **Rapid7** and in **Advies**.

```bash
# Lean API sync
curl -s -X POST http://127.0.0.1:5000/api/vuln-imports/sync \
  -H 'Content-Type: application/json' -d '{"push_cmdb":true}'

curl -s 'http://127.0.0.1:5000/api/vuln-findings?domain=example.com'
```

### Events & ServiceNow

Monitor scans create events: `baseline_created`, `scan_changed`, `scan_unchanged`, `scan_failed`,
`dns_unanswered`; with the CVE data on, a sync can add `known_cve_new` (see Known CVEs).

**Monitoring → Monitor events** lists them all, newest first, to filter on kind, severity,
monitor, unit, period and text; each kind and severity says how many events choosing it would
show with the other filters as they are. The page opens without `scan_unchanged`. The filters
are in the address. **What changed?** on a change opens the comparison of its two scans in the
row: the fields that moved, the findings that came or went, and the record the monitor watches.
A change of that record alone names its values in the event (`A record for www.example.com
changed value: 192.0.2.10 -> 192.0.2.11`, with `previous_record_values` in the details), and the
comparison (`GET /api/compare`) has it under `record` (`type`, `before`, `after`). A change
event whose counted fields and findings are all zero, without a record change, is marked
`explained: "no"`: an event of the earlier way of detecting changes. The monitors page shows the
five latest events.

`GET /api/monitor-events` takes `severity` and `type` (comma lists), `monitor_id`, `unit`,
`domain` (the monitor's zone), `q`, `from` and `to` (`YYYY-MM-DD`, UTC days), `servicenow=1`,
`limit` (at most 500) and `offset`; it answers `events`, `total`, `severities`, `types` and the
`monitors` to choose from. Each event has `unit` and `type_text`.

Configure ServiceNow env vars to auto-create incidents for high/critical events.

---

## WHOIS and registration data

**Tools &rarr; WHOIS** looks up one domain without a scan; a subdomain is looked up at
its registered domain. The data comes from RDAP (the registry's structured record, found
through IANA) with port-43 WHOIS as a fallback. For `.nl` that shows status, registrar,
reseller, DNSSEC, name servers and dates. Holder and contacts are withheld by most
registries; the page says so and links to the registry's own lookup (SIDN for `.nl`).

Some country registries offer no RDAP at all &mdash; `.be`, `.eu`, `.de`, `.at` among them. For
those, and when an RDAP server does not answer, the registry's own port-43 WHOIS is asked and read into the same overview (source
"WHOIS (port 43)"): registered or free, quarantine, registrar where the registry publishes one
(DENIC and nic.at do not), name servers, DNSSEC and the registration date. The domain
portfolio and the batch lookup use the same fallback, so domains there are measured instead
of staying "not measured". `.be`, `.de`, `.eu` and `.at` publish no expiry date; that shows
as "Not published", as for `.nl`.

**Batch lookup** on the same page takes a pasted list or a CSV/text file (every cell that
is a domain name, at most 500) and runs in the background. It is paced so no registry
blocks this server: one request per two seconds per registry, a `429` honoured for as long
as the registry asks, and no port-43 retry against a registry that is throttling. Each
domain ends as *registered*, *not registered* or *not measured* (with the reason); the
result downloads as CSV. Starting a batch needs the Analyst role and is audited.

API: `GET /api/whois?domain=`, `POST /api/whois/batch` with `{"text": "..."}`, then
`GET /api/whois/batch/{job_id}` and `/api/whois/batch/{job_id}/csv`.

The registry status is shown in words. A `.nl` domain in SIDN's quarantine (*pending
delete*) shows when it is released: at a random moment within the hour after the published
time. SIDN shows holder and contacts only on its own website, behind bot protection; this
tool links there rather than scraping it.

### Wanted domains

Domains you want rather than hold are **portfolio domains with the decision "Request or
claim"** (see Domain portfolio below): one list, with units, contacts and the import for them
too. Add them with the import (choose "Request or claim" as the decision for new domains, or a
Decision column), from Tools &rarr; WHOIS ("Add as wanted domain"), or by setting the decision
on domains already listed. The tile and filter "Wanted" show them; the old address
`/monitoring/wanted` opens the portfolio filtered on them.

A wanted domain is looked up every six hours, hourly while it is being deleted, and every
minute from just before until an hour after a `.nl` domain's published release from
quarantine. Coming free is reported once ("can be requested now"); registered again on or
after the release day is a new holder ("if that was not you, it is taken"); registered again
before it, the old holder restored it. A failed lookup never counts as free. DomainLens is not
a registrar: register the domain yourself, or use a backorder service.

The former watchlist's entries move into the portfolio once, when this version first starts,
with their last answer, note and history; a domain already in the portfolio keeps its own
decision. The old rows stay in the database, marked as moved. `GET/POST /api/watchlist`,
`DELETE /api/watchlist/{id}` and `POST /api/watchlist/{id}/check` keep working on the wanted
domains; the ids are now portfolio ids.

## Domain portfolio

**Monitoring &rarr; Domain portfolio** keeps the domains you hold, grouped per company or
department. Paste a list (`example.nl;Sales`), or upload a CSV, text or Excel (.xlsx) file.
With a header row naming the columns (`Domain`/`Domein` and `Company`/`Bedrijf`/`Group`/
`Afdeling`), only those columns are read. A subdomain or URL is added as its registered
domain (`https://shop.example.nl/x` becomes `example.nl`; common second-level suffixes such
as `co.uk` are kept), and the import lists what it converted. A domain imported again moves
to the group named for it. The unit chosen under the import is for new domains and for
domains not in a unit yet: a domain already in a unit is not moved by a line that names no
unit, and the result lists it under "Already in a unit". Each group can name the
registrar its domains belong at (matched against the registrar and the reseller, several
names separated by commas); a domain registered elsewhere is marked **to move**.

Every domain is looked up over RDAP, paced per registry like the batch lookup: daily, every
six hours in the month before it expires, hourly while it is being deleted or when the last
lookup failed. A change of phase (quarantine, deleted, no longer registered), registrar,
reseller or name servers is recorded and sent through the notification channels, as is an
expiry within 30 and within 7 days. The first lookup of a domain is its baseline, not a
change. SIDN publishes no expiry date for `.nl` (the registrar renews until the holder
cancels), so those show "Not published"; for them quarantine is the signal that matters. A
failed lookup keeps the previous answer and says so. Lookups run with the scheduler; with
the scheduler off use "Look up again now" in a domain's ⋯ menu.

### Working with the list

Each row shows the domain with its monitoring state, its registration (registrar, reseller,
expiry, and "To move" when it is at another registrar than its unit expects), its status
(the time of the last lookup is in the tooltip), its use -- two labels, ✉ Mail and 🌐 Web,
struck through when measured unused and dashed when not measured -- with the threat
intelligence switch, and its decision (a list to change right there) with its contact below it
-- one column, so the contact and the picker opened by **Link contact** stay inside the card.
On a phone each row is a card with the values under their column names. The ⋯ menu
at the end of a row moves the domain to a unit, monitors or pauses it, looks it up again or
removes it.

Tick domains (or a whole unit with the box in its header) and a bar appears above the list:
**Move to unit**, **Monitoring**, **Decision**, **Threat intel**, **Contact** and ⋯ (look up
again, remove). Each is a menu whose choice is applied at once; a notice says what was done,
with **Undo** to put every domain back as it was. Removing asks first and cannot be undone.
Domains in no unit are announced above the list, with **Assign to a unit…** to place them all
at once.

### Security monitoring from the portfolio

The shield under a domain says whether a security monitor (a scheduled full scan) runs for it:
*Monitored daily* (or weekly, every 6 hours), *Monitoring paused*, or *Not monitored*; clicking
it monitors the domain daily or pauses it. A paused monitor keeps its history and runs again
when switched on; no second monitor is made. A monitor on any host of the domain counts.

Each unit says how many of its domains -- with those of the units below it -- are monitored,
and its **Monitoring** menu monitors them all (daily, weekly or every 6 hours) or stops that.
A unit that monitors its domains also monitors every domain added or moved into it later, and
the units below it inherit that, as they inherit the expected registrar and the contact.
Domains to request or claim, or to cancel, are left out: they are not, or no longer, yours.
Stopping pauses the unit's monitors.

### Decision, threat intelligence and contact

Every domain carries a **decision**, set for selected domains in the portfolio:

| Decision | Meaning | Warnings |
|---|---|---|
| Keep and renew (default) | The domain is held until someone decides otherwise | All: expiry, quarantine, registrar and name server changes, to move |
| To decide | A domain whose future is still open | As for keep: it is still yours |
| Cancel (let it lapse) | The domain is to be cancelled at the registrar | Expiry and quarantine are the plan: recorded at low severity, no expiry warnings, nothing to move. A registrar or name server change is still high: until it lapses it is yours |
| Request or claim | Not (yet) the organisation's: to request when it is free, or to claim from its holder | Coming free is the news: "can be requested now" (high) and the filter "free now". No expiry warnings, nothing to move |

With each lookup DomainLens measures whether a registered domain is **in use**: mail
(an MX other than the null MX `0 .`, or an SPF record that lets someone send; `v=spf1 -all`
means no mail) and web (an A or AAAA record on the domain or `www.`, which a parking page has
too). A domain without DNS (not registered, quarantine, not in DNS) is measurably unused; a
DNS question that got no answer leaves the use "not measured", never "no". When not one
question gets an answer, the name servers the registry delegates the domain to are asked
directly: if none of them answers, the domain is flagged **Name servers do not answer** (a red
tile and filter, and a line under its status). It resolves nowhere, and if those name servers'
own domain lapses, someone else could take over its DNS. Going silent and answering again
are each reported once for a domain you hold. If the name servers do answer, the failure was
on our side and the use simply stays "not measured". The CSV column `dns` says `ok`,
`no_answer` or nothing (not measured). The **Threat
intel** column records whether the domain is enrolled with your threat intelligence service:
a domain in use and not enrolled is flagged ("In use, no threat intel"); one that is unused,
or being cancelled or claimed, does not need it.

A **contact** belongs with a company or business unit: give a unit its contact under
**Organisation** (when adding the unit, in "Edit, move or merge units", or later on the unit's
own page: click the unit, then **Contact**), and every unit and
domain below it has that contact unless it names its own, the way the expected registrar is
inherited. A domain gets its own contact with "Link contact" in its row ("From the unit" says
it has its unit's); choosing "The unit's contact" there removes the domain's own again.
Contacts are kept under "Contacts" on the Organisation page, one card per person showing the
units they are the contact for: link one more from the card, or unlink one with its &times;.
"+ Add contact" takes a name, e-mail and phone, or an account, and optionally the unit the
person is the contact for. A contact is entered by hand or made from an account (local or single sign-on): its name and e-mail address then
follow the account, as SCIM or each sign-in keeps it current. Wherever a contact is chosen,
"New contact…" adds one on the spot. When the account is removed the contact keeps the last
known name and says "Account removed". Deleting a contact leaves its units and domains
without one of their own.

On a unit's page (**Organisation**, click the unit) the **Contact** card shows the unit's
contact, or the one it inherits and the unit that sets it. With the Analyst role you choose a
contact there -- an existing one, an account, or "New contact…" -- and **Save contact** adds or
changes it; **Remove contact** takes the unit's own contact away (the contact itself is kept,
and the unit falls back on the one above it). Each change is in the audit log as
`portfolio.group_update`, with the contact before and after under `changes`.

Threat intelligence is switched on or off per domain with the switch in its row, or for many
at once with **Threat intel** in the selection bar.

### Domain changes

**Monitoring → Domain changes** lists every change of the portfolio's domains: what a registry
lookup found (phase, registrar, reseller, name servers, expiry, DNS answers) and what someone
changed by hand or with an import (decision, threat intelligence, contact, unit, added, removed),
each with its value before and after, its severity, where it came from (`registry`, `edit`,
`import`) and, for a change by hand or an import, the account. Filter on kind, source, unit,
period and text (matched against the domain, the sentence, before, after and the account);
a domain or unit in the list filters on it. Changes by hand and by import are recorded from
0.1.18; registry rows from before have their before and after read back from their sentence.

API: `GET /api/portfolio/changes` with `kind`, `source`, `severity` (comma lists), `unit`, `q`,
`from`, `to`, `limit` (at most 500) and `offset`; it answers `events`, `total`, and per `kinds`
and `sources` how many match the other filters. `GET /api/portfolio/changes.csv` takes the same
filters and has the columns `at`, `domain`, `unit`, `kind`, `severity`, `before`, `after`,
`source`, `actor`, `detail`.

The import reads these columns too when a header row names them: **Decision**/`Besluit`
(keep, to decide, cancel, request or claim, in English or Dutch, e.g. `Opzeggen`, `Behouden`),
**Contact**/`Contactpersoon`/`Owner`/`Eigenaar` (a name, an address, or `Name <address>`),
**E-mail**, and **Threat intel** (`yes`/`no`, `ja`/`nee`). A contact is found by its address,
then by its name; an address of an account makes a contact of that account; otherwise a
contact is added. An empty cell, or a column the file does not have, changes nothing, and a
value that is not understood is listed in the result and left as it was.

The CSV export has the columns `decision`, `threat_intel`, `mail`, `web` (`yes`, `no`, or
empty for not measured), `contact`, `contact_email` and `contact_from` (`domain` or `unit`).

**Updating domains with an import.** A domain that is already in the portfolio is updated
from the file: export the CSV, change a `decision`, set `threat_intel` to `yes`, move a domain
with its `unit`, and import the file again. The export's own `threat_intel` states read back as
they were (`enrolled` is enrolled; `missing`, `not_needed` and `unmeasured` are not), and a
contact the file names that the domain already has -- its own, or its unit's -- changes
nothing, so the unit's contact is not copied onto each domain. Columns DomainLens measures
itself (`phase`, `registrar`, `expires`, `mail`, `web`, `dns` and the like) are not read. The
result then shows:

- how many domains were added, updated and unchanged;
- per updated domain, each field (unit, decision, threat intelligence, contact) and what it went
  from and to;
- every value from the file that was not used, with its column and why (a decision or yes/no
  not understood, an address that is not one);
- domains on more than one line (only the first line is used), and the columns not read.

The import is audited as `portfolio.import` with the counts and the list of changes.

Changing the portfolio needs the Analyst role and is audited. API: `GET /api/portfolio`,
`GET /api/portfolio/csv` (`?unit={id}` for one unit and the units under it; 404 for a unit
that does not exist), `POST /api/portfolio/import` (JSON `text`, or a multipart `file` .xlsx), `POST /api/portfolio/groups`,
`PUT/DELETE /api/portfolio/groups/{id}`, `POST /api/portfolio/domains` (`action`: `move`,
`remove`, `lifecycle` with `value` keep/review/cancel/claim, `threat_intel` with `value`
true/false, `contact` with `value` a contact id or null, or `monitor` with `value` a frequency
in minutes, or 0 to pause), `POST /api/portfolio/groups/{id}/monitoring`
(`{"schedule_minutes": 1440}`, or 0 to stop),
`POST /api/portfolio/domains/{id}/check`, `GET/POST /api/contacts` (`{name, email, phone}` or
`{user_id}`), `PUT/DELETE /api/contacts/{id}`; a unit's contact is `contact_id` on
`POST /api/organisation/units` and `PUT /api/organisation/units/{id}` (null clears it).
The import answers with `added`, `updated`, `unchanged`, `moved`, `changes`
(`{domain, field, from, to}`), `not_used` (`{domain, column, value, reason}`), `stayed`,
`repeated` and `columns` (`read`, `not_read`).

## DNS propagation check

**Tools &rarr; DNS record** asks one resolver a question; the propagation panel below it
asks several the same question and compares the answers.

The resolvers, each with where it is run from:

| Resolver | Where | Use |
|---|---|---|
| `dns4eu-unfiltered` | EU | DNS4EU (joindns4.eu) without filtering: **the default for a lookup** |
| `dns4eu-protective` | EU | DNS4EU, blocking malicious and fraudulent sites |
| `dns4eu-child` | EU | protective, plus content unsuitable for children |
| `dns4eu-noads` | EU | protective, plus advertising and tracking |
| `dns4eu-child-noads` | EU | protective, with both filters |
| `cloudflare`, `google` | US | large public networks, for propagation |
| `quad9` | CH | idem |
| `authoritative` | -- | the zone's own nameservers, past every cache |
| `system` | -- | whatever this server is configured to use |

A filtered variant answers a name it blocks with a block rather than the records, so a lookup
starts on the unfiltered one; ask a filtered one to see whether DNS4EU blocks a name.
Propagation compares `dns4eu-unfiltered`, `cloudflare`, `google`, `quad9` and `authoritative`
(and your own resolvers) unless you tick others. Court-ordered blocks apply to every DNS4EU
variant, the unfiltered one included.

Tick the resolvers to compare and press **Check propagation**. The verdict is
one of three, and they are kept apart on purpose:

| Verdict | Meaning |
|---|---|
| propagated | Every resolver that answered returned the same records |
| inconsistent | They answered and the records differ &mdash; still rolling out |
| unknown | Fewer than two answered, so nothing was compared |

A resolver that times out is listed as **unreachable**, never as
disagreeing. That is our reach failing, not evidence about the zone, and
counting it as "not propagated yet" would send someone chasing a rollout that
already finished.

Record order is normalised before comparing: round-robin resolvers rotate an
RRset deliberately, and comparing raw order would report a difference on every
second lookup of a settled record.

Each row expands into **Query detail** &mdash; the answer, authority and
additional sections with TTLs, the response flags, and which address replied.
That is what tells you *why* two resolvers disagree rather than just *that*
they do.

### Custom resolvers

To compare your own recursors, add them in **Settings &rarr; Scan &rarr;
Custom resolvers**, one per line:

```
Office = 10.0.0.1, 10.0.0.2
DMZ = 192.0.2.53
```

They then appear as checkboxes alongside the built-in ones.

Addresses are configured there rather than typed on the lookup page for a
reason: DomainLens commonly runs without authentication on a LAN, and an
endpoint that accepted a resolver address would be a way to aim UDP/53 at any
host the server can reach. Only literal IP addresses are accepted, a label
cannot shadow a built-in resolver name, and a malformed line is skipped rather
than breaking the page.

## IP address: where the data comes from

Tools → IP address, and the IP card of a scan's OSINT tab, combine these sources. Each says
where its answer came from; one that was not reached says *not measured*, never *no*.

- **Network (ASN, holder, prefix, country of registration)**: RIPEstat, the RIPE NCC's data
  service, over HTTPS (`prefix-overview` and `rir-stats-country`). When it cannot be reached,
  Team Cymru's IP-to-ASN service, asked over DNS (`origin.asn.cymru.com`). Both answer from
  routing and registry data, free and without a key. The country here is where the address
  block is registered, not where the machine stands.
- **Location (country, region, city)**: MaxMind GeoLite2, a database downloaded to this server
  and read here, so no address leaves it. It needs a free MaxMind account: set the account ID
  and a license key under **Settings → API keys** (`MAXMIND_ACCOUNT_ID`,
  `MAXMIND_LICENSE_KEY`). The scheduler fetches the database shortly after the keys are set, and every
  three days after (MaxMind updates it twice a week). Without an account, location is *not
  configured*; a database that could not be updated for more than 30 days is no longer used,
  as the GeoLite licence asks, and location becomes *not measured*. Wherever location is
  shown, the credit MaxMind asks for is shown with it.
- **Hosting and proxy flags**: only from ip-api.com, which is **off** by default -- its free
  endpoint is plain HTTP, for non-commercial use, and every address looked up is sent to it.
  Switch it on under **Settings → Integrations → IP context** if that fits; until then both
  flags read *not measured*.
- **Reputation (DNS blocklists)**: Spamcop, Barracuda, CBL, UCEPROTECT and PSBL, and Spamhaus
  with a DQS key. SORBS is gone: its zones no longer exist, so every address came back "not
  listed". Each list is first asked for its own test address (127.0.0.2, RFC 5782); a list
  that does not answer it, times out or returns an error code is *not checked* for that
  address, not counted among the clean ones. When none could be asked, the blacklist tile
  says *Not tested*.
- **Spamhaus PBL**: when ZEN answers with a PBL code only (127.0.0.10 or .11), the address is
  in an end-user range that should not send mail directly -- nearly every home and office
  connection is. That is policy, not reputation: it is shown as *end-user range (PBL)*, not as
  a listing, and a monitor raises no event for it. With an SBL or XBL code beside it, it is a
  listing. The mail analysis does flag a message sent straight from such an address (medium),
  since receivers that use Spamhaus may refuse it.

### Your own address

**My IP address** next to the look-up button fills in the address you are using and looks it
up. The answer is the address your browser connects from when that is a public address. From
a private one -- the same network as the DomainLens server, or through a reverse proxy that
does not pass the address on or is not trusted (`DOMAINLENS_TRUSTED_PROXY_HOPS`) -- the
server cannot see yours, so it shows its own public address instead and says so: that is
yours only when you share its internet connection. The server asks RIPEstat (`whats-my-ip`,
RIPE NCC, Amsterdam) over HTTPS for its address; when RIPEstat cannot be reached the answer is
*not measured*. `GET /api/myip`.

## IP threat lists

Besides the DNS blocklists, which ask their operator about every address (and of which the
Spamhaus zones answer nothing through a public resolver without a DQS key), DomainLens keeps
IP threat lists downloaded from their maintainers and searched on the server: no address
that is checked leaves it. They are used by the scan (Blacklist tab and findings), the IP
tool and the mail analysis (the sending server). Admin → Settings → IP threat lists:

- **Spamhaus DROP** (on): IPv4 and IPv6 netblocks Spamhaus advises not to route or peer with
  -- hijacked, or run by criminals -- fetched from `www.spamhaus.org/drop/drop_v4.json` and
  `drop_v6.json` every 12 hours (Spamhaus asks for at most once an hour). Free for any use,
  with credit to The Spamhaus Project, which DomainLens shows with every hit. A web server
  or a sending mail server in such a network is a high finding; a listing on any other list
  is medium, since those name addresses seen attacking lately, which a shared or cloud
  address can be for someone else's traffic.
- **DShield Recommended Block List** (off): the twenty /24 networks that scanned the most
  targets in the past three days, from `feeds.dshield.org/block.txt` (SANS Internet Storm
  Center). The ISC allows commercial use with attribution and without resale, but the file
  itself carries a CC BY-NC-SA licence; switch it on if that fits your use.
- **Other lists**: one https:// address per line, each list one IP or CIDR per line. Check
  a list's terms first.

Only public addresses are looked up: a private or reserved one is "not public", never "not
listed". Before a list has been downloaded the answer is "not checked". A download that
fails, or returns an empty list, keeps the previous list. The IP tool shows which lists are
loaded, and lets an admin refresh them at once.

## Versions: known vulnerable software

**Tools → Versions** checks whether your sites run a software version with a known, serious
vulnerability, the way a version scan (`nmap -sV` with a vulnerability script) does: each
site's home page is asked for once, like a browser, and the version the server shows --
`X-Powered-By: PHP/8.2.7`, or `PHP/…` in the Server header, redirects on its own name included
-- is compared with the release that has the fix. Nothing is sent to trigger a flaw. Choose all portfolio
domains with a website, one organisation unit (that unit and the units under it), or paste
domains; they are checked ten at a time and the table fills in as it goes, worst first.
A domain that sits in no unit is part of the whole portfolio only. A domain being cancelled,
only wanted, or known to have no website is left out.

| Result | Meaning |
|---|---|
| Vulnerable | The version shown is older than the fix for its branch, or its branch gets no fixes |
| Cannot tell from outside | The software in use with its version hidden, or a distribution build (`PHP/8.2.7-1~deb12u1`, `Apache/2.4.52 (Ubuntu)`) whose package may carry the fix |
| Has the fix | The version shown carries the fix |
| Not affected | The version shown is from a branch older than the flaw (when the rule says so) |
| None of the software seen | Nothing in the response shows any of the software the rules look for |
| No response | The site did not answer over https, http or www, or DNS gave no answer |
| No website in DNS | DNS has no address for the domain or its `www.`: there is no website to ask |
| Not checked | The domain points to an address inside a network; it is not asked |

A version a server shows is what it claims; a hidden version is not a fixed one. Check the
"cannot tell" sites on the server (`php -v`, `dpkg -l 'php*'`, `rpm -qa 'php*'`); an
agent-based scanner such as InsightVM sees the installed package. A redirect into the server's
own network is not followed.

**Details** under each row shows how the result came about: what DNS said per host, each
address asked for and whether it answered, and every redirect step with its status, Server and
X-Powered-By and whether it counts for the domain itself or for another one.

**A redirect to another domain.** Only the answers on the domain's own registered name (http to
https, `www.`, a subdomain) count as its measurement. When `example.org` redirects to
`example.net`, the row for `example.org` shows what its own server showed (often only `Apache`
on the redirect itself), and under it **Redirects to example.net** with that server's headers and
verdict, each reason marked "On example.net:". The other server's PHP is that domain's, not this
one's: it can be fixed or vulnerable while this domain's own server is neither.

**Export CSV** gives the table to the teams that patch: one row per domain and advisory, with
`measured_on` (the domain itself, or for the rows after it the other domain it redirects to:
the server to patch), `result` (`vulnerable`, `cannot_tell`, `fixed`, `not_affected`, `not_seen`, `no_response`, `no_address`,
`not_checked`), the CVEs, the version
shown, the X-Powered-By and Server headers, the reason and the address checked. The file is made
on the server, so a header written as a spreadsheet formula is defused like in the other exports.

Every scan does the same for its domain (Security audit): a vulnerable version is a finding at
the rule's severity, one that cannot be told an informational one, so monitors report it too.
The disclosed headers and version leaks are those of the domain's own server as well. When the
site redirects to another domain, the report shows that server's headers apart; a vulnerable
version there is its own finding ("example.net, where this domain redirects, shows a vulnerable
PHP version"), with the fix for whoever runs that server. A version that server hides is left
to its own scan.

Built in: **PHP2Shell** (CVE-2026-109618, CVE-2026-109619), fixed in PHP 8.5.12, 8.4.27,
8.3.36 and 8.2.35.

### Vulnerability rules (Admin)

**Admin → Vulnerability rules** adds a known vulnerable version without a new release of
DomainLens. A rule is data, not code -- it cannot send a request, run anything or carry a regular
expression:

| Field | Meaning |
|---|---|
| Id | Lower-case letters, digits and dashes; fixed once saved |
| Name, product, CVEs, severity, published, summary | What the scan and the page show |
| Token | How the software names itself before its version: `PHP` in `PHP/8.2.7`, `nginx` in `nginx/1.27.1`, `WordPress` in `WordPress 6.4.2`. Matched literally |
| Read the version from | Header names (`server`, `x-powered-by`, ...) or `meta:generator` for the page's generator tag. Cookie and authorization headers are refused |
| Also in use when | Cookie names or parts of the address that show the software without its version: the answer is then "cannot tell" |
| Releases with the fix | One per branch, `major.minor.patch`. A newer branch than any listed counts as fixed; a branch between the listed ones without its own release is "cannot tell" |
| Introduced in | Optional: the release the flaw came in with (`2.4.49`). Anything older is not affected |
| Branches older than the ones listed | No longer get fixes (vulnerable), or came before the flaw (not affected) |
| Impact, how to fix, what to check on the server | Optional texts for the scan finding |

The token is matched as a word of its own: `Apache-Coyote/1.1` (Tomcat) does not count as `Apache`.

For `meta:generator` the whole page is read, and every generator tag on it: a plugin's tag
(`WordPress Download Manager 3.3.74`) often comes before the one of the software itself. Many
WordPress and Drupal sites remove their generator tag. A rule with the token `WordPress` or
`Drupal` then still counts the software as in use when the page links its own paths on the same
site (`/wp-content/`, `/wp-includes/`; `/sites/default/files/`, `drupal.js`): the answer is
"cannot tell", not silence. A link to those paths on another site does not count.

WordPress's own core files carry its release in their address, and that is read when the
generator tag is gone: `/wp-includes/css/dist/block-library/style.min.css?ver=6.8.1` and the
emoji script `wp-emoji-release.min.js?ver=…`. Only those two: jQuery under `/wp-includes/` and
every plugin have numbers of their own. The answer then says which file the version came from.
WordPress calls its x.y.0 release `6.8`; that counts as a release, not as a version without its
patch number.

**Test** runs the rule in the form against headers pasted from a response (and, for the generator
tag, the page source) and shows what it reads, its verdict and the scan finding. Nothing is
fetched and nothing is saved.

Built-in rules cannot be changed, switched off or removed; **Use as start** copies one into a new
rule. Custom rules can be switched off and on, changed and removed, and every change is in the
audit log (`advisory_rule.create`, `.update`, `.enable`, `.disable`, `.delete`). A saved rule is
used by the next scan and the next version check. A stored rule that a later version of
DomainLens no longer accepts is listed as "Not used" with the reason and skipped; the other rules
keep working. Only administrators see this page.

**Example rules.** The page lists example rules for serious, exploited flaws whose version a web
server shows; they come with DomainLens in `advisory_examples.json`. Nothing looks for them until
an administrator adds one (**Add**, or **Add all examples**); an added example is a rule of your
own, to change or switch off.

| Example | CVE | Fixed in |
|---|---|---|
| Apache path traversal (2.4.49-2.4.50) | CVE-2021-41773, CVE-2021-42013 | Apache HTTP Server 2.4.51 |
| Apache mod_rewrite escaping | CVE-2024-38475 | Apache HTTP Server 2.4.60 |
| nginx resolver overwrite | CVE-2021-23017 | nginx 1.20.1, 1.21.0 |
| PHP-FPM underflow | CVE-2019-11043 | PHP 7.3.11, 7.2.24, 7.1.33 |

**Export and import.** **Export rules** downloads your own rules (not the built-in ones) as one
JSON file, switched-off rules included and marked so. **Import** reads such a file: every rule is
checked first, and one that cannot be used refuses the whole file with the reasons of each rule,
so a half-imported set never runs. A rule whose id exists is skipped, or replaced when **Replace
rules with the same id** is ticked. The file looks like this (`advisory_examples.json` is one):

```json
{"format": "domainlens-advisory-rules", "version": 1,
 "rules": [{"id": "nginx-resolver-2021", "name": "nginx resolver overwrite", "product": "nginx",
            "token": "nginx", "cves": ["CVE-2021-23017"], "severity": "high",
            "summary": "...", "sources": ["server"], "fixed": ["1.21.0", "1.20.1"],
            "introduced": "0.6.18", "older_branches": "unfixed", "enabled": true}]}
```

API (admin): `GET /api/admin/advisories`, `POST /api/admin/advisories` (the rule as JSON),
`PUT /api/admin/advisories/{id}`, `POST /api/admin/advisories/{id}/enabled` (`{"enabled": false}`),
`DELETE /api/admin/advisories/{id}` and `POST /api/admin/advisories/test`
(`{"rule": {...}, "headers": "Server: nginx/1.27.1", "url": "...", "body": "..."}`).
`GET /api/admin/advisories/export`, `POST /api/admin/advisories/import` (the file as the body;
`?replace=1` to replace), `GET /api/admin/advisories/examples` and
`POST /api/admin/advisories/examples` (`{"ids": ["nginx-resolver-2021"]}`). A refused rule or file
answers 400 with every reason in `problems`. Export and import are in the audit log
(`advisory_rule.export`, `advisory_rule.import`).

API: `GET /api/advisories/units` (the units to choose from, `id` and `path`),
`GET /api/advisories/sites` (the sites to check; `?unit={id}` for one unit and the units under
it, 404 for a unit that does not exist), `POST /api/advisories/check` (`{"domains": [...]}`, ten
at a time) and `POST /api/advisories/csv` (`{"results": [...]}`).

### Known CVEs (NVD, NCSC-NL)

Beside the rules, a scan can compare the version a site shows with every known CVE of seven
products a web server or CMS names itself by: PHP, nginx, the Apache HTTP Server, lighttpd,
OpenSSL, WordPress and Drupal. The data comes from the National Vulnerability Database. It is **off** until
an administrator switches it on under **Admin → Settings → CVE data (NVD, NCSC-NL)**, because it
sends requests to `nvd.nist.gov` (and `advisories.ncsc.nl`).

| Setting | Meaning |
|---|---|
| Compare the versions ... | On: once a day the CVEs of the seven products are fetched, the first time in full, after that only what changed. Never twice within two hours, as the NVD asks |
| Also read the NCSC-NL advisories | On by default once the CVE data is on: see below |
| Days the CVE data may be old | 3 by default. Older data makes the comparison "not measured" |

An NVD API key (**Admin → Settings → API keys**, `NVD_API_KEY`) is optional: without one the
sync pauses six seconds between requests and takes a few minutes; with one it is faster.

A scan gives **one finding per product**, not one per CVE: `PHP/8.1.5: 31 known CVE(s), 2
exploited`. Its severity is the worst CVSS score among the CVEs that apply; a CVE on CISA's list
of exploited vulnerabilities (KEV) makes it at least high. The evidence lists the CVEs, exploited
ones first, and the fix names the release to move to when every CVE has a fix in the branch
shown, or says to move to a branch that still gets fixes.

| Answer | When | Finding |
|---|---|---|
| Vulnerable | The version is inside the affected range of at least one CVE | Yes |
| No known CVEs | The data is current and no CVE the NVD has analysed names this version. CVEs the NVD has not analysed yet have no ranges and are not included | No |
| Cannot tell | A distribution build (`Apache/2.4.52 (Ubuntu)`), a version without its patch release (`nginx/1.25`), or a CVE that applies only together with a platform | Info, with what to check on the server |
| Cannot tell (version hidden) | The software is in use (a cookie such as `PHPSESSID`, a `.php` address, `/wp-content/` on the site's own pages) but shows no version | No: nothing to compare |
| Cannot tell (major version only) | Only the major version is shown: `Drupal 11 (https://www.drupal.org)` (Drupal 8 and later show no more), `Apache/2` | No: the release decides |
| Not measured | A version was shown, but the data is older than the setting allows or was never fetched | Info; never "no known CVEs" |

OpenSSL is read from the Server header (`Apache/2.4.62 OpenSSL/3.0.13`). Its patch letters are
releases: `1.1.1f` is older than `1.1.1w`, in the NVD's data too. Named beside a distribution build
in the same header (`Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f`) it is that distribution's package,
and a `-fips` build is one too: "cannot tell". A product added in an update is fetched at the next
turn the NVD allows; until then only that product is "not measured".

Where it shows: **Tools → Versions** lists **Known CVEs (NVD)** under **Checked for** (products,
CVEs kept, last sync, or switched off), with a table per product: CVEs kept and how many have no
versions in the NVD, how many are exploited (KEV), the newest CVE, and **No known CVE from**: per
branch the release from which none of the known CVEs applies, up to the next branch. A branch
with a CVE in a later release, or one without a fix, is left out. Each product also gets a line
under **Why**; the scan's
**Info Disclosure** card has **Known vulnerabilities**, with every rule and every product that
was seen and its answer, findings or not.

**New CVEs for monitored sites.** After every sync the versions each active monitor showed at
its last scan are compared again with the data as it now is. A CVE that now applies and did not
at the scan, or one that already applied and is now listed as exploited (KEV), becomes a **New
known CVE** event under **Monitoring → Monitor events**, and goes out through the notification
channels and ServiceNow like any other event (subject to the minimum severity set there). The
severity is the worst score among those CVEs; exploited makes it at least high. What the scan
reported is not reported again, nor is a CVE once reported. Only measured versions count: a hidden
version, a distribution build, or a product whose data is not current gives no event. A monitor
scanned before this existed is taken stock of silently at the first comparison. **Tools →
Versions** shows when the last comparison ran and how many events it made.

Switched off, the scan says nothing about CVEs: `info_disclosure.cves` is `null` (not applicable),
and the card and the Versions page say the comparison is switched off.
A CVE record that names a product without any versions is counted apart and does not make a
version vulnerable.

**NCSC-NL.** The NCSC's advisories (CSAF, public) name the CVEs they are about and the NCSC's
likelihood and damage, but give products as free text without versions to compare. So they are
not matched on. A CVE finding names the NCSC advisory about its CVEs, with likelihood and damage,
and **Admin → Vulnerability rules** lists recent NCSC advisories about the seven products: **Use as
start** fills in a rule with the advisory's CVEs and link, and the releases with the fix per branch
from the NVD data for those CVEs. Where the NVD lists none of them for the product (an advisory
about a suite that bundles it, say), or gives no fixed release, the list says so and you add them.
An "HTTP Server" counts as Apache's only under vendor Apache, so Oracle's own is not matched.
Advisories are read incrementally from `changes.csv` (the first time the last 90 days), and each
is checked against its published SHA-512.

**Admin → Vulnerability rules** shows per product how many CVEs are kept, when they were synced
and the last problem, with **Sync now** (in the audit log as `cve_feed.sync`).

API (admin): `GET /api/admin/cve-feed` (state per product, freshness, NCSC state),
`POST /api/admin/cve-feed/sync` (202; 400 when switched off, 409 while a sync runs, 429 within two
hours of the last one) and `GET /api/admin/cve-feed/candidates` (the NCSC advisories with a rule
to start from).

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Mail & web

**Tools → Mail & web** has two tabs: **Message or file** and **Links**.

### Links

Paste one or more links -- also without the message they came in: forwarded, from a chat, read
off a screenshot. Up to ten at a time; links written defanged (`hxxp://`, `example[.]com`) and
bare host names are read too. `/tools/mail#links` opens the tab.

A link is never opened. A phishing link usually carries a code per recipient, and one request
tells its sender the link was seen or spends a one-time token. It is judged by:

- **what it is**: the real destination behind an `@` (`https://bank.example@evil.example/`),
  letters that only look Latin (shown as read and in punycode), a bare IP address (also written
  as one number, `http://3232235777/`), a private address, a shortener, plain http, another
  domain's name put in front of the real one (`bank.example.login.evil.example`), a
  `javascript:` or `data:` link, an unusual port, a long or heavily encoded link;
- **whether it imitates your domains** (the portfolio), as in the mail analysis;
- **what is known about it**: the threat lists on this server, VirusTotal by hash when switched
  on, when its domain was registered (RDAP; days old is high, weeks old medium, not registered
  medium), and the blocklists and IP threat lists for the address its host points to.

The host name is looked up through DNS4EU, so the host's own name server sees a question from
DNS4EU, not from this server: a host name made unique per recipient cannot tell its owner that
you looked. Each link gets a verdict -- dangerous signs, suspicious signs, remarks only, or
nothing found, which is not proof that a link is safe. `POST /api/linkcheck` with
`{"text": "…"}`.

### Message or file

The **Message or file** tab judges one received message instead of the DNS records alone. Send a
message from the mail system you want to test to a mailbox you can read, and give DomainLens
the message as received: upload the `.eml` file (Gmail: *Show original → Download original*;
Thunderbird: `Ctrl+U`; Apple Mail: *View → Message → Raw Source*), an Outlook `.msg` file
(*File → Save As*, or drag the message to a folder), or paste the source. The file is told
apart by what it is, not by its name.

An Outlook `.msg` file keeps the headers the receiving server added (when Outlook kept them),
the body -- as HTML, plain text, or compressed RTF with the HTML inside, which is unpacked --
and the attachments. It does not keep the body as it was sent, so a DKIM signature over it
cannot be verified: DKIM is *not measured*, with the receiving system's verdict
(Authentication-Results) beside it when the message has one. A sent item or a draft has no
received headers, so the sending server and SPF cannot be judged; the page says so.

- **SPF** is evaluated for the address that handed the message to the receiving side. That
  address comes from the receiver's own `Received-SPF` header when it adds one, otherwise
  from the Received chain: the newest hop from a public address whose name belongs to
  another organisation than the receiving server. The chain is shown; if the wrong hop was
  taken, **Judge from this hop** runs it again for another address.
- **DKIM**: every signature is verified against the key in DNS, with the key length and the
  reason when it fails (a body changed after signing, a missing key).
- **DMARC**: alignment of SPF and DKIM with the From domain, against the policy of that
  domain or its organisational domain. SPF passing for a sending service's bounce domain is
  not alignment, and is named as such.
- **Sending server**: reverse DNS and whether it points back, the HELO name, TLS on arrival
  as the receiving server recorded it, and the blocklists the scan uses.
- **Content**: one From address, a display name that shows another address, Message-ID,
  Date, an HTML part without text, image-only mail, links that show one domain and lead to
  another, bare IP links, URL shorteners, plain http, programs and macro documents attached,
  and for bulk mail a one-click `List-Unsubscribe` (RFC 8058).
- **Attachments** are read for what they do when opened -- the static half of what a sandbox
  such as Joe Sandbox does. A sandbox runs the file and watches it; that would mean running
  whatever arrived by mail on the server that holds your settings and keys, so DomainLens
  reads instead, and never opens, renders or runs anything:
  - **the real type** by its first bytes, against the name: an `invoice.pdf` that is a program
    or a web page; a right-to-left mark that turns `fdp.exe` around; a double extension
    (`scan.pdf.exe`); spaces that push the extension out of view;
  - **PDF**, as pdfid counts it: links, forms that submit what is typed, JavaScript (high when
    it runs on opening) and the calls known exploits use (`util.printf`, `Collab.getIcon`,
    `media.newPlayer` …, critical), JavaScript that opens files or web addresses, obfuscation,
    a program to start, files embedded in it -- which are read in turn;
  - **Office**: macros, read from the VBA source itself, and whether they run on opening
    (`AutoOpen`, `Document_Open`, `Workbook_Open` …) and what they call (`Shell`,
    `CreateObject`, downloads, PowerShell); Excel 4.0 macro sheets; a template fetched from
    the internet when the document opens (remote template injection); DDE fields; objects
    linked from outside; files packed into the document; a password that keeps it unread;
  - **RTF**: embedded objects, the Equation Editor object of CVE-2017-11882 (critical),
    objects that update on opening, a remote template;
  - **archives** (ZIP, gzip): what they hold, read in turn; a program among it; a password
    that keeps it closed; a ZIP bomb, of which only the names are read. RAR and 7-Zip are not
    opened and say so;
  - **HTML**: a login form arriving as an attachment, HTML smuggling (a file assembled in the
    browser), a redirect, obfuscated script;
  - **programs, scripts, shortcuts and disk images**, whatever their name.

  What is found inside is read the same way, two levels deep, within ceilings (20 MB per file,
  60 MB unpacked per archive, 5 MB per PDF stream and 40 MB per PDF), so a file cannot unpack
  into more than is read. Each file shows its SHA-256 with links to look it up yourself.
- **Safely**: the files are read in a process of their own (`scan_worker.py`), started with no
  environment (no keys, no database settings), with no network, and on Linux limits of 1 GB
  memory and 30 seconds CPU, no files written and no processes started; a wall-clock limit of
  45 seconds holds everywhere. A file that makes a parser loop, balloon or crash stops that
  process only, and is reported as *not measured* with the reason -- never as clean.
- **Known malware**: each file's SHA-256 is asked of MalwareBazaar (with the abuse.ch Auth-Key,
  `get_info` only) and of VirusTotal when it is switched on for the mail analysis. Only the hash
  leaves the server, never the file: uploading an attachment to a public service publishes it.
  A hit is critical. Without either set up, the page says hashes were not looked up.
- **What leaves the server**: never the content of a file or message. Only SHA-256 hashes (of
  files, and of links when VirusTotal is on) are sent, to ask about them; a hash cannot be
  turned back into the file. The VirusTotal and MalwareBazaar links next to each file search
  by hash too. Do not upload a file with customer data to such a service yourself: an
  uploaded file can be seen and downloaded by its other users. Tests fail when the code that
  reads files gains a way to send them, or when anything but a hash is sent.
- **A file on its own** -- a PDF, an Office document, an archive, a web page -- can be chosen on
  the same page and gets the same analysis.
- What the receiving system concluded itself (its `Authentication-Results`) is shown apart,
  for comparison: a sender can write such a header too.
- **Mail flow**: the path of the message as a picture, oldest step first -- the sender with its
  DKIM signatures, relays on the sending side, the server that handed it over (SPF, reverse
  DNS, blocklists), the hand-over (TLS), the receiving server (DMARC, and what it reported
  itself) and the mailbox, with the delay between steps where the clocks allow. Green passed,
  red failed, grey could not be measured. On a phone the steps run top to bottom.
- **Links**, checked without handing them to anyone (a link often carries a reset token or a
  customer number, and a submission to a reputation service is searchable by its
  subscribers):
  - *Lookalikes* of the domains in the domain portfolio, worked out locally: the same name
    under another TLD, one typo away, written with look-alike characters (digits, Cyrillic or
    Greek letters), or with a word attached (`example-login.com`). The sender's domain and the
    reply address are compared too.
  - *Threat lists*, downloaded whole every 12 hours and searched on the server; no link
    from a message is sent anywhere. **URLhaus** (abuse.ch, malware links) is built in: with
    the abuse.ch key under API keys it is used without further setup (Admin → Settings →
    Mail analysis: links, on by default). The key goes into the download address, which is
    built at download time and never stored or shown; a failed download names the list,
    not the address. Other lists (one https:// address per line, plain text, CSV or a zip
    of either) can be added there. Check a list's terms first: the free OpenPhish community
    feed, for one, forbids use for security operations without written consent. Admins can
    refresh the lists at once from the mail analysis page.
  - *VirusTotal*, off by default: when switched on (and with the VirusTotal API key), only
    the SHA-256 of a link is asked about -- never the link, and nothing is ever submitted.
    A link VirusTotal has not seen is "not known", never "clean"; at most four lookups per
    message by default (the free API allows four a minute), answers are reused for a day.
  Each link shows its state per check: on a list, not on a list, not checked, or could not
  be checked. Links are never opened or followed.

Only headers (Outlook shows no more, under *File → Properties*) is enough for everything
except the DKIM signature, which covers the body: that is then *not measured*, never failed.
Likewise a DNS lookup that fails, or a chain without a sending address, leaves the part not
measured.

The message is analysed and not stored. Only the DKIM selectors it shows to be in use are
remembered, and the DKIM check of later scans of that domain looks them up too: they are the
keys actually in use, where the scan otherwise guesses selector names. The message HTML is
never rendered and its links are never followed. API: `POST /api/mailtest` with JSON
`{"message": "...", "ip": null}` or a multipart `file`; at most 10 MB.

## Responsible disclosure: your own security.txt and PGP key

DomainLens checks other people's `security.txt`. It can publish one of its own
too, with a contact key it generates for you.

Configure it under **Settings &rarr; Responsible disclosure**. `Contact` is the
only required field; with it set and the section enabled, the file appears at
`/.well-known/security.txt`. Both that file and the key below are reachable
without signing in, as RFC 9116 requires &mdash; a researcher who has to log in
to find out how to report a bug does not report it.

`Expires` is mandatory in RFC 9116 and is computed at request time from the
configured number of days, so the file cannot quietly go stale the way a
hand-written date does. Anything over a year is clamped to a year.

The domain check reads the key it fetches, so its fingerprint, algorithm,
identities and expiry appear straight away -- no copying into the
validator to learn the same things. That matters because "armoured"
only says the wrapper is right: an expired key passes that check and
still leaves a researcher unable to encrypt anything.

Checking any domain's published contact and key &mdash; including your own,
once you have published one &mdash; is **Tools &rarr; Responsible disclosure**.
The lookups live there too: they are tools, and the scan page no longer
carries its own copy of the DNS lookup.

**Tools &rarr; Responsible disclosure** carries four things, all of which work
on a domain that is not this one:

| Tool | What it does |
|---|---|
| Check a domain | Fetches its `security.txt` and follows `Encryption:` to the key |
| Validate a security.txt | Checks a **pasted** file against RFC 9116, before you publish it |
| Validate a PGP key | Reads a pasted armoured key: algorithm, fingerprint, identities, expiry |
| Generate a keypair | Makes a keypair and keeps **neither** half |

The validators fetch nothing and store nothing, which is what makes them
usable on a draft. A pasted key is read in a throwaway keyring with
`--import-options show-only`, so it is never imported or trusted anywhere. A
private key pasted into the validator is reported rather than refused:
someone checking "does my key work" with the wrong half needs to be told
which half they have.

The generator under Tools is for someone else's domain and keeps nothing. The
one in Settings, below, is for **this** installation and keeps the public half
so it can be published.

### Generating the key

**Settings &rarr; Responsible disclosure key &rarr; Generate keypair** creates an
OpenPGP keypair (ed25519 by default) and:

- keeps the **public** half, serving it at `/.well-known/pgp-key.asc` and
  referencing it from `security.txt` with an `Encryption:` field;
- shows you the **private** half exactly once, to download or copy.

**The private key is never stored.** It is generated in a throwaway keyring
that is deleted before the request returns, handed back in that one response,
and written to nothing &mdash; not the database, not the logs, not `/data`. It
cannot be shown again; generate a new key if you lose it.

That is a deliberate limit rather than an oversight. DomainLens commonly runs
without authentication on a LAN, and a copy of its database plus
`DOMAINLENS_SECRET_KEY` would otherwise hand someone the key that decrypts
every vulnerability report its owner ever received. Keep the private key in
your password manager or your own GnuPG keyring, and decrypt there.

Settings refuse a PGP **private** key block in any field, whichever route it
arrives by, and the key endpoint fails loudly rather than serving one.

### Passphrase on the private key

Both generators take an optional passphrase. It encrypts the private key
file, so the downloaded `.asc` is useless to anyone who cannot supply it.

It is used for that one generation and kept nowhere: not in the response
beyond a yes/no, not in settings, not in the database. Lose it and the key is
gone, because nothing here could recover it. The result says which kind of
key you got, since an unprotected private key file is usable by anyone
holding it.

### Requirements

Key generation shells out to `gpg`, which ships in the Docker image. On a
native install without GnuPG the button is disabled and says so; everything
else on the page keeps working, and you can still paste a public key you
generated elsewhere.

## Comparing two periods

**Reports &rarr; Compare** answers "what changed" for one domain between two
moments, field by field: SPF dropping from `-all` to `~all`, DMARC from
reject to none, a TLS grade slipping, a security header disappearing.

Monitoring already tells you *that* something changed. Unless the change is
one of the few it names outright, the event reads "Observed changes for
example.com" &mdash; and an SPF weakening lands exactly there, because the
record still exists and still parses. This names it instead.

Each period is represented by its **most recent** scan: "how did it look in
May" means how it was left, so a change made mid-period shows in the period
it happened. Both scans are named under the result, with their dates and ids,
so the comparison can be checked rather than taken on trust.

Two filters narrow a long result: **only what got worse**, and a single area
(SPF, DMARC, TLS, headers, and so on). They re-render what is already loaded
rather than re-running the comparison.

### From a trend line to the change behind it

The **issues** tile on Trends drills into the move rather than the standing.
A count on its own cannot tell a domain that sat at 20 issues all month from
one that went from 2 to 20, and the second is why anyone opens a rising line:

| Domain | Issues at start | Issues now | Change |
|---|---|---|---|
| spiked.example | 2 | 20 | +18 |
| steady.example | 20 | 20 | 0 |
| fixed.example | 15 | 3 | -12 |
| once.example | &mdash; | 8 | not measured |

A domain scanned once in the window is **not measured**, never `0`: one scan
has nothing to compare against, and a zero would read as "we looked and it
held steady".

Each row links to **what changed**, which opens the comparison above on
exactly those two scans and runs it &mdash; so a rising line leads to "SPF
went from -all to ~all" in two clicks.

### What counts as a change

Only fields an operator can act on. A raw diff of two scans reports something
every single time &mdash; TTLs count down, certificates lose a day of
validity, timings never repeat &mdash; and a report full of that is one
nobody opens. A certificate's expiry *date* changing is a renewal and is
reported; its days-remaining ticking down is not.

A direction is only claimed where one value is genuinely better: DMARC
policies, TLS grades and SPF qualifiers are ordered, so those moves are
labelled better or worse. Anything else is reported as changed, without a
verdict invented for it.

A check that ran in only one of the two scans is listed under **could not be
compared**, never folded into "nothing changed" &mdash; and a period with no
scan at all is refused outright, because reporting it as steady would be a
claim nobody measured.

## DANE on the mail hosts

DomainLens looked up TLSA at `_443._tcp` on the domain. That is the
deployment almost nobody has; the record that carries weight lives at
`_25._tcp` on each **mail exchanger**, which is what internet.nl scores and
what the Dutch government requires.

Each MX host is now checked separately, because partial coverage is its own
problem: a sender that reaches the one host without TLSA gets no
verification, which is the same as having none. With no explicit MX, SMTP
falls back to the domain's A/AAAA address (the RFC 5321 implicit MX), so
DomainLens checks `_25._tcp.<domain>`. Only an explicit null MX (`0 .`) is
**not applicable**, because it states that the domain receives no mail.

Mail exchangers outside the scanned domain's DNS zone (for example hosted
mail from Zoho, Microsoft or Google) are only **informational** when TLSA is
missing. The provider controls the zone where that record must be published;
the domain owner cannot add it. MX names under the scanned domain remain an
actionable finding.

## Unexpected certificates

CAA says which authorities *may* issue. It is consulted only at issuance, so
it can look perfectly correct while a certificate exists that nobody asked
for: a CA that ignored it, a record added after the fact, or a certificate
obtained through a compromised DNS account.

The scan now compares the Certificate Transparency logs (already fetched for
subdomain enumeration) against the domain's own CAA record, and reports
certificates issued in the last 30 days by an authority CAA does not permit.
Because CAA is evaluated at issuance time while DomainLens sees the current
record, this is a **medium** manual-verification finding rather than proof
that the CA issued improperly. Issuers DomainLens cannot map remain a
coverage note and are not counted as domain findings.

## Measurement status and duplicate findings

DNS absence is only reported when the resolver authoritatively measured
NXDOMAIN or NODATA. Timeouts, SERVFAIL and unavailable resolvers are
**unmeasured** and do not become missing SPF, DMARC, DKIM, CAA or TLSA
findings.

Overlapping checks are normalized before advice is shown. TLS/NCSC, CDN/CSP,
HubSpot/CSP and security-audit findings may contribute remediation context,
but the same condition is counted only once.

An issuer that cannot be mapped to a CAA identifier is reported as **not
checked**, never as a violation. The mapping is a lookup table, not a rule,
and a false alarm here is the kind that gets a check ignored. A domain with
no CAA `issue` property has made no restriction, so nothing can be
unexpected; a crt.sh outage is **unmeasured**, never a clean bill of health.

## Own infrastructure tests (open relay, open resolver)

These ask a mail server to relay and a nameserver to recurse. Against a
stranger's host that is a probe, so they are gated twice and **both** gates
must pass:

1. **Off by default.** Enabling is a settings change.
2. **An allowlist.** Only domains named under **Settings &rarr; Own
   infrastructure tests** are ever contacted. A single on/off switch would
   turn "test my infrastructure" into "test everything I happen to scan".

They are deliberately gentle: one connection, one probe, a short timeout, no
retries. The relay test disconnects **before DATA** &mdash; it never sends a
message, so a server that would have relayed is identified without anything
being relayed. The probe recipient is under `.invalid`, which RFC 2606
reserves so it can never resolve or belong to anyone.

A server that refuses to talk is not a finding: refusing is usually the
correct behaviour, and a timeout is recorded as unknown rather than clean.

## Weak authentication testing

**Legal / ethical use only** — test domains you own or have written permission to assess.

1. Enable in `config/domainlens.json`:

```json
"weak_auth": { "enabled": true }
```

2. **Verify the domain** under **Admin → Verified domains** (DNS TXT record,
   a `/.well-known/` file, or an admin attestation). Unverified domains get no
   login attempts; the check reports *not applicable*. The same applies to the
   active scan. See [ENTERPRISE.md](ENTERPRISE.md#verified-domains).
3. Customize paths and credential lists (see [CONFIGURATION.md](CONFIGURATION.md)).
4. Run check `weak_auth` (alone or with other web checks).
5. If weak credentials are found, **Advies** shows critical remediation steps.
6. After fixing passwords, re-run the scan to confirm `weak_credentials_found: false`.

---

## Organisation

**Monitoring &rarr; Organisation** arranges domains in companies and the units under them
(`Org X › Retail › Webshop`), with both kinds of monitoring per unit: security (rating of
the domains scanned in the last 90 days, open critical and high findings, monitors and their
high or critical events in the last week) and registration (domains at risk, expiring, to
move, not yet looked up). Every figure of a unit includes the units below it; scans and
monitors whose domain is in no unit are counted separately underneath.

A domain belongs to one unit, and every scan and monitor of its hostnames counts there:
`www.example.nl`, `shop.example.nl` and `example.nl` all follow the unit of `example.nl`. Put
a domain in a unit:

- in the domain portfolio, with a unit path in the import (`example.nl;Org X > Retail`, or
  `/` as separator; missing levels are created) or by moving selected domains;
- when adding a monitor (choose the unit), or later from the unit picker on the monitor;
- from a scan result ("Add to unit" under the result header).

Choosing a unit for a monitor or scan adds the registered domain to the portfolio, so it is
then also watched for quarantine and expiry. A unit may name the registrar its domains belong
at; units below inherit it unless they name their own.

**Delete** (in a unit's row, in "Edit, move or merge units", or "Delete unit…" on its page)
removes an empty unit after a confirmation. A unit that holds domains or units asks what
should happen to them: **merge** them into another unit, **move them one level up**, or
**delete the unit and everything in it** &mdash; its domains leave the portfolio and the units
below it are deleted; monitors and scans are kept and count as not in a unit. The last needs
the unit's name typed to confirm. API: `DELETE /api/organisation/units/{id}` with
`?contents=lift` (the default) or `?contents=delete`; merging is `POST .../merge`.

To move a unit with everything below it — to another company, say — choose its new place
under **Under** and save. A move onto a name that already exists at that level is refused;
use **Merge two units** instead: every domain and unit of the first goes to the second,
units of the same name on both sides are merged as well, the second keeps its expected
registrar (taking the first's only when it had none), and the first is removed. API:
`POST /api/portfolio/groups/{id}/merge` with `{"into": id}`. The Monitors page, the domain portfolio (`?group=`) and the dashboard
(`?group=`) can each be narrowed to a unit and the units below it. API: `GET /api/organisation`,
`POST /api/portfolio/assign`, `GET /api/portfolio/unit?domain=`, `POST /api/portfolio/groups`
(with `parent_id`), `PUT /api/portfolio/groups/{id}` (`name`, `parent_id`,
`expected_registrar`), and `org_unit_id` on `POST`/`PATCH /api/monitors`.

### Alerts per unit

A unit can have its own alert addresses (**Notify**, under Units and their registrar).
Alerts about its domains &mdash; registration and security &mdash; go to them by e-mail, besides
the general channels, and also to the addresses of the units above it, so a company contact
hears about its business units. Every alert names the unit, in e-mail, Slack, Teams and the
webhook payload (`unit`). Unit e-mail uses the SMTP settings and minimum severity under
Settings &rarr; Notifications; an address already on the general list is not mailed twice.

### Collapsing the tree

The Organisation table folds per unit (▸/▾) and has Expand all / Collapse all; the choice is
remembered in the browser.

### Names in the API

Units are called units everywhere now. The API takes `unit_id` (and `unit` for a path in
the import) and returns `unit` and `unit_id` per domain; the CSV column is `unit`. Units are
managed at `/api/organisation/units`. The earlier names (`group_id`, `group`,
`/api/portfolio/groups`) keep working.

### A unit's own page

Click a unit on the Organisation page for everything of that unit and the units below it:
the figures (in order, open critical and high findings, monitors, registrations at risk or
expiring), its units, its domains with both their security rating and registration status,
its monitors, the most common risks and the recent changes of both kinds. **Monitor security
of all domains** creates a security monitor (a scheduled full scan) for every domain of the
unit that has none on any of its hosts; the first scans are spread over the chosen interval
so they do not all run at once. The same action is in the domain portfolio for selected
domains (**Monitor security**), and the portfolio marks domains that are already monitored.

### Wanted domains

Domains you want rather than hold &mdash; taken, expiring or in quarantine &mdash; are portfolio
domains with the decision "Request or claim" (filter "Wanted" in the domain portfolio); the
"Add as wanted domain" button under Tools &rarr; WHOIS adds one.

### One rating

Every list uses the same rating as the dashboard, worked out from the open findings alone
(accepted risks left out), so it can be checked against them:

| Rating | Open findings |
|---|---|
| A+ | none (notes at most) |
| A | only low |
| A&minus; | one or two medium, nothing worse |
| B | three or more medium, nothing worse |
| C | one or two high, nothing critical |
| D | three or more high, nothing critical |
| F | at least one critical |

The scan result shows it beside the title, the report as its first tile (beside the TLS grade,
which only describes TLS), the scan history and the start page per scan, and the Monitors
table per host. Charts count A+, A and A&minus; together as A. Scans stored under the earlier
scale (where one medium finding made a B) are rated again the first time they are listed.

A Content-Security-Policy weakness counts for what it reaches: `'unsafe-inline'` or
`'unsafe-eval'` that applies to scripts (in `script-src`, or `default-src` without one) is high;
`'unsafe-inline'` that applies only to styles is low, as inline CSS cannot run code; and
`'unsafe-inline'` beside a nonce, hash or `'strict-dynamic'` is low, as browsers then ignore it.

### When nothing runs on its own

With the scheduler off, the monitoring and report pages say so under the menu, with the
reason: switched off in Settings (with a link to it), or disabled for the server by
`DOMAINLENS_DISABLE_SCHEDULER`.

### Language

The interface is complete in English and in Dutch (Settings &rarr; General &rarr; Language).
Everything the browser shows follows the choice, findings and advice included. Data that comes
from outside stays as it arrives (registry answers, response headers, cipher suite names),
and exports, e-mails and notifications are in English.

How it works: templates and scripts are written in English, and `static/js/translate.js`
applies a Dutch catalogue, keyed by the English text, to the page and to everything scripts
add to it later. The catalogue lives in `i18n/nl_ui/`: `*.tsv` sheets ("English<TAB>Dutch",
`{}` for a part filled in at run time, `{n}` for a number) built into `*.json` with
`python -m i18n.build_catalogue`, plus `*.json` files with sentences that carry markup.
`tests/test_dutch_ui.py` fails when a fixed text in a template has no Dutch, when a
translated sentence loses a link, or when a pattern would rewrite text that is already Dutch.
To find gaps on a page, open it in Dutch and run `DomainLensUntranslated()` in the browser
console.

## Management dashboard

**Reports &rarr; Dashboard** shows how all domains stand, for people who do not read scan
reports: how many are in order, the open critical and high findings, which baseline
controls are in place (DMARC enforcing, strict SPF, DNSSEC, TLS rated A or B, HSTS, HTTPS
redirect, no blocklist listing), the risks that affect the most domains, which domains need
attention first, what got better or worse, and, with a domain portfolio, registrations at
risk or expiring. Choose 30 days, 90 days or a year, and narrow it to one portfolio group;
the address keeps the choice, so a link opens the same view. **Print / PDF** prints it as a
light, two-column report.

Every figure opens the domains behind it, under the card that was clicked: a tile (domains
assessed, in order, open critical, open high, accepted risks), a rating, a control (each domain
with its state: in place, missing, not measured, not applicable), a risk, an area (each domain
with its findings in it). Each domain links to its latest scan in the period and shows its
rating and unit; **Copy domains** copies the names. The open list is in the address
(`drill_kind`, `drill_value`, ...). API: `GET /api/reporting/dashboard/drill` with `kind`
(`finding`, `category`, `control`, `rating`, `severity`, `domains`, `accepted`), `value` (the
finding title, area, control key, rating band or bands such as `A,B`, severity), `severity` for a
finding, `state` for a control, `days` and `unit`.

Each domain is judged on its latest scan in the period and rated on its open findings:
A+ no open findings, A only low, A- one or two medium, B three or more medium, C one or two
high, D three or more high, F any critical. This is not the stored TLS grade, which only
describes TLS. Accepted risks are not counted as open. An admin accepts one from the finding
itself: **Accept risk…** under each finding of a report or scan result opens
Admin → Accepted risks on that finding, to fill in a reason, an owner and an end date. Only a
finding of the domain's latest scan can be accepted; the link is not printed. The risk owner
is a contact: the domain's own contact, or else its unit's, is offered first and chosen;
any other contact or account can be picked, or someone new, who is then added to the
contacts. The acceptance keeps the link to the contact and the name as it was on the day. A control that could not be measured is shown apart and
counts neither as in place nor as missing. A domain not scanned in the period is left out
and listed by name. API: `GET /api/reporting/dashboard?days=90&group={id}`.

## Trends & reporting

- **Trends** page: `/trends` — scan activity and scores from `scan_metrics`, for whoever runs the scans.
  A day in a chart opens what that chart counts: for issues and for the TLS and header scores, that
  day's scans with the change against the scan of the same domain before it and **What changed?**;
  for scan volume the scans; for event severity the monitor events of the day. The ServiceNow tile
  lists the events with an incident; a domain under *Noisiest domains* filters the page on it.
- `GET /api/reporting/day?day=YYYY-MM-DD&domain=` — the scans of one (UTC) day with
  `previous_scan_id` and the previous issues and scores.
- `GET /api/reporting/overview?days=30`
- `GET /api/reporting/trends?days=30&domain=example.com`

---

## Authentication (Azure App Registration)

For Microsoft Entra ID / Azure AD:

1. Create an **App Registration** (redirect URI `https://host/auth/callback`).
2. Set `OAUTH_PROVIDER=azure`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`.
3. Users sign in via `/login` → **Continue with Microsoft Entra ID** (preferred OAuth).
4. Enable **SCIM** for directory provisioning (`SCIM_ENABLED=1`, OAuth token at `/oauth/token`).
5. Keep **local backup** accounts (`AUTH_LOCAL_ENABLED=1`) for Entra outages.
6. Optional legacy SAML: `SAML_ENABLED=1` + IdP SSO URL.

Details: [AZURE_APP_REGISTRATION.md](AZURE_APP_REGISTRATION.md), [SCIM_AND_SSO.md](SCIM_AND_SSO.md).

---

## Geo-blocked sites (NL/DE/BE)

Some CDN setups (e.g. BunnyCDN) return `403` outside Benelux. DomainLens marks HSTS / headers / redirects as **inconclusive**, not failed. TLS and NCSC checks still work. Re-verify HTTP findings from NL/DE/BE or [internet.nl](https://internet.nl/).

---

## internet.nl alignment

For Dutch HTTPS/TLS compliance:

- Run **NCSC TLS** + **TLS Scan** checks.
- Compare cipher suites and cipher order with internet.nl HTTPS results.
- DomainLens also probes **TLS 1.2 signature hashes** (NCSC §3.3.5 / RFC 9155): if the edge still accepts SHA-1 for key-exchange signatures, you get a `signature-hash-insufficient` finding — the same failure as internet.nl “Hashfuncties voor sleuteluitwisseling”. This is **not** the cipher-suite name ending in `-SHA`; it is OpenSSL `SignatureAlgorithms`.
- Use **Advies → Hertesten** links to re-test after changes.

### Reports & exports

- HTML report: `/report/<scan_id>` (print / Save as PDF)
- API exports: `/api/reports/<id>/export?format=json|markdown|csv`
- Scanner UI: **Export** menu (JSON / Markdown / CSV Advies)

### CDN hardening (Bunny / Cloudflare / OVHcloud)

When DomainLens detects BunnyCDN, Cloudflare, or OVHcloud, Advies includes edge-specific remediations:

| Finding | What to change |
|--------|----------------|
| SHA-1 signature hashes | Disable SHA-1/SHA-224 on the **CDN SSL profile** (and origin). Bunny: modern TLS preset + support ticket if SignatureAlgorithms is not exposed. Cloudflare: Minimum TLS 1.2+, modern cipher suites / support for sigalg profiles. OVH: Intermediate SSL Gateway profile or origin `SSLSignatureAlgorithms` / `ssl_conf_command SignatureAlgorithms`. Fix **both A and AAAA**. |
| Cipher order | Prefer AEAD (GCM/CCM/ChaCha) before CBC phase-out suites; enable server preference. |
| Geo-block + headers | Inject HSTS/CSP on **all** responses including CDN 403 pages (Bunny Edge Rules / Cloudflare Transform Rules / OVH gateway). |

Example (site behind BunnyCDN): TLS 1.2+1.3 work from any region, but HTTP may be geo-blocked (`cdn-requestcountrycode: US` → 403). internet.nl still fails SHA-1 on IPv4/IPv6 until the Bunny edge stops offering `ECDSA+SHA1` / `RSA+SHA1`.

---

## Configuration reference

See [CONFIGURATION.md](CONFIGURATION.md) for the full `domainlens.json` schema, env overrides, and bootstrap monitors.
