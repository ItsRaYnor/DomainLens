// Lookup pages: IP address, DNS record, impersonation dossier, remediation.
// One file, because each page uses a small slice of it and a separate bundle
// per page would be three more requests for a few hundred lines.

function $(id) { return document.getElementById(id); }

// Quotes too: the result also goes inside attribute values (title="…"),
// where a " from a mail's link or file name would end the attribute.
function esc(value) {
    return String(value === null || value === undefined ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Every fetch on these pages used to end in a bare "Network error", which
// is the one thing it usually is not: a 404 from a server that has not been
// restarted since a route was added, or a 500, both arrive as a perfectly
// healthy response carrying HTML. Saying "network" sends someone to check
// their connection instead of their server.
async function requestJson(url, options) {
    let resp;
    try {
        resp = await fetch(url, options);
    } catch (e) {
        throw new Error('Could not reach the server. Is DomainLens still running?');
    }
    const body = await resp.text();
    let data = null;
    try {
        data = body ? JSON.parse(body) : null;
    } catch (e) {
        if (resp.status === 404) {
            throw new Error(`This endpoint is not available (HTTP 404). If you just `
                + `updated DomainLens, restart it: routes are registered at startup.`);
        }
        throw new Error(`The server returned HTTP ${resp.status} instead of JSON.`);
    }
    if (!resp.ok || (data && data.error)) {
        throw new Error((data && data.error) || `The server returned HTTP ${resp.status}.`);
    }
    return data;
}

function toast(message) {
    const el = $('errorToast');
    if (!el) return;
    el.textContent = message;
    el.classList.remove('hidden');
    setTimeout(() => el.classList.add('hidden'), 5000);
}

function rows(pairs) {
    // Only rows with a value: an empty cell reads as "we looked and found
    // nothing", which is a different claim from "this field does not apply".
    const body = pairs
        .filter(([, value]) => value !== null && value !== undefined && value !== '')
        .map(([label, value]) => `<tr><th>${esc(label)}</th><td>${esc(value)}</td></tr>`)
        .join('');
    return body ? `<table class="data-table"><tbody>${body}</tbody></table>` : '';
}

// The network from the registry (RIPEstat / Team Cymru), the place from
// GeoLite2 on this server, the hosting/proxy flags only from ip-api.com when
// switched on. Each says where it came from, and what was not measured says so.
function ipNetworkHtml(ctx) {
    const geo = ctx.geo || {};
    const net = ctx.network || {};
    const loc = ctx.location || {};
    const notMeasured = '<span class="muted">not measured</span>';
    const place = loc.state === 'measured'
        ? esc([geo.city, geo.region, geo.country].filter(Boolean).join(', ') || '-')
        : loc.state === 'not_configured'
            ? '<span class="muted">not configured</span> <a href="/admin/settings#api_keys">add a MaxMind account</a>'
            : loc.state === 'not_in_database' ? '<span class="muted">not in the database</span>'
            : `<span class="muted">${esc(loc.error || 'not measured')}</span>`;
    const flag = v => (v === null || v === undefined ? notMeasured : (v ? 'yes' : 'no'));
    let html = '<table class="data-table"><tbody>';
    html += `<tr><th>ASN</th><td>${geo.asn ? esc(geo.asn) : (net.state === 'measured' ? '<span class="muted">not announced</span>' : notMeasured)}</td></tr>`;
    if (geo.prefix) html += `<tr><th>Prefix</th><td class="mono">${esc(geo.prefix)}</td></tr>`;
    if (geo.registered_country) html += `<tr><th>Registered in</th><td>${esc(geo.registered_country)}</td></tr>`;
    html += `<tr><th>Location</th><td>${place}</td></tr>`;
    html += `<tr><th>Hosting/datacentre</th><td>${flag(geo.hosting)}</td></tr>`;
    html += `<tr><th>Proxy/VPN</th><td>${flag(geo.proxy)}</td></tr>`;
    html += '</tbody></table>';
    const sources = [net.source && `Network: ${net.source}`, loc.state === 'measured' && loc.source && `Location: ${loc.source}`]
        .filter(Boolean).join(' · ');
    if (sources) html += `<p class="ct-desc">${esc(sources)}</p>`;
    if (loc.state === 'measured' && loc.attribution) html += `<p class="ct-desc">${esc(loc.attribution)}</p>`;
    return html;
}

function card(title, inner, extraClass) {
    if (!inner) return '';
    return `<section class="card ${extraClass || ''}">
        <h3>${esc(title)}</h3>${inner}</section>`;
}

// ===== IP address =====

// The address the reader is using. From a private address (same network as
// the server, or a proxy that does not pass it on) the server can only say
// what its own public address is, and the note says that is what is shown.
async function ipMine() {
    const note = $('ipMineNote');
    note.classList.remove('hidden');
    note.innerHTML = 'Asking…';
    let data;
    try {
        data = await requestJson('/api/myip');
    } catch (e) {
        note.innerHTML = `<span class="status status-fail">${esc(e.message)}</span>`;
        return;
    }
    const why = data.reason === 'proxy_untrusted'
        ? 'A proxy in front of DomainLens passes your address on, but is not trusted (DOMAINLENS_TRUSTED_PROXY_HOPS is not set).'
        : `Your browser reaches DomainLens from a private address (${data.client}): it is on the same network as this server.`;
    if (data.state !== 'measured') {
        note.innerHTML = `<span class="status status-warn">${esc('Not measured: this server could not find its public address either.')}</span> `
            + `<span>${esc(why)}</span> <span class="muted">${esc(data.error || '')}</span>`;
        return;
    }
    note.innerHTML = data.seen_as === 'connection'
        ? esc(`Your public address, as this server sees your connection: ${data.ip}`)
        : `<span>${esc(why)}</span> <span>${esc(`Shown is the public address of this server (${data.ip}); it is yours only when you share its internet connection.`)}</span>`;
    $('ipInput').value = data.ip;
    ipLookup();
}

async function ipLookup() {
    const out = $('ipResult');
    const value = $('ipInput').value.trim();
    if (!value) { out.innerHTML = ''; return; }
    out.innerHTML = '<p class="history-empty">Looking up…</p>';

    let data;
    try {
        data = await requestJson('/api/ip/' + encodeURIComponent(value));
    } catch (e) {
        out.innerHTML = `<section class="card"><p class="status status-fail">${esc(e.message)}</p></section>`;
        return;
    }

    if (data.not_applicable) {
        // A correct address that no registry has an answer for is not a
        // failure, and must not be rendered as one.
        out.innerHTML = `<section class="card"><p class="status status-warn">${esc(data.not_applicable)}</p></section>`;
        return;
    }

    const rdap = data.rdap || {};
    const geo = (data.geo || {}).geo || {};
    const bl = data.blacklist || {};
    let html = '';

    // The abuse contact leads: it is the one field that decides where a
    // notice goes, and burying it in the registry table is why people give up
    // and mail the hosting company's sales address instead.
    if (data.abuse_contact) {
        html += `<section class="card highlight-card">
            <h3>Abuse contact</h3>
            <p class="abuse-address"><a href="mailto:${esc(data.abuse_contact)}">${esc(data.abuse_contact)}</a></p>
            <p class="ct-desc">Registered for ${esc(rdap.range || rdap.name || 'this range')}. This is the party that can act on the content hosted here.</p>
        </section>`;
    } else if (rdap.success) {
        html += `<section class="card"><h3>Abuse contact</h3>
            <p class="status status-warn">The registry record names no abuse address. The parent range may still have one.</p></section>`;
    }

    html += card('Registry', rows([
        ['Range', rdap.range],
        ['Network name', rdap.name],
        ['Type', rdap.type],
        ['Country', rdap.country],
        ['Handle', rdap.handle],
        ['Holder', (rdap.registrant || {}).name],
        ['Registered', (rdap.events || {}).registration],
        ['Last changed', (rdap.events || {}).lastchanged || (rdap.events || {})['last changed']],
    ]) || (rdap.error ? `<p class="status status-warn">${esc(rdap.error)}</p>` : ''));

    html += card('Network', ipNetworkHtml(data.geo || {}));

    const ptr = (data.reverse_dns || {}).names || [];
    html += card('Reverse DNS', ptr.length
        ? `<table class="data-table"><tbody>${ptr.map(n => `<tr><td class="mono">${esc(n)}</td></tr>`).join('')}</tbody></table>`
        : '<p class="ct-desc">No PTR record.</p>');

    const listed = bl.listed || [];
    // The PBL is policy, not reputation: said as such, never as a listing.
    const policy = (bl.policy || []).length
        ? `<p class="ct-desc">${esc('End-user range (Spamhaus PBL): this address should not send mail directly to other mail servers, like most home and office connections. It is not a reputation listing.')}</p>` : '';
    const notChecked = (bl.unmeasured || []).length
        ? `<p class="ct-desc">${esc(String(bl.unmeasured.length))} blocklist(s) could not be checked: ${esc(bl.unmeasured.join(', '))}</p>` : '';
    html += card('IP threat lists', ipListsHtml(bl.ip_lists));
    html += card('Reputation', (listed.length
        ? `<p class="status status-fail">Listed on ${listed.length} blocklist(s)</p>
           <table class="data-table"><tbody>${listed.map(z => `<tr><td class="mono">${esc(z)}</td></tr>`).join('')}</tbody></table>`
        : (bl.clean || []).length
            ? `<p class="status status-pass">Not listed on ${(bl.clean || []).length} checked blocklist(s)</p>`
            : (bl.policy || []).length ? ''
            : '<p class="status status-warn">Not measured: no blocklist could be asked</p>') + policy + notChecked);

    out.innerHTML = html;
}

// The IP threat lists fetched from their maintainers and searched on the
// server (ip_lists.py). "Not loaded" and "not public" are said as such:
// neither is "not listed".
function ipListsHtml(found) {
    if (!found) return '<p class="ct-desc">Not checked.</p>';
    if (found.state === 'not_public') return '<p class="ct-desc">Not a public address: not looked up.</p>';
    if (found.state === 'not_checked') return '<p class="status status-warn">No IP threat list has been downloaded yet.</p>';
    if (found.state !== 'listed') return '<p class="status status-pass">Not on the IP threat lists.</p>';
    return `<p class="status status-fail">Listed on ${found.lists.length} IP threat list(s)</p>`
        + `<table class="data-table"><tbody>${found.lists.map(l => `<tr><td>${esc(l.source)}</td>`
            + `<td>${esc(l.detail || '')}${l.credit ? `<div class="muted">${esc(l.credit)}</div>` : ''}</td></tr>`).join('')}</tbody></table>`;
}

// Which IP threat lists are in use, when each was fetched; an admin can
// fetch them now.
async function ipListsLoadStatus() {
    let data;
    try { data = await requestJson('/api/iplists'); } catch (err) { return; }
    const lists = data.lists || [];
    $('ipListsStatus').textContent = !lists.length ? 'No IP threat lists are switched on.'
        : 'IP threat lists, searched on this server: ' + lists.map(l => `${l.source} (`
            + (l.entries !== null && l.entries !== undefined ? `${l.entries} ranges` : 'not downloaded yet')
            + (l.error ? ', last download failed' : '') + ')').join(' · ') + '.';
    const btn = $('ipListsRefresh');
    if (!btn) return;
    btn.classList.toggle('hidden', !lists.length);
    if (btn.dataset.wired) return;
    btn.dataset.wired = '1';
    btn.addEventListener('click', async () => {
        btn.disabled = true;
        try {
            await requestJson('/api/iplists/refresh', { method: 'POST' });
            toast('Downloading the IP threat lists. This takes a few seconds.');
            setTimeout(ipListsLoadStatus, 8000);
        } catch (err) { toast(err.message); }
        btn.disabled = false;
    });
}

// ===== Impersonation dossier =====

let lastDossier = null;

function similarityText(sim) {
    if (!sim) return '';
    const parts = [];
    if (sim.tld_swap_only) parts.push('Same name under a different top-level domain.');
    else if (sim.edit_distance === 1) parts.push('Differs from your domain by one character.');
    else if (sim.edit_distance <= 3) parts.push(`Differs from your domain by ${sim.edit_distance} characters.`);
    if (sim.contains_protected) parts.push('Contains your domain name as part of a longer name.');
    parts.push(`Edit distance ${sim.edit_distance}, similarity ${Math.round(sim.similarity * 100)}%.`);
    return parts.join(' ');
}

async function buildDossier() {
    const out = $('impResult');
    const domain = $('impDomain').value.trim();
    const protectedDomain = $('impProtected').value.trim();
    if (!domain) { out.innerHTML = ''; return; }
    out.innerHTML = '<p class="history-empty">Collecting…</p>';

    let data;
    try {
        data = await requestJson('/api/evidence', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain, protected_domain: protectedDomain }),
        });
    } catch (e) {
        out.innerHTML = `<section class="card"><p class="status status-fail">${esc(e.message)}</p></section>`;
        return;
    }

    lastDossier = data;
    const where = data.where_to_report || {};
    const reg = where.registrar || {};
    const net = where.hosting_network || {};
    let html = '';

    // Two routes, side by side and labelled with what each can actually do.
    // A notice to the wrong one is forwarded at best.
    html += `<section class="card highlight-card">
        <h3>Where to report</h3>
        <div class="report-routes">
            <div class="route">
                <span class="route-label">Registrar</span>
                <p class="route-name">${esc(reg.name || 'unknown')}</p>
                ${reg.abuse_email
                    ? `<p class="abuse-address"><a href="mailto:${esc(reg.abuse_email)}">${esc(reg.abuse_email)}</a></p>`
                    : '<p class="status status-warn">No abuse address published</p>'}
                <p class="ct-desc">Can ${esc(reg.can || '')}</p>
            </div>
            <div class="route">
                <span class="route-label">Hosting network</span>
                <p class="route-name">${esc(net.name || 'unknown')}</p>
                ${net.abuse_email
                    ? `<p class="abuse-address"><a href="mailto:${esc(net.abuse_email)}">${esc(net.abuse_email)}</a></p>`
                    : '<p class="status status-warn">No abuse address published</p>'}
                <p class="ct-desc">Can ${esc(net.can || '')}</p>
            </div>
        </div>
    </section>`;

    if (data.similarity) {
        html += card('Similarity', `<p>${esc(similarityText(data.similarity))}</p>
            <p class="ct-desc">DomainLens measures and describes the resemblance. Whether that amounts to infringement is a question about your mark and their use of it, and stays yours to assert.</p>`);
    }

    const reg2 = data.registration || {};
    html += card('Registration', rows([
        ['Created', reg2.created],
        ['Updated', reg2.updated],
        ['Expires', reg2.expires],
        ['Registrant organisation', reg2.registrant_org],
        ['Registrant country', reg2.registrant_country],
        ['Name servers', (reg2.name_servers || []).join(', ')],
        ['Status', Array.isArray(reg2.status) ? reg2.status.join(', ') : reg2.status],
    ]));

    const addr = data.address || {};
    html += card('Address', rows([
        ['IP', addr.ip],
        ['Reverse DNS', (addr.reverse_dns || []).join(', ')],
        ['Blocklisted on', (addr.blacklisted_on || []).join(', ')],
    ]));

    if (data.body) {
        html += card('Page fingerprint', rows([
            ['SHA-256', data.body.sha256],
            ['Bytes', data.body.length],
        ]));
    }

    if ((data.gaps || []).length) {
        // Stated rather than left as blanks: a missing abuse address is the
        // one thing that stops a notice being sent at all.
        html += `<section class="card"><h3>What is missing</h3><ul class="gap-list">
            ${data.gaps.map(g => `<li>${esc(g)}</li>`).join('')}</ul></section>`;
    }

    html += `<section class="card">
        <p class="ct-desc">Observed at ${esc(data.generated_at)} by DomainLens ${esc((data.tool || {}).version || '')}.</p>
        <button type="button" class="btn-primary-lite" id="impDownload">Download as JSON</button>
    </section>`;

    out.innerHTML = html;
    const download = $('impDownload');
    if (download) download.addEventListener('click', downloadDossier);
}

function downloadDossier() {
    if (!lastDossier) return;
    const blob = new Blob([JSON.stringify(lastDossier, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `dossier-${lastDossier.subject.domain}-${lastDossier.generated_at.slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
}

// ===== DNS record (same behaviour as the panel it replaces) =====

function formatCacheAge(seconds) {
    const n = Number(seconds) || 0;
    if (n < 3600) return `${Math.max(1, Math.round(n / 60))} min`;
    const hours = n / 3600;
    return hours < 24 ? `${Math.round(hours)} h` : `${Math.round(hours / 24)} d`;
}

let dnsResolverOptions = [];
let dnsCustomResolvers = [];
let dnsPropDefault = [];
let dnsRegions = {};

// A name and a line of explanation per resolver; an own resolver goes by
// the label the admin gave it.
const DNS_RESOLVER_NAMES = {
    'dns4eu-unfiltered': ['Unfiltered', 'No filtering: the records as published'],
    'dns4eu-protective': ['Protective', 'Blocks malicious and fraudulent sites'],
    'dns4eu-child': ['Child protection', 'Protective, plus content unsuitable for children'],
    'dns4eu-noads': ['No ads', 'Protective, plus advertising and tracking'],
    'dns4eu-child-noads': ['Child protection + no ads', 'Protective, with both filters'],
    cloudflare: ['Cloudflare', ''], google: ['Google', ''], quad9: ['Quad9', ''],
    authoritative: ['Authoritative', "The zone's own nameservers, past every cache"],
    system: ['This server', 'The resolver this server is set up with'],
};

function dnsResolverName(r) {
    return (DNS_RESOLVER_NAMES[r] || [r])[0];
}

// The resolver in a list or a result: "DNS4EU · Protective", "Google (US)".
function dnsResolverText(r) {
    if (r.startsWith('dns4eu-')) return `DNS4EU · ${dnsResolverName(r)}`;
    return dnsRegions[r] ? `${dnsResolverName(r)} (${dnsRegions[r]})` : dnsResolverName(r);
}

// The resolvers by where they are run: DNS4EU, the networks outside the EU,
// the zone itself and this server, and the operator's own.
function dnsResolverGroups() {
    const all = dnsResolverOptions || [];
    const builtIn = all.filter(r => !dnsCustomResolvers.includes(r));
    return [
        { name: 'DNS4EU', region: 'EU', keys: builtIn.filter(r => r.startsWith('dns4eu-')) },
        { name: 'Outside the EU', keys: builtIn.filter(r => dnsRegions[r] && !r.startsWith('dns4eu-')) },
        { name: 'Direct', keys: builtIn.filter(r => !dnsRegions[r]).sort((a, b) => (a === 'system') - (b === 'system')) },
        { name: 'Your own', keys: dnsCustomResolvers },
    ].filter(g => g.keys.length);
}

async function initDnsLookupPage() {
    const typeEl = $('dnsLookupType');
    if (!typeEl) return;
    try {
        const data = await (await fetch('/api/dns/options')).json();
        typeEl.innerHTML = (data.types || []).map(t => `<option>${esc(t)}</option>`).join('');
        dnsResolverOptions = data.resolvers || [];
        dnsCustomResolvers = data.custom_resolvers || [];
        dnsPropDefault = data.propagation_default || [];
        dnsRegions = data.regions || {};
        $('dnsLookupResolver').innerHTML = dnsResolverGroups().map(g => `<optgroup label="${esc(g.name)}">`
            // The full name: a closed list shows the option alone, without its group.
            + g.keys.map(r => `<option value="${esc(r)}">${esc(dnsResolverText(r))}</option>`).join('')
            + '</optgroup>').join('');
        if (data.default_resolver) $('dnsLookupResolver').value = data.default_resolver;
        typeEl.value = 'TXT';
    } catch (e) { return; }
    $('dnsLookupBtn').addEventListener('click', dnsLookup);
    $('dnsLookupName').addEventListener('keydown', e => { if (e.key === 'Enter') dnsLookup(); });

    // Propagation: the same resolver list, as checkboxes. Ticked: the usual
    // set from the server, and the operator's own resolvers. Not "system",
    // whatever this container was handed, which says nothing about the public
    // internet, nor DNS4EU's filtered variants, whose block of a name would
    // read as a rollout that has not finished.
    const box = $('dnsPropResolvers');
    if (box) {
        const chip = r => {
            const [name, about] = DNS_RESOLVER_NAMES[r] || [r, ''];
            const region = dnsRegions[r] && !r.startsWith('dns4eu-') ? `<span class="prop-region">${esc(dnsRegions[r])}</span>` : '';
            return `<label class="prop-chip"${about ? ` title="${esc(about)}"` : ''}>`
                + `<input type="checkbox" value="${esc(r)}"${dnsPropDefault.includes(r) || dnsCustomResolvers.includes(r) ? ' checked' : ''}>`
                + `<span>${esc(name)}</span>${region}</label>`;
        };
        box.innerHTML = dnsResolverGroups().map(g => '<div class="prop-group">'
            + `<div class="prop-group-name"><span>${esc(g.name)}</span>${g.region ? `<span class="prop-region">${esc(g.region)}</span>` : ''}</div>`
            + `<div class="prop-chips">${g.keys.map(chip).join('')}</div></div>`).join('');
        // Say plainly whether any own resolvers are configured. Buried in a
        // sentence about port 53, the link read as a footnote and people
        // looked for an address box on this page instead.
        const hint = $('dnsPropCustomHint');
        if (hint) {
            hint.innerHTML = dnsCustomResolvers.length
                ? `Your own resolvers: <strong>${esc(dnsCustomResolvers.join(', '))}</strong>. `
                  + `<a href="/admin/settings#scan">Edit the list</a>.`
                : `<strong>Your own DNS server?</strong> Add it under `
                  + `<a href="/admin/settings#scan">Settings &rarr; Scan &rarr; Custom resolvers</a> `
                  + `as <code>Label = 1.2.3.4</code>; it then appears here.`;
        }
        const propBtn = $('dnsPropBtn');
        if (propBtn) propBtn.addEventListener('click', dnsPropagation);
    }
}

// Rendered next to every answer so you can see what came back, not just the
// values: which server replied, the flags it set, and the authority section
// that explains a delegation you did not expect.
function dnsDetailHtml(data) {
    const d = data.detail;
    if (!d) return '';
    const rows = [];
    ['answer', 'authority', 'additional'].forEach(section => {
        (d[section] || []).forEach(r => {
            // An RRSIG is a few hundred characters of base64. Left whole it
            // wraps into a cell taller than the screen and buries the records
            // the table exists to show. Marked with an ellipsis rather than
            // silently cut, and the whole value stays in the title.
            const full = String(r.value === null || r.value === undefined ? '' : r.value);
            const shown = full.length > 120 ? full.slice(0, 120) + '…' : full;
            const title = full.length > 120 ? ` title="${esc(full)}"` : '';
            rows.push(`<tr><td class="mono">${esc(section)}</td><td class="mono">${esc(r.name)}</td>`
                + `<td class="mono">${esc(r.ttl)}</td><td class="mono">${esc(r.type)}</td>`
                + `<td class="mono dns-detail-value"${title}>${esc(shown)}</td></tr>`);
        });
    });
    if (!rows.length) return '';
    const flags = (d.flags || []).join(' ');
    return `<details class="dns-detail"><summary>Query detail</summary>
        <p class="http-meta"><span>${esc(d.rcode)}${flags ? ' · flags: ' + esc(flags) : ''}`
        + `${data.answered_by ? ' · answered by ' + esc(data.answered_by) : ''}</span></p>
        <div class="dns-detail-table-wrap"><table class="data-table"><thead><tr><th>Section</th><th>Name</th><th>TTL</th><th>Type</th><th>Value</th></tr></thead>
        <tbody>${rows.join('')}</tbody></table></div></details>`;
}

async function dnsPropagation() {
    const out = $('dnsPropResult');
    const name = $('dnsLookupName').value.trim();
    if (!name) { out.innerHTML = '<p class="status status-warn">Enter a name above first.</p>'; return; }
    const chosen = Array.from($('dnsPropResolvers').querySelectorAll('input:checked')).map(c => c.value);
    if (!chosen.length) { out.innerHTML = '<p class="status status-warn">Tick at least one resolver.</p>'; return; }

    out.innerHTML = '<p class="history-empty">Asking ' + esc(chosen.length) + ' resolvers…</p>';
    let data;
    try {
        const params = new URLSearchParams({ name, type: $('dnsLookupType').value });
        chosen.forEach(r => params.append('resolver', r));
        data = await requestJson('/api/dns/propagation?' + params.toString());
    } catch (e) {
        out.innerHTML = `<p class="status status-fail">${esc(e.message)}</p>`;
        return;
    }

    // Three verdicts, three sentences. "unknown" is never dressed up as a
    // pass: too few resolvers answered to have compared anything.
    const verdicts = {
        propagated: ['status-pass', `All ${data.answered} resolvers that answered agree.`],
        inconsistent: ['status-fail', `Resolvers disagree — the change is still rolling out.`],
        unknown: ['status-warn', `Not enough resolvers answered (${data.answered}) to compare.`],
    };
    const [cls, text] = verdicts[data.verdict] || ['status-warn', 'No verdict'];
    let html = `<p class="status ${cls}">${esc(text)}</p>`;
    if ((data.unreachable || []).length) {
        html += `<p class="ct-desc">Could not be measured: ${esc(data.unreachable.map(dnsResolverText).join(', '))}.`
            + ` This is our reach, not their records.</p>`;
    }
    if (data.verdict === 'inconsistent') {
        html += '<table class="data-table"><thead><tr><th>Answer</th><th>Seen by</th></tr></thead><tbody>'
            + data.groups.map(g => `<tr><td class="mono" style="word-break:break-all">`
                + `${esc((g.records || []).join(', ') || g.rcode || '—')}</td>`
                + `<td>${esc((g.resolvers || []).map(dnsResolverText).join(', '))}</td></tr>`).join('')
            + '</tbody></table>';
    }
    html += (data.results || []).map(r => {
        const head = r.error
            ? `<span class="status status-warn">unreachable</span> ${esc(r.error)}`
            : `<span class="mono">${esc((r.records || []).join(', ') || r.rcode || '—')}</span>`
              + (r.ttl !== null && r.ttl !== undefined ? ` · TTL ${esc(r.ttl)}s` : '')
              + (r.elapsed_ms !== null && r.elapsed_ms !== undefined ? ` · ${esc(r.elapsed_ms)} ms` : '');
        return `<div class="prop-row"><strong>${esc(dnsResolverText(r.resolver))}</strong><div>${head}</div>`
            + dnsDetailHtml(r) + '</div>';
    }).join('');
    out.innerHTML = html;
}

// Follow a CNAME target and report whether it still resolves. A CNAME whose
// target is NXDOMAIN is a dangling record. Whether someone else can claim it
// is asked of the server, which judges it as the scan does: a name only its
// owner can create, or an App Service domain verification record, makes it a
// stale record; a service that hands the name to the next customer, a
// takeover.
async function dnsDanglingNotice(name, target, resolver) {
    let data;
    try {
        const params = new URLSearchParams({ name: target, type: 'A', resolver });
        const resp = await fetch('/api/dns/query?' + params.toString());
        data = await resp.json();
        if (!resp.ok || data.error) return '';
    } catch (e) { return ''; }
    if (data.rcode !== 'NXDOMAIN') return '';
    let verdict = null;
    try {
        const resp = await fetch('/api/dns/dangling?name=' + encodeURIComponent(name));
        const info = await resp.json();
        if (resp.ok && info.dangling) verdict = info.verdict;
    } catch (e) { /* judged below as unknown */ }
    const lead = `Dangling CNAME: target <code>${esc(target)}</code> returns NXDOMAIN.`;
    if (verdict && verdict.kind === 'takeover') {
        return `<p class="status status-fail">${lead} Possible subdomain takeover: ${esc(verdict.service)} lets another customer create that name again and serve this one from it.`
            + (verdict.note ? ` ${esc(verdict.note)}` : '')
            + ' Remove the record, or re-create the resource yourself.</p>';
    }
    if (verdict && verdict.registrable === false) {
        return `<p class="status status-warn">${lead} Not claimable by a third party: ${esc(verdict.provider_note)}. A stale record to clean up.</p>`;
    }
    return `<p class="status status-warn">${lead} The record is stale; whether the target can be claimed again is unknown for this provider.</p>`;
}

async function dnsLookup() {
    const out = $('dnsLookupResult');
    const name = $('dnsLookupName').value.trim();
    if (!name) { out.innerHTML = ''; return; }
    out.innerHTML = '<p class="history-empty">Looking up…</p>';
    let data;
    try {
        const params = new URLSearchParams({
            name, type: $('dnsLookupType').value, resolver: $('dnsLookupResolver').value,
        });
        data = await requestJson('/api/dns/query?' + params.toString());
    } catch (e) {
        out.innerHTML = `<p class="status status-fail">${esc(e.message)}</p>`;
        return;
    }

    let html = '';
    if (!data.records.length) {
        const detail = data.rcode === 'NXDOMAIN'
            ? `${esc(data.name)} does not exist`
            : `${esc(data.name)} exists but has no ${esc(data.type)} record`;
        html += `<p class="status status-warn">${detail} (${esc(data.rcode)})</p>`;
    } else {
        html += '<table class="data-table"><tbody>'
            + data.records.map(r => `<tr><td class="mono" style="word-break:break-all">${esc(r)}</td></tr>`).join('')
            + '</tbody></table>';
    }
    const meta = [];
    if (data.ttl !== null && data.ttl !== undefined) meta.push(`TTL ${esc(data.ttl)}s`);
    meta.push(`${esc(data.elapsed_ms)} ms`);
    if (data.resolver === 'authoritative') {
        meta.push(`authoritative for ${esc(data.authoritative_zone || '?')}`);
    } else if (data.authenticated) {
        meta.push('DNSSEC validated');
    }
    html += `<p class="http-meta"><span>${meta.join(' · ')}</span></p>`;
    html += dnsDetailHtml(data);

    // Follow a CNAME to flag a dangling target (NXDOMAIN), with the
    // claimable-vs-stale nuance for provider-assigned names.
    if (data.type === 'CNAME' && data.records.length) {
        const target = String(data.records[0]).replace(/\.$/, '');
        const notice = await dnsDanglingNotice(name, target, $('dnsLookupResolver').value);
        if (notice) html += notice;
    }
    out.innerHTML = html;
}

// ===== Remediation landing =====

async function initRemediate() {
    const btn = $('remediateBtn');
    if (!btn) return;
    const go = () => {
        const domain = $('remediateDomain').value.trim().toLowerCase();
        if (domain) window.location.href = '/remediate/domain/' + encodeURIComponent(domain);
    };
    btn.addEventListener('click', go);
    $('remediateDomain').addEventListener('keydown', e => { if (e.key === 'Enter') go(); });

    const list = $('remediateRecent');
    try {
        const data = await (await fetch('/api/history?limit=15')).json();
        const scans = data.scans || [];
        list.innerHTML = scans.length
            ? '<table class="data-table"><tbody>' + scans.map(s =>
                `<tr><td><a href="/remediate/domain/${encodeURIComponent(s.domain)}">${esc(s.domain)}</a></td>
                     <td class="nowrap">${esc(new Date(s.created_at).toLocaleDateString(DomainLensI18n.dateLocale()))}</td>
                     <td>${esc(s.grade || '')}</td></tr>`).join('') + '</tbody></table>'
            : '<p class="history-empty">No scans yet</p>';
    } catch (e) {
        list.innerHTML = '<p class="history-empty">Could not load recent scans</p>';
    }
}

// ===== PGP / security.txt lookup =====

function keyVerdict(key) {
    // The three states, each with the sentence an operator can act on.
    if (!key) return ['status-warn', 'No key information'];
    if (key.state === 'not_applicable') {
        return ['status-warn', 'No Encryption: field — optional in RFC 9116, so this is a '
                + 'choice, not a fault. Researchers have no way to encrypt a report.'];
    }
    if (key.state === 'unmeasured') {
        return ['status-warn', 'Could not be checked: ' + (key.reason || 'unknown')
                + '. That is our reach, not their records.'];
    }
    if (key.private_key_published) {
        return ['status-fail', 'The Encryption: URL serves a PGP PRIVATE key. Anyone who '
                + 'fetched it can decrypt reports sent to this address.'];
    }
    if (key.armored) return ['status-pass', 'Armoured PGP public key served.'];
    return ['status-fail', 'The URL does not serve a PGP public key: ' + (key.reason || '')];
}

async function pgpLookup() {
    const out = $('pgpLookupResult');
    const domain = ($('pgpLookupDomain').value || '').trim().toLowerCase();
    if (!domain) { out.innerHTML = ''; return; }
    out.innerHTML = '<p class="history-empty">Fetching security.txt…</p>';
    let data;
    try {
        data = await requestJson('/api/pgp/inspect?domain=' + encodeURIComponent(domain));
    } catch (e) {
        out.innerHTML = `<p class="status status-fail">${esc(e.message)}</p>`;
        return;
    }

    if (!data.found) {
        // Absent is a finding in itself, and distinct from unreachable.
        const why = data.error
            ? esc(data.error)
            : `No security.txt at ${esc(data.url || domain)}`
              + (data.status ? ` (HTTP ${esc(data.status)})` : '');
        out.innerHTML = `<p class="status status-warn">${why}</p>`
            + '<p class="ct-desc">Researchers have no documented way to report a '
            + 'vulnerability to this domain.</p>';
        return;
    }

    const [cls, text] = keyVerdict(data.key);
    let html = `<p class="status status-pass">security.txt found at ${esc(data.url)}</p>`;
    html += `<p class="status ${cls}">${esc(text)}</p>`;
    if (data.key && data.key.url) {
        html += `<p class="ct-desc">Encryption: <span class="mono" style="word-break:break-all">${esc(data.key.url)}</span></p>`;
    }
    // The key was fetched during the check, so its details are already here.
    // "Armoured" only says the wrapper is right: an expired key passes that
    // and still leaves a researcher unable to encrypt anything.
    const details = data.key && data.key.key_details;
    if (details && (details.keys || []).length) {
        html += '<table class="data-table"><thead><tr><th>Fingerprint</th><th>Algorithm</th>'
             + '<th>Created</th><th>Expires</th><th>Identities</th></tr></thead><tbody>'
            + details.keys.map(k => {
                const exp = k.expires
                    ? (k.expired ? `<span class="status status-fail">${esc(k.expires)} — expired</span>`
                                 : esc(k.expires))
                    : 'never';
                return `<tr><td class="mono" style="word-break:break-all">${esc(k.fingerprint || '?')}</td>`
                    + `<td>${esc(k.algorithm)}${k.bits ? ' / ' + esc(k.bits) : ''}</td>`
                    + `<td>${esc(k.created || '?')}</td><td>${exp}</td>`
                    + `<td>${esc((k.uids || []).join(', '))}</td></tr>`;
            }).join('') + '</tbody></table>';
        if (details.keys.some(k => k.expired)) {
            html += '<p class="status status-fail">The published key has expired. A '
                 + 'researcher following this field cannot encrypt to it.</p>';
        }
    } else if (details && details.error) {
        html += `<p class="status status-warn">The key was fetched but could not be read: `
             + `${esc(details.error)}</p>`;
    }

    const fields = data.fields || {};
    const rows = Object.keys(fields).sort().map(name => {
        const values = (fields[name] || []).map(v =>
            `<div class="mono" style="word-break:break-all">${esc(v)}</div>`).join('');
        return `<tr><td>${esc(name)}</td><td>${values}</td></tr>`;
    }).join('');
    if (rows) {
        html += '<table class="data-table"><thead><tr><th>Field</th><th>Value</th></tr></thead>'
            + `<tbody>${rows}</tbody></table>`;
    }
    if (data.raw) {
        html += '<details class="dns-detail"><summary>Raw file</summary>'
            + `<pre class="mono" style="white-space:pre-wrap;word-break:break-all">${esc(data.raw)}</pre></details>`;
    }
    out.innerHTML = html;
}

function listBlock(cls, title, items) {
    if (!items || !items.length) return '';
    return `<p class="status ${cls}">${esc(title)}</p><ul class="finding-list">`
        + items.map(i => `<li>${esc(i)}</li>`).join('') + '</ul>';
}

async function validateSecurityTxt() {
    const out = $('stxtResult');
    const body = $('stxtInput').value;
    if (!body.trim()) { out.innerHTML = '<p class="status status-warn">Paste a file first.</p>'; return; }
    let data;
    try {
        data = await requestJson('/api/pgp/validate-securitytxt', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ body }),
        });
    } catch (e) {
        out.innerHTML = `<p class="status status-fail">${esc(e.message)}</p>`;
        return;
    }
    // Errors break the file; warnings and notes do not. Kept apart so an
    // operator can tell "this is broken" from "this could say more".
    let html = data.valid
        ? '<p class="status status-pass">Valid against RFC 9116.</p>'
        : '<p class="status status-fail">Not a valid security.txt.</p>';
    html += listBlock('status-fail', 'Errors', data.errors);
    html += listBlock('status-warn', 'Warnings', data.warnings);
    html += listBlock('status-warn', 'Could say more', data.notes);
    const fields = data.fields || {};
    const rows = Object.keys(fields).sort().map(n =>
        `<tr><td>${esc(n)}</td><td class="mono" style="word-break:break-all">`
        + `${esc((fields[n] || []).join(', '))}</td></tr>`).join('');
    if (rows) {
        html += '<table class="data-table"><thead><tr><th>Field</th><th>Value</th></tr></thead>'
            + `<tbody>${rows}</tbody></table>`;
    }
    out.innerHTML = html;
}

async function validatePgpKey() {
    const out = $('pgpKeyResult');
    const key = $('pgpKeyInput').value;
    if (!key.trim()) { out.innerHTML = '<p class="status status-warn">Paste a key first.</p>'; return; }
    out.innerHTML = '<p class="history-empty">Reading the key…</p>';
    let data;
    try {
        data = await requestJson('/api/pgp/validate-key', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ key }),
        });
    } catch (e) {
        out.innerHTML = `<p class="status status-fail">${esc(e.message)}</p>`;
        return;
    }
    let html = '';
    if (data.is_private) {
        html += '<p class="status status-fail">This is a PGP <strong>private</strong> key. '
             + 'If it has been published anywhere, treat it as compromised: revoke it and '
             + 'publish only the exported public half.</p>';
    }
    html += data.valid
        ? '<p class="status status-pass">gpg read this key.</p>'
        : `<p class="status status-fail">${esc(data.error || 'gpg could not read this key')}</p>`;
    if ((data.keys || []).length) {
        html += '<table class="data-table"><thead><tr><th>Fingerprint</th><th>Algorithm</th>'
             + '<th>Created</th><th>Expires</th><th>Identities</th></tr></thead><tbody>'
            + data.keys.map(k => {
                const exp = k.expires
                    ? (k.expired ? `<span class="status status-fail">${esc(k.expires)} — expired</span>`
                                 : esc(k.expires))
                    : 'never';
                return `<tr><td class="mono" style="word-break:break-all">${esc(k.fingerprint || '?')}</td>`
                    + `<td>${esc(k.algorithm)}${k.bits ? ' / ' + esc(k.bits) : ''}</td>`
                    + `<td>${esc(k.created || '?')}</td><td>${exp}</td>`
                    + `<td>${esc((k.uids || []).join(', '))}</td></tr>`;
            }).join('')
            + '</tbody></table>';
    }
    out.innerHTML = html;
}

async function generateThrowawayKey() {
    const btn = $('genBtn');
    const out = $('genResult');
    const name = ($('genName').value || '').trim();
    const email = ($('genEmail').value || '').trim();
    const expiry = ($('genExpiry').value || '2y').trim();
    const passphrase = $('genPassphrase') ? $('genPassphrase').value : '';
    if (!name || !email) {
        out.innerHTML = '<p class="status status-warn">Enter a name and an email address.</p>';
        return;
    }
    const label = btn.textContent;
    btn.disabled = true; btn.textContent = 'Generating…';
    out.innerHTML = '<p class="history-empty">Generating a keypair…</p>';
    let data;
    try {
        data = await requestJson('/api/pgp/generate', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, email, expiry, passphrase }),
        });
    } catch (e) {
        out.innerHTML = `<p class="status status-fail">${esc(e.message)}</p>`;
        return;
    } finally {
        btn.disabled = false; btn.textContent = label;
        // Cleared once used: it protects the file that was just handed over,
        // and leaving it sitting in the form serves nothing.
        const field = $('genPassphrase');
        if (field) field.value = '';
    }

    const protection = data.protected
        ? 'The private key is passphrase-protected; you will need it to use the key.'
        : 'The private key has no passphrase: anyone holding the file can use it.';
    out.innerHTML = `<div class="login-error"><strong>Save both halves now.</strong> ${esc(data.warning)}</div>
        <p class="ct-desc">${esc(protection)}</p>
        <p class="muted mono" style="word-break:break-all">${esc(data.fingerprint)}</p>
        <div class="pgp-actions">
            <button class="btn-primary-lite" id="genDownloadPriv" type="button">Download private key</button>
            <button class="btn-ghost" id="genDownloadPub" type="button">Download public key</button>
        </div>
        <label class="ct-desc">Private key</label><textarea id="genPrivBox" rows="8" readonly class="mono"></textarea>
        <label class="ct-desc">Public key</label><textarea id="genPubBox" rows="8" readonly class="mono"></textarea>`;
    // Assigned, not interpolated: armour text never becomes markup.
    $('genPrivBox').value = data.private_key;
    $('genPubBox').value = data.public_key;

    const save = (text, suffix) => {
        const blob = new Blob([text], { type: 'application/pgp-keys' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `domainlens-${(data.fingerprint || 'key').slice(-16)}-${suffix}.asc`;
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };
    $('genDownloadPriv').addEventListener('click', () => save(data.private_key, 'private'));
    $('genDownloadPub').addEventListener('click', () => save(data.public_key, 'public'));
}

function initPgpLookupPage() {
    const btn = $('pgpLookupBtn');
    if (!btn) return;
    btn.addEventListener('click', pgpLookup);
    $('pgpLookupDomain').addEventListener('keydown', e => {
        if (e.key === 'Enter') pgpLookup();
    });
    const bind = (id, handler) => { const el = $(id); if (el) el.addEventListener('click', handler); };
    bind('stxtValidateBtn', validateSecurityTxt);
    bind('pgpKeyValidateBtn', validatePgpKey);
    bind('genBtn', generateThrowawayKey);
}

// ===== WHOIS =====
async function whoisLookup() {
    const input = $('whoisLookupName');
    const out = $('whoisLookupResult');
    const btn = $('whoisLookupBtn');
    const name = (input.value || '').trim();
    if (!name) { toast('Enter a domain first.'); return; }
    btn.disabled = true;
    out.innerHTML = '<p class="ct-desc">Looking up&hellip;</p>';
    try {
        const data = await requestJson('/api/whois?domain=' + encodeURIComponent(name));
        const apexNote = data.apex_domain && data.apex_domain !== data.domain
            ? `<p class="ct-desc">Registration is held at <strong>${esc(data.apex_domain)}</strong>.</p>` : '';
        out.innerHTML = apexNote + DomainLensWhois.render(data.whois);
        const watchRow = $('whoisWatchRow');
        if (watchRow) {
            $('whoisWatchBtn').dataset.domain = data.apex_domain || data.domain;
            watchRow.classList.remove('hidden');
        }
        // Shareable: the address now names the domain that was looked up.
        history.replaceState(null, '', '?domain=' + encodeURIComponent(name));
    } catch (err) {
        out.innerHTML = '';
        toast(err.message);
    } finally {
        btn.disabled = false;
    }
}

// ===== WHOIS batch =====
const WHOIS_STATE_LABELS = {
    registered: 'Registered', not_registered: 'Not registered', unmeasured: 'Not measured',
};
let whoisBatchId = null;
let whoisBatchTimer = null;

function whoisBatchRows(rows) {
    const head = '<tr><th>Domain</th><th>State</th><th>Registrar</th><th>Reseller</th>'
        + '<th>Registered</th><th>Expires</th><th>DNSSEC</th><th>Holder</th></tr>';
    const body = rows.map(r => {
        const cls = r.state === 'registered' ? 'status-pass'
            : r.state === 'not_registered' ? 'status-warn' : 'muted';
        const state = `<span class="${cls}">${esc(WHOIS_STATE_LABELS[r.state] || r.state)}</span>`
            + (r.status ? `<div class="muted">${esc(r.status)}</div>` : '')
            + (r.released_from ? `<div class="status-warn">Released from ${esc(new Date(r.released_from).toLocaleString(DomainLensI18n.dateLocale()))}</div>` : '')
            + (r.detail ? `<div class="muted">${esc(r.detail)}</div>` : '');
        // Details here, and the registry's own page for what RDAP withholds
        // (holder and contacts): the same links the scan's WHOIS tab gives.
        const registryLink = r.registry_url
            ? `<a href="${esc(r.registry_url)}" target="_blank" rel="noopener noreferrer">${esc(r.registry || 'registry')}</a>`
            : '';
        const links = `<div class="muted"><a href="/tools/whois?domain=${encodeURIComponent(r.domain)}">details</a>`
            + (registryLink ? ` &middot; ${registryLink}` : '') + '</div>';
        const holder = r.holder === 'withheld'
            ? `<span class="muted">Not published over RDAP</span>${registryLink ? ` &mdash; see ${registryLink}` : ''}`
            : esc(r.holder);
        return `<tr><td><code>${esc(r.domain)}</code>${links}</td><td>${state}</td><td>${esc(r.registrar)}</td>`
            + `<td>${esc(r.reseller)}</td><td>${esc(r.registered)}</td><td>${esc(r.expires)}</td>`
            + `<td>${esc(r.dnssec)}</td><td>${holder}</td></tr>`;
    }).join('');
    return head + body;
}

async function pollWhoisBatch() {
    if (!whoisBatchId) return;
    let job;
    try {
        job = await requestJson('/api/whois/batch/' + encodeURIComponent(whoisBatchId));
    } catch (err) {
        $('whoisBatchStatus').textContent = err.message;
        return;
    }
    $('whoisBatchTable').innerHTML = whoisBatchRows(job.rows || []);
    const remaining = job.total - job.done;
    if (job.status === 'running') {
        // Worst case: every remaining domain at the same registry.
        const minutes = Math.ceil(remaining * 2 / 60);
        $('whoisBatchStatus').textContent = `${job.done} of ${job.total} done`
            + (remaining ? ` — at most ${minutes} min to go` : '');
        whoisBatchTimer = setTimeout(pollWhoisBatch, 2000);
    } else {
        $('whoisBatchStatus').textContent = job.status === 'cancelled'
            ? `Stopped after ${job.done} of ${job.total}.`
            : job.status === 'error' ? `The batch stopped: ${job.error}` : `Done: ${job.total} domains.`;
        $('whoisBatchCancelBtn').classList.add('hidden');
        $('whoisBatchStartBtn').disabled = false;
    }
}

async function startWhoisBatch() {
    const text = $('whoisBatchInput').value || '';
    if (!text.trim()) { toast('Paste domain names or choose a file first.'); return; }
    clearTimeout(whoisBatchTimer);
    $('whoisBatchStartBtn').disabled = true;
    try {
        const job = await requestJson('/api/whois/batch', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text }),
        });
        whoisBatchId = job.id;
        const csv = $('whoisBatchCsvBtn');
        csv.href = '/api/whois/batch/' + encodeURIComponent(job.id) + '/csv';
        csv.classList.remove('hidden');
        $('whoisBatchCancelBtn').classList.remove('hidden');
        if (job.rejected && job.rejected.length) {
            toast('Skipped, not a domain name: ' + job.rejected.slice(0, 10).join(', ')
                + (job.rejected.length > 10 ? ' …' : ''));
        }
        pollWhoisBatch();
    } catch (err) {
        $('whoisBatchStartBtn').disabled = false;
        toast(err.message);
    }
}

function initWhoisBatch() {
    const start = $('whoisBatchStartBtn');
    if (!start) return;
    start.addEventListener('click', startWhoisBatch);
    $('whoisBatchCancelBtn').addEventListener('click', async () => {
        if (!whoisBatchId) return;
        try {
            await requestJson('/api/whois/batch/' + encodeURIComponent(whoisBatchId), { method: 'DELETE' });
        } catch (err) { toast(err.message); }
    });
    // Read in the browser and added to the box: what is sent is what is shown.
    $('whoisBatchFile').addEventListener('change', e => {
        const file = e.target.files && e.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
            const box = $('whoisBatchInput');
            box.value = (box.value.trim() ? box.value.trim() + '\n' : '') + String(reader.result || '');
        };
        reader.readAsText(file);
    });
}

// ===== Wanted domains =====
// Wanted domains are portfolio domains with the decision "request or claim";
// the WHOIS page adds the domain it shows as one.
async function addToWatchlist(text) {
    try {
        const res = await requestJson('/api/watchlist', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text }),
        });
        toast(res.added.length
            ? `${res.added.join(', ')} added to the domain portfolio as wanted (to request or claim).`
            : `${res.already_watched.join(', ')} is already in the domain portfolio.`);
    } catch (err) { toast(err.message); }
}

function initWatchlist() {
    const watchBtn = $('whoisWatchBtn');
    if (watchBtn) {
        watchBtn.addEventListener('click', () => addToWatchlist(watchBtn.dataset.domain || ''));
    }
}

function initWhoisLookupPage() {
    const btn = $('whoisLookupBtn');
    if (!btn) return;
    btn.addEventListener('click', whoisLookup);
    $('whoisLookupName').addEventListener('keydown', e => { if (e.key === 'Enter') whoisLookup(); });
    const handed = new URLSearchParams(window.location.search).get('domain');
    if (handed) {
        $('whoisLookupName').value = handed;
        whoisLookup();
    }
}

document.addEventListener('DOMContentLoaded', async () => {
    if (window.DomainLensI18n) {
        try { await DomainLensI18n.init(DomainLensI18n.pageLocale()); }
        catch (e) { console.error('i18n init failed; continuing without translations', e); }
    }
    if ($('ipListsStatus')) ipListsLoadStatus();
    const ipBtn = $('ipLookupBtn');
    if (ipBtn) {
        ipBtn.addEventListener('click', ipLookup);
        $('ipMineBtn').addEventListener('click', ipMine);
        $('ipInput').addEventListener('keydown', e => { if (e.key === 'Enter') ipLookup(); });
        // Arriving from the scan box with an address already typed: run it
        // rather than making the reader press the button again.
        const handed = new URLSearchParams(window.location.search).get('ip');
        if (handed) {
            $('ipInput').value = handed;
            ipLookup();
        }
    }
    const impBtn = $('impBtn');
    if (impBtn) {
        impBtn.addEventListener('click', buildDossier);
        $('impProtected').addEventListener('keydown', e => { if (e.key === 'Enter') buildDossier(); });
    }
    initWhoisLookupPage();
    initWhoisBatch();
    initWatchlist();
    initDnsLookupPage();
    initPgpLookupPage();
    initRemediate();
});
