// DomainLens - Frontend Logic

let scanData = null;
let currentScanId = null;
let monitorsDrawerOpen = false;

function t(key, vars) {
    if (window.DomainLensI18n && typeof window.DomainLensI18n.t === 'function') {
        return window.DomainLensI18n.t(key, vars);
    }
    return key;
}

function updateLoadingText(domain) {
    const el = $('loadingText');
    if (el) el.textContent = t('loading.scanning', { domain: domain || '' });
}

function updateResultsTitle(domain) {
    const el = $('resultsTitle');
    if (el) el.textContent = t('results.title', { domain: domain || '' });
}

// ===== Helpers =====
function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function $(id) { return document.getElementById(id); }

function showError(msg) {
    const toast = $('errorToast');
    toast.textContent = msg;
    toast.classList.remove('toast-success');
    toast.classList.remove('hidden');
    setTimeout(() => toast.classList.add('hidden'), 5000);
}

function formatFrequency(minutes) {
    const n = Number(minutes) || 0;
    if (n === 15) return 'every 15 minutes';
    if (n === 30) return 'every 30 minutes';
    if (n === 60) return 'hourly';
    if (n === 360) return 'every 6 hours';
    if (n === 720) return 'every 12 hours';
    if (n === 1440) return 'daily';
    if (n === 10080) return 'weekly';
    if (n % 1440 === 0) return `every ${n / 1440} day(s)`;
    if (n % 60 === 0) return `every ${n / 60} hour(s)`;
    return `every ${n} min`;
}

function showToast(msg) {
    const toast = $('errorToast');
    toast.textContent = msg;
    toast.classList.add('toast-success');
    toast.classList.remove('hidden');
    setTimeout(() => {
        toast.classList.add('hidden');
        toast.classList.remove('toast-success');
    }, 4000);
}

function handleAuthFailure(resp, data) {
    if (resp && resp.status === 401) {
        const loginUrl = (data && data.login_url) || '/login';
        window.location.href = loginUrl + '?next=' + encodeURIComponent(window.location.pathname);
        return true;
    }
    return false;
}

// ===== Event Listeners (no inline handlers) =====
// Bind only when the element is on this page. app.js is shared by the scan
// page, monitoring and reports, so a missing node is normal — and one
// unguarded lookup used to throw and silently kill every binding after it.
function on(id, event, handler) {
    const el = $(id);
    if (el) el.addEventListener(event, handler);
    return el;
}

document.addEventListener('DOMContentLoaded', async () => {
    if (window.DomainLensI18n) {
        // Never let a translation failure abort the rest of this handler —
        // everything below (tabs, scan button, monitoring) depends on it.
        try {
            await DomainLensI18n.init(DomainLensI18n.pageLocale());
        } catch (e) {
            console.error('i18n init failed; continuing without translations', e);
        }
    }
    // Pick up a scan that was still running when this page was last left.
    resumeScanIfRunning();
    openFromQuery();
    // Tab navigation
    document.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            tab.classList.add('active');
            $('tab-' + tab.dataset.tab).classList.add('active');
        });
    });

    // Enter key triggers scan
    on('domainInput', 'keydown', e => {
        if (e.key === 'Enter') startScan();
    });

    // Scan button
    on('scanBtn', 'click', startScan);

    // Custom DKIM selectors: remembered per browser via localStorage, so a
    // selector you've discovered for one domain (e.g. "zmail" for Zoho) is
    // still there next time without needing an admin-settings change.
    initCustomDkimSelectors();
    initDiscovered();
    initHomeStart();
    on('scanUnitBtn', 'click', assignScanUnit);
    on('monitorSearch', 'input', () => renderMonitorList(lastMonitors));
    on('monitorUnitFilter', 'change', () => {
        const value = $('monitorUnitFilter').value;
        history.replaceState(null, '', value ? `?unit=${value}` : location.pathname);
        renderMonitorList(lastMonitors);
    });

    // Export menu
    const exportBtn = $('exportBtn');
    const exportDropdown = $('exportDropdown');
    if (exportBtn && exportDropdown) {
        exportBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            const open = exportDropdown.classList.toggle('hidden') === false;
            exportBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
        exportDropdown.querySelectorAll('[data-export]').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                exportDropdown.classList.add('hidden');
                exportBtn.setAttribute('aria-expanded', 'false');
                exportResults(btn.getAttribute('data-export') || 'json');
            });
        });
        document.addEventListener('click', () => {
            exportDropdown.classList.add('hidden');
            exportBtn.setAttribute('aria-expanded', 'false');
        });
    }

    // Report button
    on('reportBtn', 'click', openReport);

    // History drawer
    on('historyBtn', 'click', openHistory);
    on('historyCloseBtn', 'click', closeHistory);
    on('monitorsBtn', 'click', openMonitors);
    on('monitorsCloseBtn', 'click', closeMonitors);
    on('drawerOverlay', 'click', () => {
        closeHistory();
        closeMonitors();
    });
    on('historyClearBtn', 'click', clearHistory);
    on('historyCompareRun', 'click', runHistoryCompare);
    on('historyCompareClear', 'click', clearHistoryCompare);
    on('createMonitorBtn', 'click', createMonitor);
    on('monitorDomainInput', 'input', monitorUnitLookupSoon);
    on('monitorUnitInput', 'change', () => { $('monitorUnitInput').dataset.manual = '1'; });
    on('importMonitorsBtn', 'click', importMonitors);
    on('runDueBtn', 'click', runDueMonitors);
    on('planApplyBtn', 'click', applyScanPlan);
    on('eventDeleteBtn', 'click', deleteSelectedEvents);
    on('planClearBtn', 'click', clearScanPlan);
    initMonitorChecks();
    on('importModeInput', 'change', syncImportMode);

    // Schedule preset dropdown: sets the underlying minutes value directly,
    // or reveals a free-entry field when "Custom..." is picked. Both
    // "Create monitor" and "Import DNS records" read the same hidden
    // #monitorScheduleInput value.
    const schedulePreset = $('monitorSchedulePreset');
    const scheduleCustom = $('monitorScheduleInput');
    if (schedulePreset && scheduleCustom) {
        schedulePreset.addEventListener('change', () => {
            if (schedulePreset.value === 'custom') {
                scheduleCustom.classList.remove('hidden');
                scheduleCustom.focus();
            } else {
                scheduleCustom.classList.add('hidden');
                scheduleCustom.value = schedulePreset.value;
            }
        });
        // Initialize the hidden field to match the default preset (Daily).
        scheduleCustom.value = schedulePreset.value;
    }
    const rapid7UploadBtn = $('rapid7UploadBtn');
    if (rapid7UploadBtn) rapid7UploadBtn.addEventListener('click', uploadRapid7Export);
    const rapid7SyncBtn = $('rapid7SyncBtn');
    if (rapid7SyncBtn) rapid7SyncBtn.addEventListener('click', syncRapid7Api);

    // On their own pages the panels are simply present, so nothing clicks
    // them open — they load their data on arrival instead.
    if (document.querySelector('#monitorsDrawer.page-panel')) loadMonitors();
    if (document.querySelector('#historyDrawer.page-panel')) loadHistory();

    // Everything below belongs to the scan form, which only exists on the
    // scan page. Bail out here rather than guarding each line.
    const checkToggle = $('checkToggle');
    const checkGroups = $('checkGroups');
    const allCheckbox = document.querySelector('input[value="all"]');
    if (!checkToggle || !checkGroups || !allCheckbox) return;

    // Expand / collapse the specific-check groups
    checkToggle.addEventListener('click', () => {
        const isHidden = checkGroups.classList.toggle('hidden');
        checkToggle.setAttribute('aria-expanded', String(!isHidden));
    });

    // Reflect the "Full scan" state visually and keep the groups dimmed while active
    function syncAllState() {
        checkGroups.classList.toggle('all-active', allCheckbox.checked);
    }

    // "Full scan" master toggle
    allCheckbox.addEventListener('change', () => {
        if (allCheckbox.checked) {
            document.querySelectorAll('.check-item, .group-all').forEach(i => { i.checked = false; });
        }
        syncAllState();
    });

    // Group-level toggle: check/uncheck every item in the group
    document.querySelectorAll('.group-all').forEach(groupCb => {
        groupCb.addEventListener('change', () => {
            const group = groupCb.dataset.group;
            const items = document.querySelectorAll(`.check-group[data-group="${group}"] .check-item`);
            items.forEach(i => { i.checked = groupCb.checked; });
            if (groupCb.checked) allCheckbox.checked = false;
            syncAllState();
        });
    });

    // Individual checkbox: unchecks "Full scan", syncs its group toggle
    document.querySelectorAll('.check-item').forEach(cb => {
        cb.addEventListener('change', () => {
            if (cb.checked) allCheckbox.checked = false;
            const groupEl = cb.closest('.check-group');
            if (groupEl) {
                const group = groupEl.dataset.group;
                const items = groupEl.querySelectorAll('.check-item');
                const groupCb = groupEl.querySelector('.group-all');
                if (groupCb) groupCb.checked = Array.from(items).every(i => i.checked);
            }
            syncAllState();
        });
    });

    syncAllState();
});

// The overlay belongs to the drawers, and the drawers only exist on their
// own pages. Reaching for it elsewhere threw, and the throw surfaced as
// whatever the calling function's catch happened to say.
function showOverlay() {
    const overlay = $('drawerOverlay');
    if (overlay) overlay.classList.remove('hidden');
}

function syncOverlay() {
    const overlay = $('drawerOverlay');
    if (!overlay) return;
    const open = drawer => drawer && !drawer.classList.contains('hidden');
    overlay.classList.toggle(
        'hidden', !(open($('historyDrawer')) || open($('monitorsDrawer'))));
}

// ===== Export Results =====
function exportResults(format) {
    format = format || 'json';
    if (format === 'report') {
        openReport();
        return;
    }
    if (currentScanId && (format === 'markdown' || format === 'csv' || format === 'json')) {
        const url = `/api/reports/${currentScanId}/export?format=${encodeURIComponent(format === 'json' ? 'json-download' : format)}`;
        window.open(url, '_blank', 'noopener');
        return;
    }
    // Fallback: client-side JSON of in-memory scan
    if (!scanData) return;
    const blob = new Blob([JSON.stringify(scanData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainlens-${scanData.domain}-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// Deep links into the scan page. /remediate/domain/<d> has always linked here
// with ?domain=&tab=advies, and nothing read either parameter — so the button
// labelled "Scan & open Advies" opened an empty search box. ServiceNow's deep
// links landed the same way.
//
// The tab names in those links are the ones a person would write, not the
// internal data-tab values, so they are mapped rather than assumed to match.
const QUERY_TAB_ALIASES = {
    advies: 'recommendations',
    advice: 'recommendations',
    recommendations: 'recommendations',
    findings: 'recommendations',
    security: 'security',
    whois: 'whois',
    dns: 'dns',
    email: 'email',
    ssl: 'ssl',
    tls: 'ssl',
    web: 'web',
    network: 'network',
    osint: 'osint',
    rapid7: 'rapid7',
    hubspot: 'hubspot',
};

let pendingTab = null;

function selectTab(name) {
    const tab = document.querySelector(`.tab[data-tab="${name}"]`);
    if (!tab || tab.closest('.tab-group.hidden')) return false;
    tab.click();
    return true;
}

function openFromQuery() {
    const params = new URLSearchParams(window.location.search);
    const wanted = (params.get('tab') || '').trim().toLowerCase();
    if (wanted) pendingTab = QUERY_TAB_ALIASES[wanted] || wanted;

    // A stored scan opens as it was, without scanning again.
    const stored = (params.get('scan') || '').trim();
    if (stored && $('domainInput')) {
        loadScan(stored);
        return;
    }

    const domain = (params.get('domain') || '').trim();
    const input = $('domainInput');
    if (!domain || !input) return;
    input.value = domain;
    // Never start a second scan on top of one already running in this
    // browser; resumeScanIfRunning() is re-attaching to it.
    if (readJob()) return;
    startScan();
}

// ===== Start Scan =====
// An address is not a domain, and the scan pipeline rejects it outright with
// "Invalid domain name". Typing one in the search box is a reasonable thing
// to do, so it goes to the tool that can answer instead of to an error.
function looksLikeIp(value) {
    const v = (value || '').trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) {
        return v.split('.').every(part => Number(part) <= 255);
    }
    return v.includes(':') && /^[0-9a-f:.]+$/i.test(v) && !v.includes('/');
}

async function startScan() {
    const domain = $('domainInput').value.trim();
    if (!domain) {
        showError(t('errors.no_domain'));
        return;
    }
    if (looksLikeIp(domain)) {
        window.location.href = '/tools/ip?ip=' + encodeURIComponent(domain);
        return;
    }

    const allChecked = document.querySelector('input[value="all"]').checked;
    let checks = ['all'];
    if (!allChecked) {
        checks = Array.from(document.querySelectorAll('.check-item:checked')).map(c => c.value);
        if (checks.length === 0) checks = ['all'];
    }

    // Custom DKIM selectors: checked in addition to the built-in list.
    // Saved to localStorage on this device so they're remembered next time.
    const dkimSelectors = getCustomDkimSelectors();

    showScanning(domain);

    try {
        const resp = await fetch('/api/scan/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                domain, checks, dkim_selectors: dkimSelectors,
                force_refresh: !!($('forceRefreshInput') || {}).checked,
            }),
        });
        const data = await resp.json();

        if (handleAuthFailure(resp, data)) return;
        // 409 means a scan for this domain is already running — adopt it
        // rather than refusing, which is what the user wanted anyway.
        if (!resp.ok && resp.status !== 409) {
            showError(data.error || `Scan failed (${resp.status})`);
            hideScanning();
            return;
        }
        if (!data.job_id) {
            showError(data.error || 'Scan could not be started');
            hideScanning();
            return;
        }
        rememberJob(data.job_id, domain);
        await followJob(data.job_id);
    } catch (err) {
        showError(t('errors.network'));
        hideScanning();
    }
}


// ===== Scan job tracking =====
// A scan runs server-side, so the page can be left and returned to. The job
// id lives in sessionStorage; on load we re-attach to it, and if that job is
// gone we ask the server whether one is still running for the domain.
const SCAN_JOB_KEY = 'domainlens_active_scan_job';
let scanPollTimer = null;

function rememberJob(jobId, domain) {
    try {
        sessionStorage.setItem(SCAN_JOB_KEY, JSON.stringify({ jobId, domain }));
    } catch (e) { /* private mode: tracking is best-effort */ }
}

function forgetJob() {
    try { sessionStorage.removeItem(SCAN_JOB_KEY); } catch (e) { /* ignore */ }
}

function readJob() {
    try { return JSON.parse(sessionStorage.getItem(SCAN_JOB_KEY) || 'null'); }
    catch (e) { return null; }
}

// The progress bar belongs to the scan page, but "Run now" on /monitoring
// drives the same job through these helpers. Every node is therefore
// optional: an unguarded lookup threw a TypeError that runMonitorScan's
// catch relabelled as "Network error" for a scan that had in fact started.
function showScanning(domain) {
    const home = $('homeStart');
    if (home) home.classList.add('hidden');
    const box = $('loading');
    if (box) box.classList.remove('hidden');
    const label = $('loadingDomain');
    if (label) label.textContent = domain;
    updateLoadingText(domain);
    const results = $('results');
    if (results) results.classList.add('hidden');
    const btn = $('scanBtn');
    if (btn) btn.disabled = true;
    setProgress(0, null);
}

function hideScanning() {
    const box = $('loading');
    if (box) box.classList.add('hidden');
    const btn = $('scanBtn');
    if (btn) btn.disabled = false;
    // Not guarded by the nodes above: the poll timer runs on every page that
    // can start a job, and leaving it armed keeps polling a finished scan.
    if (scanPollTimer) { clearTimeout(scanPollTimer); scanPollTimer = null; }
}

function setProgress(percent, step) {
    const fill = $('scanProgressFill');
    const pct = $('scanPercent');
    const stepEl = $('scanStep');
    if (fill) fill.style.width = `${Math.max(0, Math.min(100, percent || 0))}%`;
    if (pct) pct.textContent = `${Math.round(percent || 0)}%`;
    if (stepEl) stepEl.textContent = step ? `· ${step.replace(/_/g, ' ')}` : '';
}

// A monitor job returns {monitor, scan_id, results, event}; a plain scan
// returns the results directly. Unwrapping in one place keeps both kinds of
// scan on the same tracking, resuming and progress code.
function jobResults(job) {
    const payload = (job && job.result) || null;
    if (!payload) return null;
    return payload.results || payload;
}

function jobScanId(job) {
    const payload = (job && job.result) || {};
    return payload.scan_id || (payload.results && payload.results.scan_id) || null;
}

const SCAN_GONE_MESSAGE = 'This scan is no longer available. Start it again.';

async function followJob(jobId, options) {
    const opts = options || {};
    return new Promise(resolve => {
        const poll = async () => {
            let job;
            try {
                const resp = await fetch('/api/scan/status/' + encodeURIComponent(jobId));
                if (resp.status === 404) {
                    // The server no longer knows this scan (finished more than
                    // a day ago, or lost). Say so: the spinner used to vanish
                    // without a word, as if the scan had quietly succeeded.
                    forgetJob();
                    hideScanning();
                    if (opts.onProgress) opts.onProgress(null);
                    if ($('errorToast')) showError(SCAN_GONE_MESSAGE);
                    return resolve();
                }
                job = await resp.json();
            } catch (e) {
                // A transient network blip must not abandon a running scan.
                scanPollTimer = setTimeout(poll, 2000);
                return;
            }

            setProgress(job.percent, job.current);
            if (opts.onProgress) opts.onProgress(job);

            if (job.status === 'running') {
                scanPollTimer = setTimeout(poll, 1000);
                return;
            }
            forgetJob();
            hideScanning();
            if (job.status === 'error') {
                showError(job.error || 'Scan failed');
            } else {
                const results = jobResults(job);
                if (results) {
                    scanData = results;
                    currentScanId = jobScanId(job);
                    // Only the scan page has a pane to render into. On
                    // /monitoring rendering threw mid-poll, so this promise
                    // never resolved and the button stayed on "Scanning…".
                    if ($('results')) renderResults(results);
                }
            }
            if (opts.onDone) opts.onDone(job);
            resolve();
        };
        poll();
    });
}

// Re-attach to a scan that was still running when the page was left.
async function resumeScanIfRunning() {
    const stored = readJob();
    if (!stored || !stored.jobId) return;
    try {
        const resp = await fetch('/api/scan/status/' + encodeURIComponent(stored.jobId));
        if (resp.status === 404) { forgetJob(); return; }
        const job = await resp.json();
        if (job.status === 'running') {
            $('domainInput').value = stored.domain || job.domain || '';
            showScanning(job.domain || stored.domain);
            setProgress(job.percent, job.current);
            followJob(stored.jobId);
        } else if (job.status === 'done' && jobResults(job)) {
            // Finished while we were away — show it instead of losing it.
            forgetJob();
            $('domainInput').value = job.domain || '';
            scanData = jobResults(job);
            currentScanId = jobScanId(job);
            renderResults(scanData);
        } else {
            forgetJob();
        }
    } catch (e) {
        /* offline: leave the stored job for the next attempt */
    }
}

// ===== Custom DKIM selectors (saved locally per browser) =====
const DKIM_SELECTORS_STORAGE_KEY = 'domainlens_custom_dkim_selectors';

function getCustomDkimSelectors() {
    const el = $('customDkimSelectors');
    if (!el || !el.value.trim()) return [];
    return el.value.split(',').map(s => s.trim()).filter(Boolean);
}

// Monitoring -> Discovered hostnames: filter, tick a group at once, and
// only offer the actions once something is ticked.
function initDiscovered() {
    const box = $('discovered');
    if (!box) return;
    const forms = Array.from(box.querySelectorAll('.discovered-form'));

    function refresh(form) {
        const picked = form.querySelectorAll('input[name="host"]:checked').length;
        form.querySelectorAll('.discovered-actions button').forEach(b => { b.disabled = picked === 0; });
        const count = form.querySelector('.discovered-count');
        if (count) count.textContent = picked ? `${picked} selected` : 'Tick hostnames to act on them';
    }

    forms.forEach(form => {
        form.addEventListener('change', e => {
            if (e.target.classList.contains('discovered-all')) {
                const part = e.target.closest('.discovered-part');
                part.querySelectorAll('li:not(.hidden) input[name="host"]').forEach(cb => { cb.checked = e.target.checked; });
            }
            refresh(form);
        });
        refresh(form);
    });

    const filter = $('discoveredFilter');
    if (filter) {
        filter.addEventListener('input', () => {
            const q = filter.value.trim().toLowerCase();
            box.querySelectorAll('.discovered-zone').forEach(zone => {
                let shown = 0;
                zone.querySelectorAll('li[data-host]').forEach(li => {
                    const hit = !q || li.getAttribute('data-host').includes(q);
                    li.classList.toggle('hidden', !hit);
                    if (hit) shown += 1;
                });
                zone.querySelectorAll('.discovered-part').forEach(part => {
                    part.classList.toggle('hidden', !part.querySelector('li[data-host]:not(.hidden)'));
                });
                zone.classList.toggle('hidden', shown === 0);
                if (q && shown) zone.open = true;
            });
        });
    }
}

function initCustomDkimSelectors() {
    const el = $('customDkimSelectors');
    if (!el) return;
    try {
        const saved = localStorage.getItem(DKIM_SELECTORS_STORAGE_KEY);
        if (saved) el.value = saved;
    } catch (e) {
        // localStorage unavailable (private browsing etc.) — field just won't persist.
    }
    el.addEventListener('change', () => {
        try {
            localStorage.setItem(DKIM_SELECTORS_STORAGE_KEY, el.value.trim());
        } catch (e) {
            // Ignore storage errors — the field still works for the current session.
        }
    });
}

// ===== Render Results =====
// The Platform group covers checks that only mean something on a specific
// stack — HubSpot behind Cloudflare, and the CDN-specific hardening advice.
// On a site running none of them the tab is permanently empty, which reads
// as "we looked and found nothing wrong" rather than "this does not apply".
function platformDetected(data) {
    const hubspot = data.hubspot_cf || {};
    if (hubspot.hubspot?.detected || hubspot.cloudflare?.detected) return true;
    if (hubspot.detected) return true;
    const cdn = data.cdn || {};
    return Boolean(cdn.id && cdn.id !== 'generic');
}

function syncPlatformGroup(data) {
    const group = $('tabGroupPlatform');
    if (!group) return;
    const show = platformDetected(data);
    group.classList.toggle('hidden', !show);
    if (!show && group.querySelector('.tab.active')) {
        // Never leave the reader staring at a tab that just disappeared.
        document.querySelector('.tab[data-tab="recommendations"]')?.click();
    }
}

function renderResults(data) {
    syncPlatformGroup(data);
    if (pendingTab) {
        // After the render: there is nothing for the tab to show before it.
        const wanted = pendingTab;
        pendingTab = null;
        setTimeout(() => selectTab(wanted), 0);
    }
    const isSubdomain = data.apex_domain && data.apex_domain !== data.domain;
    $('resultDomain').textContent = data.domain;
    updateResultsTitle(data.domain);
    const apexNote = $('apexNote');
    if (apexNote) {
        if (isSubdomain) {
            apexNote.textContent = `Email & WHOIS checked on apex domain: ${data.apex_domain}`;
            apexNote.classList.remove('hidden');
        } else {
            apexNote.classList.add('hidden');
        }
    }
    $('resultTimestamp').textContent = new Date(data.timestamp).toLocaleString();
    renderScanUnit(data.apex_domain || data.domain);
    renderPosture(data.posture);
    // A name that is not in DNS was not scanned; say so above everything else.
    const nd = $('notDelegatedNote');
    if (nd) {
        const info = data.not_delegated;
        nd.classList.toggle('hidden', !info);
        if (info && info.reason === 'dangling_cname') {
            nd.textContent = `${info.name} is a CNAME to ${info.cname}, which does not exist (NXDOMAIN). `
                + 'Only the record and the registration were checked; mail, web and TLS checks were not run.';
        } else if (info) {
            const status = (info.registry_status || []).join(', ');
            nd.textContent = `${info.name} does not exist in DNS`
                + (status ? ` (registry status: ${status})` : '')
                + '. Only the registration was looked up; mail, web and DNS checks were not run.';
        }
    }

    renderScoreOverview(data);
    renderRecommendations(data);
    renderRemediationPlan(data);
    renderHttpDeep(data.http_deep);
    renderWhois(data.whois);
    renderDns(data.dns);
    renderDnssec(data.dnssec);
    renderSpf(data.spf);
    renderDmarc(data.dmarc);
    renderDkim(data.dkim);
    renderMtaSts(data.mta_sts);
    renderTlsrpt(data.tlsrpt);
    renderSsl(data.ssl);
    renderTlsDeep(data.tls_deep, data.ncsc_tls);
    renderNcscTls(data.ncsc_tls);
    renderCipherSuites(data.tls_deep, data.ncsc_tls);
    renderHttpsRedirect(data.https_redirect);
    renderHeaders(data.http_headers);
    renderIpv6(data.ipv6);
    renderBlacklist(data.blacklist);
    renderPorts(data.ports);
    renderSecurity(data.security);
    renderOsint(data.osint);
    renderHubspot(data.hubspot_cf);
    renderWeakAuth(data.weak_auth);
    renderJsScan(data.js_scan);
    renderActiveScan(data.active_scan);
    renderOwnInfra(data.own_infra);
    renderRapid7(data.rapid7);
    hideChecksNotRun(data);
    linkAdviceToCards();

    document.querySelectorAll('.tab')[0].click();
    $('results').classList.remove('hidden');
    if ($('homeStart')) $('homeStart').classList.add('hidden');
}

// A check that was not part of this scan has nothing to show. Its card used
// to render the missing result as a failure ("WHOIS lookup failed"), and a
// WHOIS-only scan showed every tab. Each card names its result key in
// data-source; a card without a result is hidden, and so is a tab (and a tab
// group) left with no card.
function checkRan(data, key) {
    const value = data[key];
    if (value === undefined || value === null) return false;
    // Rapid7 correlation is attached to every scan: it has something to show
    // only when enabled and something has ever been imported.
    if (key === 'rapid7' && (value.disabled || (value.import_stats && !value.import_stats.imports))) return false;
    return true;
}

function hideChecksNotRun(data) {
    document.querySelectorAll('[data-source]').forEach(el => {
        const card = el.closest('.card') || el;
        card.classList.toggle('not-run', !checkRan(data, el.getAttribute('data-source')));
    });
    document.querySelectorAll('.tab[data-tab]').forEach(tab => {
        const panel = $('tab-' + tab.getAttribute('data-tab'));
        const sources = panel ? panel.querySelectorAll('[data-source]') : [];
        if (!sources.length) return;  // Advice always has something to say
        const shown = Array.from(sources).some(el => !(el.closest('.card') || el).classList.contains('not-run'));
        tab.classList.toggle('not-run', !shown);
    });
    document.querySelectorAll('.tab-group').forEach(group => {
        const tabs = Array.from(group.querySelectorAll('.tab'));
        group.classList.toggle('not-run', tabs.length > 0 && tabs.every(t => t.classList.contains('not-run')));
    });
    const activeHead = $('activeTestsHead');
    if (activeHead) {
        activeHead.classList.toggle('not-run', !['weak_auth', 'active_scan', 'own_infra'].some(k => checkRan(data, k)));
    }
}

// ===== Score Overview =====
// The result key behind each server-decided tile; a tile whose check did not
// run has no verdict to show.
const OVERVIEW_SOURCES = { ipv6_mail: 'ipv6', blacklist: 'blacklist', weak_auth: 'weak_auth', dkim: 'dkim', mta_sts: 'mta_sts', tlsrpt: 'tlsrpt' };

function renderScoreOverview(data) {
    const grid = $('scoreGrid');
    grid.innerHTML = '';

    const checks = [
        { label: 'DNSSEC', src: 'dnssec', pass: data.dnssec?.signed },
        { label: 'SPF', src: 'spf', pass: data.spf?.pass },
        { label: 'DMARC', src: 'dmarc', pass: data.dmarc?.pass },
        // Server-decided: revoked keys on a domain that sends nothing, or
        // MTA-STS on one that receives nothing, are not failures.
        fromOverview('DKIM', 'dkim', { pass: data.dkim?.pass }),
        fromOverview('MTA-STS', 'mta_sts', { pass: data.mta_sts?.pass }),
        fromOverview('TLS-RPT', 'tlsrpt', { pass: data.tlsrpt?.pass }),
        { label: 'HTTPS', src: 'https_redirect', pass: data.https_redirect?.pass === true, warn: data.https_redirect?.pass === null || data.https_redirect?.blocked },
        // No connection, or a chain this scanner could not verify, is not
        // measured -- not a failed certificate.
        { label: 'SSL Valid', src: 'ssl', at: 'tlsCertCard', pass: data.ssl?.success && !data.ssl?.expired,
          state: data.ssl && !data.ssl.success && data.ssl.trusted !== false ? 'not_tested' : undefined,
          note: data.ssl?.trust_scope === 'unverified' ? 'Could not be verified from this scanner.'
              : (data.ssl && !data.ssl.success && data.ssl.trusted !== false ? 'No secure connection; not measured.' : undefined) },
        { label: 'TLS Grade', src: 'tls_deep', at: 'tlsGradeCard', pass: data.tls_deep?.grade && ['A+', 'A'].includes(data.tls_deep.grade), warn: data.tls_deep?.grade === 'B',
          // No grade is not a failing one: it was not measured.
          state: data.tls_deep && !data.tls_deep.grade ? 'not_tested' : undefined,
          note: data.tls_deep && !data.tls_deep.grade ? ((data.tls_deep.warnings || [])[0] || data.tls_deep.error) : undefined },
        { label: 'NCSC TLS', src: 'ncsc_tls', pass: data.ncsc_tls?.pass === true, warn: data.ncsc_tls?.success && data.ncsc_tls?.overall_level === 'phased_out' },
        {
            label: 'Cipher order', src: 'tls_deep', at: 'tlsCipherCard',
            pass: !data.tls_deep?.cipher_order ? undefined :
                (data.tls_deep.cipher_order.applicable === false || data.tls_deep.cipher_order.pass === true),
            warn: !!(data.tls_deep?.cipher_order?.applicable && data.tls_deep.cipher_order.pass == null),
        },
        { label: 'HSTS', src: 'tls_deep', at: 'tlsFeaturesCard', pass: data.tls_deep?.hsts?.enabled === true, warn: data.tls_deep?.hsts?.enabled == null || data.tls_deep?.hsts?.blocked },
        // Pass only when every suite has it: the advice flags "not universal",
        // and a green tile above an orange finding contradicted it.
        { label: 'Fwd Secrecy', src: 'tls_deep', at: 'tlsCipherCard',
          pass: fsShare(data.tls_deep) === 'all', warn: fsShare(data.tls_deep) === 'some' },
        { label: 'Headers', src: 'http_headers', pass: data.http_headers?.score >= 50, warn: (data.http_headers && !data.http_headers.success) || data.http_headers?.blocked || (data.http_headers?.score >= 25 && data.http_headers?.score < 50) },
        { label: 'IPv6 Web', src: 'ipv6', pass: data.ipv6?.web_pass },
        fromOverview('IPv6 Mail', 'ipv6_mail', { pass: data.ipv6?.mail_pass }),
        fromOverview('Blacklist', 'blacklist', { pass: data.blacklist && !data.blacklist?.is_listed }),
        // null: no threat feed was reached, so neither clean nor listed.
        { label: 'OSINT Clean', src: 'osint',
          pass: !data.osint?.summary || data.osint.summary.listed_in_threat_feeds === null ? undefined
              : !data.osint.summary.listed_in_threat_feeds,
          state: data.osint?.summary?.listed_in_threat_feeds === null ? 'not_tested' : undefined },
        { label: 'HubSpot/CF', src: 'hubspot_cf', pass: data.hubspot_cf?.success && data.hubspot_cf?.pass !== false, warn: data.hubspot_cf?.success && data.hubspot_cf?.pass === false },
        fromOverview('Weak auth', 'weak_auth', {
            // Only when the scan carries no server verdict. A scan that never
            // ran weak-auth has no tile: absent is not a failure.
            pass: !data.weak_auth || data.weak_auth.skipped ? undefined
                : data.weak_auth.weak_credentials_found === false,
            warn: data.weak_auth?.skipped,
        }),
    ];

    // The server decides these from more than one field (overview.py): a
    // shared CDN address, a mail provider's MX, a check that did not run.
    function fromOverview(label, key, fallback) {
        const ov = data.overview;
        if (!ov || !(key in ov)) return { label, src: OVERVIEW_SOURCES[key], ...fallback };
        const tile = ov[key];
        if (!tile) return { label, pass: undefined };
        // Not src: the server already decided the tile ran; only where to go.
        return { label, state: tile.state, note: tile.note, target: OVERVIEW_SOURCES[key] };
    }

    const STATES = {
        pass: ['badge-pass', 'Pass'],
        fail: ['badge-fail', 'Fail'],
        context: ['badge-warn', 'Context'],
        not_tested: ['badge-info', 'Not tested'],
        not_applicable: ['badge-info', 'Not applicable'],
    };

    // Tiles that explain themselves are twice as wide; placed last, the plain
    // tiles stay one unbroken grid and the explanations sit together below.
    const explained = c => !!(c.note && c.state && c.state !== 'pass');
    const ordered = checks.filter(c => !explained(c)).concat(checks.filter(explained));

    // The tiles looked like buttons and did nothing, and the tabs below them
    // sorted the same checks by another scheme. Each tile now sits under the
    // tab group its details are in, and opens them.
    const groups = new Map();
    ordered.forEach(c => {
        if (c.src && !checkRan(data, c.src)) return;
        if (!c.state && c.pass === undefined && !c.warn) return;
        const detail = scoreDetail(c);
        const div = document.createElement(detail ? 'button' : 'div');
        div.className = 'score-item';
        if (detail) {
            div.type = 'button';
            div.dataset.tab = detail.tab;
            div.addEventListener('click', () => openScoreDetail(detail));
        }
        div.title = c.note || (detail ? 'Open ' + detail.label : '');

        let badgeClass, badgeText;
        if (c.state && STATES[c.state]) { [badgeClass, badgeText] = STATES[c.state]; }
        else if (c.pass) { badgeClass = 'badge-pass'; badgeText = 'Pass'; }
        else if (c.warn) { badgeClass = 'badge-warn'; badgeText = 'Partial'; }
        else { badgeClass = 'badge-fail'; badgeText = 'Fail'; }

        const labelDiv = document.createElement('div');
        labelDiv.className = 'label';
        labelDiv.textContent = c.label;

        const span = document.createElement('span');
        span.className = 'badge ' + badgeClass;
        span.textContent = badgeText;

        div.appendChild(labelDiv);
        div.appendChild(span);
        // Visible, not only a tooltip: a phone has no hover, and an orange
        // tile without its reason reads as a vaguer red one.
        if (c.note && c.state && c.state !== 'pass') {
            const note = document.createElement('p');
            note.className = 'score-note';
            note.textContent = c.note;
            div.appendChild(note);
            div.classList.add('has-note');
        }
        const key = detail ? detail.group : '';
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(div);
    });

    // In the order of the tabs, so the overview and the tabs read alike.
    const order = Array.from(document.querySelectorAll('#tabs .tab-group-label')).map(l => l.textContent.trim());
    const keys = Array.from(groups.keys()).sort((a, b) =>
        (order.indexOf(a) < 0 ? 99 : order.indexOf(a)) - (order.indexOf(b) < 0 ? 99 : order.indexOf(b)));
    keys.forEach(key => {
        const section = document.createElement('div');
        section.className = 'score-group';
        if (key) {
            const head = document.createElement('h4');
            head.className = 'score-group-head';
            head.textContent = key;
            section.appendChild(head);
        }
        const tiles = document.createElement('div');
        tiles.className = 'score-tiles';
        groups.get(key).forEach(tile => tiles.appendChild(tile));
        section.appendChild(tiles);
        grid.appendChild(section);
    });

    $('scoreOverview').classList.toggle('hidden', groups.size === 0);
}

// How many of the accepted suites give forward secrecy: all, some or none.
function fsShare(tls) {
    const cs = (tls && tls.cipher_summary) || {};
    if (!cs.total) return undefined;
    const fs = cs.forward_secrecy || 0;
    return fs >= cs.total ? 'all' : fs > 0 ? 'some' : 'none';
}

// Where a tile's details are: the card of its check, in its tab, and the
// group that tab belongs to. null when that tab is not shown.
function scoreDetail(c) {
    const source = c.src || c.target;
    return cardDetail((c.at && $(c.at)) || (source && document.querySelector(`.tab-content [data-source="${source}"]`)));
}

function openScoreDetail(detail) {
    if (!selectTab(detail.tab)) return;
    // After the tab is shown: a hidden card has no place to scroll to.
    requestAnimationFrame(() => {
        detail.el.scrollIntoView({ behavior: 'smooth', block: 'start' });
        detail.el.classList.remove('score-target');
        void detail.el.offsetWidth;
        detail.el.classList.add('score-target');
    });
}

// ===== WHOIS =====
function renderWhois(data) {
    // Shared with Tools -> WHOIS (whois_view.js): RDAP first, port 43 after.
    $('whoisContent').innerHTML = DomainLensWhois.render(data);
}

// ===== DNS =====
function renderDns(data) {
    const el = $('dnsContent');
    if (!data || Object.keys(data).length === 0) {
        el.innerHTML = '<p class="status status-fail">No DNS records found</p>';
        return;
    }
    let html = '';
    const order = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'SRV', 'CAA', 'PTR'];
    for (const rtype of order) {
        if (!data[rtype]) continue;
        data[rtype].forEach(val => {
            html += `<div class="dns-record"><span class="record-type">${escapeHtml(rtype)}</span><span class="dns-value">${escapeHtml(val)}</span></div>`;
        });
    }
    el.innerHTML = html;
}

// ===== DNSSEC =====
function renderDnssec(data) {
    const el = $('dnssecContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    const cls = data.signed ? 'status-pass' : 'status-fail';
    let html = `<p class="status ${cls}">${escapeHtml(data.status)}</p>`;
    html += `<table class="data-table">
        <tr><th>DNSKEY</th><td>${data.has_dnskey ? 'Found' : 'Not found'}</td></tr>
        <tr><th>DS Record</th><td>${data.has_ds ? 'Found' : 'Not found'}</td></tr>
    </table>`;
    el.innerHTML = html;
}

// ===== SPF =====
/** A lookup that failed says nothing about the domain: it read "No SPF record found". */
function notMeasured(el, data) {
    if (data.state !== 'unmeasured') return false;
    el.innerHTML = '<p class="status status-warn">Not measured</p>'
        + (data.error ? `<p>${escapeHtml(data.error)}</p>` : '');
    return true;
}

function renderSpf(data) {
    const el = $('spfContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (notMeasured(el, data)) return;
    if (!data.found) {
        el.innerHTML = '<p class="status status-fail">No SPF record found</p>';
        return;
    }
    const cls = data.pass ? 'status-pass' : 'status-warn';
    let msg = data.strict ? 'Strict policy (-all)' : data.pass ? 'SPF configured' : 'Weak SPF policy';
    if (data.all === '+all') msg = 'Every server may send for this domain (+all)';
    if (data.multiple_records) msg = 'Multiple SPF records published — PermError, SPF is ignored entirely';
    let html = `<p class="status ${cls}">${escapeHtml(msg)}</p>`;
    (data.records && data.records.length > 1 ? data.records : [data.record]).forEach(r => {
        html += `<div class="record-box">${escapeHtml(r)}</div>`;
    });
    el.innerHTML = html;
}

// ===== DMARC =====
function renderDmarc(data) {
    const el = $('dmarcContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (notMeasured(el, data)) return;
    if (!data.found) {
        el.innerHTML = '<p class="status status-fail">No DMARC record found</p>';
        return;
    }
    const cls = data.pass ? 'status-pass' : 'status-warn';
    let msg = `Policy: ${escapeHtml(data.policy)}`;
    if (data.multiple_records) msg = 'Multiple DMARC records published — receivers ignore DMARC entirely';
    let html = `<p class="status ${cls}">${msg}</p>`;
    (data.records && data.records.length > 1 ? data.records : [data.record]).forEach(r => {
        html += `<div class="record-box">${escapeHtml(r)}</div>`;
    });
    el.innerHTML = html;
}

// ===== DKIM =====
function renderDkim(data) {
    const el = $('dkimContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (notMeasured(el, data)) return;
    if (!data.found) {
        el.innerHTML = '<p class="status status-fail">No DKIM records found (checked common selectors)</p>';
        return;
    }
    const active = data.selectors.filter(s => !s.revoked);
    const cls = data.pass ? 'status-pass' : 'status-warn';
    let html = `<p class="status ${cls}">${active.length} active selector(s) found${active.length !== data.selectors.length ? `, ${data.selectors.length - active.length} revoked` : ''}</p>`;
    data.selectors.forEach(s => {
        html += `<p style="margin-top:0.5rem"><strong>${escapeHtml(s.selector)}</strong>._domainkey${s.revoked ? ' <span class="status status-warn">revoked (empty p=)</span>' : ''}</p>`;
        html += `<div class="record-box">${escapeHtml(s.record)}</div>`;
    });
    el.innerHTML = html;
}

// ===== MTA-STS =====
function renderMtaSts(data) {
    const el = $('mtaStsContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (notMeasured(el, data)) return;
    if (!data.found) {
        el.innerHTML = '<p class="status status-fail">No MTA-STS record found</p>';
        return;
    }
    const cls = data.pass ? 'status-pass' : 'status-warn';
    let msg;
    if (data.pass) {
        msg = `MTA-STS configured and policy reachable (mode: ${escapeHtml(data.policy_mode || '?')})`;
    } else if ((data.mx_not_listed || []).length) {
        msg = `The policy does not list every mail server. Missing: ${data.mx_not_listed.join(', ')}`;
    } else if (!data.policy_reachable) {
        msg = `DNS record found, but the /.well-known/mta-sts.txt policy file is NOT reachable over HTTPS (${data.policy_status_code ? `HTTP ${data.policy_status_code}` : 'request failed'})`;
    } else {
        msg = 'DNS record found and policy file reachable, but the policy content is not valid (missing version/mode/mx/max_age)';
    }
    let html = `<p class="status ${cls}">${escapeHtml(msg)}</p>`;
    html += `<div class="record-box">${escapeHtml(data.record)}</div>`;
    if (!data.pass) {
        html += `<p style="margin-top:0.5rem;font-size:0.85em;opacity:0.75">Note: reachability is only checked from DomainLens's own server location, not from arbitrary mail-server vantage points worldwide.</p>`;
    }
    el.innerHTML = html;
}

// ===== TLS-RPT =====
function renderTlsrpt(data) {
    const el = $('tlsrptContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (notMeasured(el, data)) return;
    if (!data.found) {
        el.innerHTML = '<p class="status status-fail">No TLS-RPT record found</p>';
        return;
    }
    const cls = data.pass ? 'status-pass' : 'status-warn';
    const msg = data.pass ? 'TLS-RPT configured' : 'TLS-RPT record found, but no rua= report destination is set — no reports will ever be delivered';
    let html = `<p class="status ${cls}">${escapeHtml(msg)}</p>`;
    html += `<div class="record-box">${escapeHtml(data.record)}</div>`;
    el.innerHTML = html;
}

// ===== SSL Certificate =====
function renderSsl(data) {
    const el = $('sslContent');
    if (!data || !data.success) {
        // A fault of the certificate is red; one this scanner could not
        // verify, or no connection at all, is not measured.
        const cls = data && data.trusted === false ? 'status-fail' : 'status-warn';
        let html = `<p class="status ${cls}">${escapeHtml(data?.error || 'SSL check failed')}</p>`;
        const shown = data && data.presented;
        if (shown && (shown.issuer || shown.subject)) {
            html += `<table class="data-table">
                <tr><th>Presented by</th><td>${escapeHtml(shown.issuer || '-')}</td></tr>
                <tr><th>Issued for</th><td>${(shown.san && shown.san.length ? shown.san : [shown.subject]).map(escapeHtml).join('<br>')}</td></tr>
                <tr><th>Verification</th><td><code>${escapeHtml(data.verify_reason || '')}</code></td></tr>
            </table>`;
        }
        el.innerHTML = html;
        return;
    }
    const expCls = data.expired ? 'status-fail' : (data.days_until_expiry < 30 ? 'status-warn' : 'status-pass');
    const expText = data.expired ? 'EXPIRED' : `${data.days_until_expiry} days remaining`;

    let html = `<p class="status ${expCls}">${escapeHtml(expText)}</p>`;
    html += `<table class="data-table">
        <tr><th>Subject</th><td>${escapeHtml(data.subject?.commonName || data.subject?.organizationName || '-')}</td></tr>
        <tr><th>Issuer</th><td>${escapeHtml(data.issuer?.organizationName || data.issuer?.commonName || '-')}</td></tr>
        <tr><th>Valid From</th><td>${escapeHtml(data.not_before)}</td></tr>
        <tr><th>Valid Until</th><td>${escapeHtml(data.not_after)}</td></tr>
        <tr><th>Protocol</th><td>${escapeHtml(data.protocol || '-')}</td></tr>
        <tr><th>Cipher</th><td>${escapeHtml(data.cipher || '-')}</td></tr>
        <tr><th>Serial</th><td style="font-family:monospace;font-size:0.8rem">${escapeHtml(data.serial_number || '-')}</td></tr>
        <tr><th>SAN</th><td>${(data.san || []).map(escapeHtml).join('<br>') || '-'}</td></tr>
    </table>`;
    el.innerHTML = html;
}

// ===== TLS Deep Scan =====
function renderTlsDeep(data, ncsc) {
    const gradeCard = $('tlsGradeCard');
    const protoEl = $('tlsProtocolsContent');
    const featEl = $('tlsFeaturesContent');

    if (!data || !data.success) {
        gradeCard.style.display = 'none';
        protoEl.innerHTML = `<p class="status status-fail">${escapeHtml(data?.error || 'TLS scan not available')}</p>`;
        featEl.innerHTML = '';
        return;
    }

    gradeCard.style.display = '';
    const gradeCircle = $('tlsGradeCircle');
    const grade = data.grade || '?';
    gradeCircle.textContent = grade;
    gradeCircle.className = 'tls-grade-circle grade-' + grade.replace('+', 'plus').toLowerCase();

    const warningsEl = $('tlsWarnings');
    if (data.warnings && data.warnings.length > 0) {
        warningsEl.innerHTML = data.warnings.map(w => `<div class="tls-warning"><span class="status status-warn"></span> ${escapeHtml(w)}</div>`).join('');
    } else {
        warningsEl.innerHTML = '<div class="tls-warning"><span class="status status-pass"></span> No issues found</div>';
    }

    let protoHtml = '<div class="proto-grid">';
    const protoOrder = ['TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3'];
    const deprecated = ['TLS 1.0', 'TLS 1.1'];
    // The NCSC level sat in a second protocol table in the NCSC card.
    const ncscProto = new Map(((ncsc && ncsc.success && ncsc.protocols) || []).map(p => [p.name, p]));
    for (const pname of protoOrder) {
        const p = (data.protocols || []).find(x => x.name === pname);
        if (!p) continue;
        const supported = p.supported;
        const isOld = deprecated.includes(pname);
        let cls, statusText;
        if (supported && isOld) { cls = 'proto-warn'; statusText = 'Enabled (deprecated)'; }
        else if (supported) { cls = 'proto-pass'; statusText = 'Enabled'; }
        else if (!supported && isOld) { cls = 'proto-good-disabled'; statusText = 'Disabled'; }
        else { cls = 'proto-fail'; statusText = 'Not supported'; }

        protoHtml += `<div class="proto-item ${cls}">
            <div class="proto-name">${escapeHtml(pname)}</div>
            <div class="proto-status">${escapeHtml(statusText)}</div>
            ${supported && p.cipher ? `<div class="proto-cipher">${escapeHtml(p.cipher)} (${escapeHtml(String(p.bits))} bit)</div>` : ''}
            ${supported && ncscProto.get(pname) ? `<div class="proto-ncsc">NCSC: <span class="badge ${ncscLevelBadge(ncscProto.get(pname).level)}">${escapeHtml(ncscProto.get(pname).label || ncscProto.get(pname).level || '')}</span></div>` : ''}
        </div>`;
    }
    protoHtml += '</div>';
    protoEl.innerHTML = protoHtml;

    let fHtml = '<table class="data-table">';
    fHtml += `<tr><th>OCSP Stapling</th><td><span class="status ${data.ocsp_stapling ? 'status-pass' : 'status-fail'}">${data.ocsp_stapling ? 'Enabled' : 'Not enabled'}</span></td></tr>`;
    // null: the handshake did not happen, so it was not measured -- not "safe".
    const compression = data.tls_compression === true
        ? '<span class="status status-fail">Enabled (CRIME vulnerable!)</span>'
        : data.tls_compression === false
            ? '<span class="status status-pass">Disabled (safe)</span>'
            : '<span class="status status-warn">Not measured</span>';
    fHtml += `<tr><th>TLS Compression</th><td>${compression}</td></tr>`;
    if (data.hsts) {
        let hstsStatus = 'status-fail';
        let hstsText = 'Not set';
        if (data.hsts.enabled === true) {
            hstsStatus = 'status-pass';
            hstsText = 'Enabled';
        } else if (data.hsts.enabled == null || data.hsts.blocked) {
            hstsStatus = 'status-warn';
            const country = data.hsts.request_country ? ` from ${data.hsts.request_country}` : '';
            hstsText = data.hsts.block_detail
                || `Could not verify (CDN/WAF geo-blocked probe${country})`;
        }
        fHtml += `<tr><th>HSTS</th><td><span class="status ${hstsStatus}">${escapeHtml(hstsText)}</span></td></tr>`;
        if (data.hsts.enabled === true) {
            fHtml += `<tr><th>HSTS Value</th><td class="record-box" style="margin:0">${escapeHtml(data.hsts.value)}</td></tr>`;
            fHtml += `<tr><th>HSTS Preload</th><td><span class="status ${data.hsts.preload ? 'status-pass' : 'status-warn'}">${data.hsts.preload ? 'Yes' : 'No'}</span></td></tr>`;
        } else if (data.hsts.blocked) {
            fHtml += `<tr><th>Probe status</th><td class="record-box" style="margin:0">${escapeHtml(String(data.hsts.status_code || ''))} ${escapeHtml(data.hsts.block_reason || '')}${data.hsts.request_country ? ' country=' + escapeHtml(data.hsts.request_country) : ''}</td></tr>`;
        }
    }
    if (data.certificate?.success) {
        const cert = data.certificate;
        fHtml += `<tr><th>Certificate</th><td><span class="status ${cert.expired ? 'status-fail' : 'status-pass'}">${cert.expired ? 'EXPIRED' : escapeHtml(String(cert.days_until_expiry)) + ' days remaining'}</span></td></tr>`;
        fHtml += `<tr><th>Wildcard</th><td>${cert.wildcard ? 'Yes' : 'No'}</td></tr>`;
        fHtml += `<tr><th>Self-signed</th><td><span class="status ${cert.self_signed ? 'status-fail' : 'status-pass'}">${cert.self_signed ? 'Yes' : 'No'}</span></td></tr>`;
        fHtml += `<tr><th>SAN Count</th><td>${escapeHtml(String(cert.san_count))}</td></tr>`;
    }
    fHtml += '</table>';
    featEl.innerHTML = fHtml;
}

// ===== Cipher suites =====
// One table for the suites the server accepts. The TLS scan and the NCSC
// assessment each listed all of them, with their own verdicts, in two cards
// of the same tab; a suite now has one row with both, and the NCSC's reason
// (which part of it falls short) under its name.
function renderCipherSuites(tls, ncsc) {
    const el = $('tlsCiphersContent');
    const sumEl = $('tlsCipherSummary');
    if (!el) return;
    const tlsOk = tls && tls.success;
    const ncscOk = ncsc && ncsc.success;
    const levels = new Map(((ncscOk && ncsc.ciphers) || []).map(c => [c.name, c]));
    const rows = tlsOk && (tls.ciphers || []).length
        ? tls.ciphers.map(c => ({ ...c, ncsc: levels.get(c.name) }))
        : Array.from(levels.values()).map(c => ({ name: c.name, protocol: c.protocol, bits: c.bits, ncsc: c }));

    let sum = '';
    if (tlsOk) {
        const cs = tls.cipher_summary || {};
        sum += `<div class="cipher-summary">
            <span class="cipher-stat"><strong>${cs.total || 0}</strong> total</span>
            <span class="cipher-stat cipher-strong"><strong>${cs.strong || 0}</strong> strong</span>
            <span class="cipher-stat cipher-acceptable"><strong>${cs.acceptable || 0}</strong> acceptable</span>
            <span class="cipher-stat cipher-weak"><strong>${cs.weak || 0}</strong> weak</span>
            <span class="cipher-stat cipher-insecure"><strong>${cs.insecure || 0}</strong> insecure</span>
            <span class="cipher-stat cipher-fs"><strong>${cs.forward_secrecy || 0}</strong> PFS</span>
        </div>`;
    }
    if (tlsOk && ncscOk) {
        sum += '<p class="login-hint cipher-legend">Strength is DomainLens\'s own rating. NCSC level follows the NCSC TLS guidelines 2025-05, '
            + 'which are stricter: they also rate static RSA key exchange and SHA-1 as insufficient. The advice follows the NCSC level.</p>';
    }
    sum += cipherOrderHtml((ncscOk && ncsc.cipher_order) || (tlsOk && tls.cipher_order) || {});
    if (sumEl) sumEl.innerHTML = sum;

    if (!rows.length) {
        el.innerHTML = tlsOk || ncscOk ? '<p class="status status-fail">No cipher suites detected</p>' : '';
        return;
    }
    let html = '<table class="data-table cipher-table stack-table"><thead><tr><th>Cipher suite</th><th>Protocol</th><th>Bits</th>'
        + (tlsOk ? '<th>Strength</th><th>PFS</th>' : '') + (ncscOk ? '<th>NCSC level</th>' : '') + '</tr></thead><tbody>';
    for (const c of rows) {
        const strengthCls = c.strength === 'strong' ? 'badge-pass' : c.strength === 'acceptable' ? 'badge-info' : c.strength === 'weak' ? 'badge-warn' : 'badge-fail';
        const comp = (c.ncsc && c.ncsc.components) || {};
        const parts = ['key_exchange', 'authentication', 'bulk_encryption', 'hash']
            .map(k => comp[k] && comp[k].name).filter(Boolean);
        html += `<tr>
            <td><code class="cipher-name">${escapeHtml(c.name)}</code>${parts.length ? `<div class="muted cipher-parts">${escapeHtml(parts.join(' · '))}</div>` : ''}</td>
            <td>${escapeHtml(c.protocol || '-')}</td>
            <td>${escapeHtml(c.bits != null ? String(c.bits) : '-')}</td>`;
        if (tlsOk) {
            html += `<td>${c.strength ? `<span class="badge ${strengthCls}">${escapeHtml(c.strength)}</span>` : '-'}</td>
            <td>${c.forward_secrecy == null ? '-' : c.forward_secrecy ? '<span class="status status-pass">yes</span>' : '<span class="status status-fail">no</span>'}</td>`;
        }
        if (ncscOk) {
            html += `<td>${c.ncsc ? `<span class="badge ${ncscLevelBadge(c.ncsc.level)}">${escapeHtml(c.ncsc.label || c.ncsc.level)}</span>` : '-'}</td>`;
        }
        html += '</tr>';
    }
    el.innerHTML = html + '</tbody></table>';
}

// Whether the server picks the strongest suite the client offers.
function cipherOrderHtml(order) {
    if (!Object.keys(order).length) return '';
    let orderBadge = 'badge-info';
    let orderText = 'Not applicable';
    if (order.applicable && order.pass === true) {
        orderBadge = 'badge-pass';
        orderText = 'Server prefers Good/Sufficient';
    } else if (order.applicable && order.pass === false) {
        orderBadge = 'badge-fail';
        orderText = 'Server prefers weaker suites';
    } else if (order.pass == null) {
        orderBadge = 'badge-warn';
        orderText = 'Could not verify';
    }
    let html = `<div class="ncsc-order">
        <p><strong>Cipher suite order:</strong> <span class="badge ${orderBadge}">${escapeHtml(orderText)}</span></p>`;
    if (order.applicable && order.pass === false) {
        const preferred = order.server_preferred_iana || order.server_preferred || '-';
        const expected = order.expected_preferred_iana || order.expected_preferred || '-';
        html += `<table class="data-table"><thead><tr><th>Server preferred</th><th>Expected preferred</th></tr></thead><tbody>
            <tr>
                <td><code>${escapeHtml(preferred)}</code><div class="muted">${escapeHtml(order.server_preferred_level || '')}</div></td>
                <td><code>${escapeHtml(expected)}</code><div class="muted">${escapeHtml(order.expected_preferred_level || '')}</div></td>
            </tr>
        </tbody></table>`;
    } else if (order.detail) {
        html += `<p class="login-hint">${escapeHtml(order.detail)}</p>`;
    }
    return html + '</div>';
}

// ===== Security Audit =====
function sevBadge(sev) {
    return `<span class="rec-badge sev-${escapeHtml(sev)}">${escapeHtml(String(sev).toUpperCase())}</span>`;
}

function renderSecurity(data) {
    const badge = $('secBadge');
    const findingsEl = $('secFindingsContent');
    const subEl = $('secSubdomainsContent');
    const webEl = $('secWebContent');
    const dnsEl = $('secDnsContent');
    const infoEl = $('secInfoContent');

    if (!data) {
        if (badge) { badge.textContent = ''; badge.className = 'tab-badge'; }
        findingsEl.innerHTML = '<p class="status status-warn">Security audit not run. Enable "Security Audit" in the scan options.</p>';
        subEl.innerHTML = webEl.innerHTML = dnsEl.innerHTML = infoEl.innerHTML = '';
        return;
    }
    if (!data.success) {
        findingsEl.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'Security audit failed')}</p>`;
        subEl.innerHTML = webEl.innerHTML = dnsEl.innerHTML = infoEl.innerHTML = '';
        return;
    }

    // Badge = total findings count
    const findings = data.findings || [];
    if (badge) {
        if (findings.length > 0) { badge.textContent = String(findings.length); badge.className = 'tab-badge'; }
        else { badge.textContent = '0'; badge.className = 'tab-badge ok'; }
    }

    // --- Findings list ---
    const counts = data.counts || {};
    if (findings.length === 0) {
        findingsEl.innerHTML = '<div class="rec-empty">No security findings. Nice — but keep scanning regularly.</div>';
    } else {
        let html = '<div class="rec-summary">';
        SEVERITIES.forEach(s => {
            if (counts[s] > 0) html += `<span class="chip sev-${s}"><span class="chip-count">${counts[s]}</span> ${escapeHtml(s)}</span>`;
        });
        html += '</div>';
        findings.forEach(f => {
            html += `<article class="rec sev-${escapeHtml(f.severity)}">
                <div class="rec-head">${sevBadge(f.severity)}<span class="rec-category">${escapeHtml(f.category)}</span><h4>${escapeHtml(f.title)}</h4></div>
                <div class="rec-body">
                    <p>${escapeHtml(f.detail || '')}</p>
                    ${f.evidence ? `<p><strong>${escapeHtml(t('advies.evidence'))}:</strong> <code>${escapeHtml(f.evidence)}</code></p>` : ''}
                    ${f.fix ? `<p><strong>${escapeHtml(t('advies.fix'))}:</strong> ${escapeHtml(f.fix)}</p>` : ''}
                </div>
            </article>`;
        });
        findingsEl.innerHTML = html;
    }

    // --- Subdomains ---
    const subs = data.subdomains || {};
    if (subs.success) {
        let html = '';
        const takeovers = subs.takeovers || [];
        const dangling = subs.dangling || [];
        if (takeovers.length > 0) {
            html += '<div class="diag-list">';
            takeovers.forEach(t => {
                const why = t.fingerprint_match
                    ? 'the unclaimed-resource page of this service was served'
                    : 'the CNAME target returns NXDOMAIN';
                html += `<div class="diag-item" style="border-left-color:var(--red)">
                    <div class="diag-title">⚠️ ${escapeHtml(t.subdomain)} → ${escapeHtml(t.service)} (${escapeHtml(t.confidence)} confidence)</div>
                    <div class="diag-detail">Flagged because ${escapeHtml(why)}.</div>
                    <div class="diag-detail">CNAME: <code>${escapeHtml(t.cname)}</code> · target resolves: ${t.target_resolves ? 'yes' : 'no'} · fingerprint: ${t.fingerprint_match ? 'matched' : 'not matched'}${t.http_status ? ' · HTTP ' + escapeHtml(String(t.http_status)) : ''}</div>
                    <div class="diag-detail">Fix: remove this DNS record, or re-claim the resource on ${escapeHtml(t.service)}.</div>
                </div>`;
            });
            html += '</div>';
        }
        if (dangling.length > 0) {
            html += '<div class="diag-list">';
            dangling.forEach(d => {
                const detail = d.registrable === false
                    ? `CNAME: <code>${escapeHtml(d.cname)}</code> returns NXDOMAIN. Target is a ${escapeHtml(d.provider || 'provider-assigned')} name that a third party cannot re-register — a stale record to clean up, not a claimable takeover.`
                    : `CNAME: <code>${escapeHtml(d.cname)}</code> returns NXDOMAIN. The provider is not in DomainLens's signature list, so this is not confirmed claimable — but it is a stale record.`;
                html += `<div class="diag-item" style="border-left-color:var(--orange)">
                    <div class="diag-title">${escapeHtml(d.subdomain)} → dangling CNAME</div>
                    <div class="diag-detail">${detail}</div>
                    <div class="diag-detail">Fix: remove the record if the target is no longer in use.</div>
                </div>`;
            });
            html += '</div>';
        }
        if (subs.source_error) {
            // Never render a green all-clear off the back of an enumeration
            // that never happened.
            html += `<p class="status status-warn">Certificate Transparency lookup failed, so only the apex domain was checked — this is an absent answer, not a clean one.</p>`;
            html += `<p class="http-meta"><span>${escapeHtml(String(subs.source_error))}</span></p>`;
        } else if (takeovers.length === 0 && dangling.length === 0) {
            html += '<p class="status status-pass">No dangling / takeover-able subdomains detected</p>';
        }
        html += `<p class="http-meta"><span><strong>${escapeHtml(String(subs.count || 0))}</strong> subdomains checked via Certificate Transparency</span></p>`;
        if (subs.truncated) {
            html += `<p class="status status-warn">Only the first ${escapeHtml(String(subs.limit || 0))} of ${escapeHtml(String(subs.discovered_count || 0))} discovered hostnames were checked — this result does not cover the whole attack surface.</p>`;
        }
        if (subs.source_stale) {
            // crt.sh is down; this is the last answer known to be real, dated
            // so it is never mistaken for a current one.
            const when = subs.source_cached_at
                ? new Date(subs.source_cached_at).toLocaleString()
                : `${formatCacheAge(subs.source_cache_age_seconds)} ago`;
            html += `<p class="status status-warn">crt.sh is unavailable right now, so this list is the last successful lookup, from ${escapeHtml(when)}. Certificates issued since then are missing.</p>`;
            if (subs.source_outage) {
                html += `<p class="http-meta"><span>${escapeHtml(String(subs.source_outage))}</span></p>`;
            }
        } else if (subs.source_cached) {
            html += `<p class="http-meta"><span>Certificate list reused from a lookup ${escapeHtml(formatCacheAge(subs.source_cache_age_seconds))} ago rather than queried again.</span></p>`;
        }
        const list = subs.subdomains || [];
        if (list.length > 0) {
            html += '<details class="hdr-details"><summary>All discovered subdomains (' + list.length + ')</summary>';
            html += '<div class="sub-list" style="margin-top:0.5rem">';
            list.forEach(s => { html += `<span class="sub-chip">${escapeHtml(s)}</span>`; });
            html += '</div></details>';
        }
        subEl.innerHTML = html;
    } else {
        subEl.innerHTML = `<p class="status status-warn">${escapeHtml(subs.error || 'Subdomain enumeration unavailable')}</p>`;
    }

    // --- Web exposures ---
    const web = data.web_exposure || {};
    if (web.success) {
        let html = '';
        const files = web.sensitive_files || [];
        if (files.length > 0) {
            html += '<p class="status status-fail" style="margin-bottom:0.5rem">Exposed sensitive files:</p><table class="data-table">';
            files.forEach(f => { html += `<tr><th>${escapeHtml(f.path)}</th><td>HTTP ${escapeHtml(String(f.status))} · ${escapeHtml(String(f.size || '?'))} bytes</td></tr>`; });
            html += '</table>';
        } else {
            html += '<p class="status status-pass">No exposed sensitive files found</p>';
        }
        const admin = web.admin_endpoints || [];
        if (admin.length > 0) {
            html += '<p style="margin:0.75rem 0 0.4rem;font-weight:600">Reachable admin/debug endpoints:</p><table class="data-table">';
            admin.forEach(a => {
                const cls = a.status === 200 ? 'status-warn' : 'status-pass';
                html += `<tr><th>${escapeHtml(a.path)}</th><td><span class="status ${cls}">HTTP ${escapeHtml(String(a.status))}</span></td></tr>`;
            });
            html += '</table>';
        }
        // CORS
        const cors = web.cors || {};
        html += '<table class="data-table" style="margin-top:0.75rem">';
        if (cors.error) {
            html += '<tr><th>CORS Allow-Origin</th><td><span class="status status-warn">Not measured</span></td></tr>';
        } else {
            html += `<tr><th>CORS Allow-Origin</th><td>${escapeHtml(cors.allow_origin || '(none)')}${cors.reflects_origin ? ' <span class="status status-fail">reflects Origin</span>' : ''}${cors.wildcard ? ' <span class="status status-warn">wildcard</span>' : ''}</td></tr>`;
            html += `<tr><th>CORS Credentials</th><td>${cors.allow_credentials ? 'true' : 'false'}</td></tr>`;
        }
        // Methods
        const m = web.methods || {};
        if (m.error) {
            html += '<tr><th>Allowed methods</th><td><span class="status status-warn">Not measured</span></td></tr>';
        } else if (m.allow_header) {
            html += `<tr><th>Allowed methods</th><td>${escapeHtml(m.allow_header)}${m.trace_enabled ? ' <span class="status status-warn">TRACE</span>' : ''}</td></tr>`;
        }
        html += `<tr><th>security.txt</th><td><span class="status ${web.security_txt ? 'status-pass' : 'status-warn'}">${web.security_txt ? 'present' : 'missing'}</span></td></tr>`;
        html += '</table>';
        // Cookies
        const cookies = web.cookies || [];
        if (cookies.length > 0) {
            html += '<p style="margin:0.75rem 0 0.4rem;font-weight:600">Cookies:</p><table class="data-table"><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>';
            cookies.forEach(c => {
                html += `<tr><td>${escapeHtml(c.name)}</td>
                    <td>${c.secure ? '✓' : '<span class="status status-fail">✗</span>'}</td>
                    <td>${c.httponly ? '✓' : '<span class="status status-fail">✗</span>'}</td>
                    <td>${c.samesite ? escapeHtml(c.samesite) : '<span class="status status-warn">none</span>'}</td></tr>`;
            });
            html += '</tbody></table>';
        }
        webEl.innerHTML = html;
    } else {
        webEl.innerHTML = `<p class="status status-warn">${escapeHtml(web.error || 'Web exposure scan unavailable')}</p>`;
    }

    // --- DNS & mail gaps ---
    const dm = data.dns_mail || {};
    if (dm.success) {
        let html = '<table class="data-table">';
        const axfr = dm.axfr || {};
        if ((axfr.vulnerable || []).length > 0) {
            html += `<tr><th>Zone transfer (AXFR)</th><td><span class="status status-fail">VULNERABLE — ${escapeHtml(String(axfr.records_leaked))} records leaked</span></td></tr>`;
        } else {
            html += `<tr><th>Zone transfer (AXFR)</th><td><span class="status status-pass">Refused (${escapeHtml(String((axfr.tested || []).length))} NS tested)</span></td></tr>`;
        }
        const caa = dm.caa || {};
        const caaOk = caa.has_issue_tag && !((caa.non_lowercase_tags || []).length);
        let caaLabel = 'not set';
        if (caa.present) {
            caaLabel = escapeHtml((caa.records || []).join(', '));
            if (!caa.has_issue_tag) caaLabel += ' — missing issue tag';
            else if ((caa.non_lowercase_tags || []).length) caaLabel += ` — non-lowercase tag: ${escapeHtml(caa.non_lowercase_tags.join(', '))}`;
        }
        html += `<tr><th>CAA record</th><td><span class="status ${caaOk ? 'status-pass' : 'status-warn'}">${caaLabel}</span></td></tr>`;
        const tlsa = dm.tlsa || {};
        html += `<tr><th>DANE / TLSA</th><td><span class="status ${tlsa.present ? 'status-pass' : 'status-warn'}">${tlsa.present ? 'present' : 'not set'}</span></td></tr>`;
        const spf = dm.spf_lookups || {};
        html += `<tr><th>SPF DNS lookups</th><td><span class="status ${spf.over_limit ? 'status-fail' : 'status-pass'}">${escapeHtml(String(spf.count))} / 10${spf.over_limit ? ' — over limit!' : ''}</span></td></tr>`;
        const ds = dm.dmarc_subdomain || {};
        html += `<tr><th>DMARC subdomain policy</th><td>${ds.subdomain_policy ? 'sp=' + escapeHtml(ds.subdomain_policy) : 'inherits p=' + escapeHtml(ds.policy || '?')}${ds.weak_subdomain ? ' <span class="status status-warn">weaker than domain</span>' : ''}</td></tr>`;
        html += `<tr><th>Wildcard DNS</th><td><span class="status ${dm.wildcard_dns ? 'status-warn' : 'status-pass'}">${dm.wildcard_dns ? 'present' : 'none'}</span></td></tr>`;
        const hygiene = dm.txt_hygiene || {};
        const defects = hygiene.defects || [];
        html += `<tr><th>Policy TXT records</th><td>${defects.length === 0
            ? '<span class="status status-pass">no stray control characters</span>'
            : defects.map(d => `<span class="status status-fail">${escapeHtml(d.record)}: ${escapeHtml((d.problems || []).join('; '))}</span>`).join('<br>')}</td></tr>`;
        html += '</table>';
        if (defects.length) {
            html += `<p class="http-meta"><span>A control character (usually a line break pasted along with the value) makes the record invalid to strict parsers, so the policy silently stops applying — nothing in a DNS panel shows it.</span></p>`;
        }
        dnsEl.innerHTML = html;
    } else {
        dnsEl.innerHTML = `<p class="status status-warn">${escapeHtml(dm.error || 'DNS/mail gap scan unavailable')}</p>`;
    }

    // --- Info disclosure ---
    const info = data.info_disclosure || {};
    if (info.success) {
        let html = '';
        const techs = info.technologies || [];
        if (techs.length > 0) {
            html += '<div class="infra-badges">';
            techs.forEach(t => { html += `<span class="infra-badge" style="border-color:var(--border);color:var(--text)">${escapeHtml(t)}</span>`; });
            html += '</div>';
        }
        const leaks = info.version_leaks || [];
        if (leaks.length > 0) {
            html += '<p class="status status-warn" style="margin:0.5rem 0">Version numbers disclosed:</p><table class="data-table">';
            leaks.forEach(l => { html += `<tr><th>${escapeHtml(l.header)}</th><td>${escapeHtml(l.value)}</td></tr>`; });
            html += '</table>';
        } else {
            html += '<p class="status status-pass">No precise version numbers leaked</p>';
        }
        const disc = info.disclosed_headers || {};
        const dk = Object.keys(disc);
        if (dk.length > 0) {
            html += '<details class="hdr-details"><summary>Disclosed identifiers (' + dk.length + ')</summary><table class="data-table" style="margin-top:0.5rem">';
            dk.forEach(k => { html += `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(disc[k])}</td></tr>`; });
            html += '</table></details>';
        }
        html += knownVulnerabilitiesHtml(info);
        // A redirect to another domain ends on another server: what it shows
        // is that domain's, not this one's, so it stands apart.
        const to = info.redirect;
        if (to) {
            html += `<p class="ct-desc" style="margin-top:0.75rem"><span>This domain redirects to</span> <code>${escapeHtml(to.domain)}</code>. `
                + '<span>The identifiers above come from the server of this domain itself. The server it redirects to shows:</span></p>'
                + '<table class="data-table">';
            [['Server', to.server], ['X-Powered-By', to.powered_by], ['Meta generator', to.generator]]
                .filter(([, v]) => v).forEach(([k, v]) => { html += `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`; });
            (to.advisories || []).forEach(a => {
                html += `<tr><th>${escapeHtml(a.name)}</th><td>${escapeHtml(a.reason)}</td></tr>`;
            });
            if (!to.server && !to.powered_by && !to.generator && !(to.advisories || []).length) {
                html += '<tr><td colspan="2" class="muted">No software or version shown.</td></tr>';
            }
            html += '</table>';
        }
        infoEl.innerHTML = html;
    } else {
        infoEl.innerHTML = `<p class="status status-warn">${escapeHtml(info.error || 'Info disclosure scan unavailable')}</p>`;
    }
}

// What the version checks said about the domain's own server: every rule
// whose software was seen and the known-CVE comparison per product, or that
// the comparison is off. Only the findings showed them, so a site with a
// hidden version looked as if nothing had been checked.
const KNOWN_VULN_STATE = {
    vulnerable: ['status-fail', 'Vulnerable'],
    cannot_tell: ['status-warn', 'Cannot tell from outside'],
    fixed: ['status-pass', 'Has the fix'],
    not_affected: ['status-pass', 'Not affected'],
    no_known_cves: ['status-pass', 'No known CVEs'],
    unmeasured: ['status-warn', 'CVE data not current'],
};

function knownVulnerabilitiesHtml(info) {
    const rules = info.advisories || [];
    const cves = Array.isArray(info.cves) ? info.cves : [];
    if (info.cves === undefined && !rules.length) return '';   // a scan stored before the checks
    const badge = state => {
        const [cls, label] = KNOWN_VULN_STATE[state] || KNOWN_VULN_STATE.cannot_tell;
        return `<span class="status ${cls}">${escapeHtml(label)}</span>`;
    };
    let rows = rules.map(a => `<tr><th>${escapeHtml(a.name)}</th><td>${badge(a.verdict)}</td>`
        + `<td><span>${escapeHtml(a.reason || '')}</span></td></tr>`).join('');
    rows += cves.map(a => {
        const state = a.state === 'unmeasured' && !a.version ? 'cannot_tell' : a.state;
        const ids = (a.cves || []).slice(0, 8).map(c => c.cve + (c.kev ? ' (KEV)' : '')).join(', ');
        return `<tr><th><span>Known CVEs:</span> <span translate="no">${escapeHtml(a.product)}</span></th><td>${badge(state)}</td>`
            + `<td><span>${escapeHtml(a.reason || '')}</span>${ids ? `<div class="ct-desc" translate="no">${escapeHtml(ids)}</div>` : ''}</td></tr>`;
    }).join('');
    let note = '';
    if (info.cves === null) {
        note = '<p class="ct-desc">Known CVEs (NVD): switched off, so not compared. An administrator switches it on under Admin → Settings → CVE data.</p>';
    } else if (!rules.length && !cves.length) {
        note = '<p class="ct-desc">None of the software the version checks look for was seen: PHP, nginx, Apache HTTP Server, lighttpd, OpenSSL, WordPress, Drupal and the software of the rules.</p>';
    }
    return '<h4 style="margin-top:0.75rem">Known vulnerabilities</h4>'
        + (rows ? `<table class="data-table"><tr><th>Check</th><th>Result</th><th>Why</th></tr>${rows}</table>` : '')
        + note
        + (cves.length ? '<p class="ct-desc">This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>' : '');
}

// ===== NCSC TLS Guidelines 2025-05 =====
function ncscLevelBadge(level) {
    const map = {
        good: 'badge-pass',
        sufficient: 'badge-info',
        phased_out: 'badge-warn',
        insufficient: 'badge-fail',
        unknown: 'badge-warn',
    };
    return map[level] || 'badge-warn';
}

function renderNcscTls(data) {
    const el = $('ncscTlsContent');
    if (!el) return;
    if (!data || !data.success) {
        el.innerHTML = `<p class="status status-fail">${escapeHtml(data?.error || 'NCSC TLS assessment not available')}</p>`;
        return;
    }

    const summary = data.cipher_summary || {};
    let html = `
        <div class="ncsc-summary">
            <div class="ncsc-overall">
                <span class="badge ${ncscLevelBadge(data.overall_level)}">${escapeHtml(data.overall_label || data.overall_level)}</span>
                <span class="ncsc-meta">${data.pass ? 'Compliant (no Insufficient settings)' : 'Non-compliant'}</span>
            </div>
            <p class="ncsc-guideline">
                <a href="${escapeHtml(data.guideline_url || '#')}" target="_blank" rel="noopener">
                    ${escapeHtml(data.guideline || 'NCSC TLS Security Guidelines 2025-05')}
                </a>
            </p>
            <div class="cipher-summary">
                <span class="cipher-stat cipher-strong"><strong>${summary.good || 0}</strong> good</span>
                <span class="cipher-stat cipher-acceptable"><strong>${summary.sufficient || 0}</strong> sufficient</span>
                <span class="cipher-stat cipher-weak"><strong>${summary.phased_out || 0}</strong> phase-out</span>
                <span class="cipher-stat cipher-insecure"><strong>${summary.insufficient || 0}</strong> insufficient</span>
            </div>
        </div>`;

    if (data.compression) {
        html += `<p><strong>TLS compression:</strong>
            <span class="badge ${ncscLevelBadge(data.compression.level)}">${escapeHtml(data.compression.label || '')}</span>
            ${data.compression.enabled ? ' (enabled)' : ' (disabled)'}
        </p>`;
    }

    if (data.certificate && data.certificate.evaluated) {
        html += `<p><strong>Certificate key:</strong>
            <span class="badge ${ncscLevelBadge(data.certificate.level)}">${escapeHtml(data.certificate.label || '')}</span>
            ${escapeHtml(data.certificate.detail || '')}
        </p>`;
    }

    html += '<p class="login-hint ncsc-where">The NCSC level of each cipher suite and the cipher order are under Cipher Suites, '
        + 'the level of each protocol under Protocol Support. What to change is in Advice.</p>';

    el.innerHTML = html;
}

// ===== HTTP Deep Analysis =====
const INFRA_COLORS = {
    'Azure Front Door': '#0078d4',
    'Azure App Service': '#0078d4',
    'Azure (IP range)': '#0078d4',
    'Cloudflare': '#f38020',
    'AWS CloudFront': '#ff9900',
    'AWS ALB': '#ff9900',
    'Fastly': '#ff282d',
    'Akamai': '#009bde',
    'Microsoft IIS': '#5c2d91',
    'nginx': '#009900',
    'Apache': '#d22128',
};

function infraColor(name) {
    for (const [key, color] of Object.entries(INFRA_COLORS)) {
        if (name.startsWith(key)) return color;
    }
    return '#7c8299';
}

const DIAG_ICONS = {
    app_deny: '🚫', azure_waf: '🛡️', azure_fd_403: '☁️', azure_app_svc: '☁️',
    azure_appgw_waf: '🛡️', cf_waf: '🛡️', cf_403: '☁️',
    auth_required: '🔑', method_not_allowed: '⛔', rate_limited: '⏱️', generic_403: '❓',
};

function renderHttpDeep(data) {
    const el = $('httpDeepContent');
    const card = $('httpDeepCard');
    if (!data) {
        card.style.display = 'none';
        return;
    }
    card.style.display = '';

    if (!data.success) {
        el.innerHTML = `<p class="status status-warn">HTTP analysis not available</p>`;
        return;
    }

    let html = '';

    // Infrastructure badges
    const infra = data.infrastructure || [];
    if (infra.length > 0) {
        html += '<div class="infra-badges">';
        infra.forEach(d => {
            const color = infraColor(d.name);
            const conf = d.confidence === 'high' ? '' : ' (probable)';
            html += `<span class="infra-badge" style="background:${escapeHtml(color)}22;border-color:${escapeHtml(color)};color:${escapeHtml(color)}">${escapeHtml(d.name)}${escapeHtml(conf)}</span>`;
        });
        html += '</div>';
    }

    // Resolved IP & CNAME chain
    html += '<div class="http-meta">';
    if (data.resolved_ip) html += `<span>IP: <code>${escapeHtml(data.resolved_ip)}</code></span>`;
    if (data.cname_chain && data.cname_chain.length > 0) {
        html += `<span>CNAME chain: <code>${data.cname_chain.map(escapeHtml).join(' → ')}</code></span>`;
    }
    html += '</div>';

    // Redirect chain
    const chain = data.redirect_chain || [];
    if (chain.length > 0) {
        html += '<div class="redirect-chain">';
        chain.forEach((step, i) => {
            const cls = step.status >= 400 ? 'status-fail' : step.status >= 300 ? 'status-warn' : 'status-pass';
            const arrow = i < chain.length - 1 ? '<span class="chain-arrow">→</span>' : '';
            html += `<span class="chain-step"><span class="status ${cls}"></span><span class="chain-status">${escapeHtml(String(step.status))}</span> <span class="chain-url">${escapeHtml(step.url)}</span></span>${arrow}`;
        });
        html += '</div>';
    }

    // 4xx diagnostic hints
    const diags = data.diagnostics || [];
    if (diags.length > 0) {
        html += '<div class="diag-list">';
        diags.forEach(d => {
            const icon = DIAG_ICONS[d.type] || 'ℹ️';
            html += `<div class="diag-item">
                <div class="diag-title">${icon} ${escapeHtml(d.title)}</div>
                <div class="diag-detail">${escapeHtml(d.detail)}</div>
                <div class="diag-action"><strong>${escapeHtml(t('advies.action'))}:</strong> ${escapeHtml(d.action)}</div>
            </div>`;
        });
        html += '</div>';
    }

    // Notable (curated) response headers — the ones our detection logic uses
    const notable = data.notable_headers || {};
    const notableKeys = Object.keys(notable);
    if (notableKeys.length > 0) {
        html += '<div class="hdr-key-indicators">';
        html += '<div class="hdr-section-label">Key indicators</div>';
        html += '<table class="data-table">';
        notableKeys.forEach(k => {
            html += `<tr><th>${escapeHtml(k)}</th><td style="font-size:0.8rem;word-break:break-all">${escapeHtml(notable[k])}</td></tr>`;
        });
        html += '</table></div>';
    }

    // Full raw header dump — always available even when detection finds nothing
    const all = data.all_headers || {};
    const allKeys = Object.keys(all);
    if (allKeys.length > 0) {
        html += '<details class="hdr-details"><summary>All response headers (' + allKeys.length + ')</summary>';
        html += '<table class="data-table" style="margin-top:0.5rem">';
        allKeys.forEach(k => {
            html += `<tr><th>${escapeHtml(k)}</th><td style="font-size:0.8rem;word-break:break-all">${escapeHtml(all[k])}</td></tr>`;
        });
        html += '</table></details>';
    }

    if (notableKeys.length === 0 && allKeys.length === 0) {
        html += '<p class="status status-warn">No response headers captured</p>';
    }

    el.innerHTML = html;
}

// ===== HTTPS Redirect =====
function renderHttpsRedirect(data) {
    const el = $('httpsContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (data.error) {
        el.innerHTML = `<p class="status status-warn">${escapeHtml(data.error)}</p>`;
        return;
    }
    const cls = data.pass ? 'status-pass' : 'status-fail';
    let html = `<p class="status ${cls}">${data.redirects ? 'HTTP redirects to HTTPS' : 'No HTTPS redirect'}</p>`;
    if (data.redirects) {
        html += `<table class="data-table">
            <tr><th>Status</th><td>${escapeHtml(String(data.status_code))} (${data.permanent ? 'Permanent' : 'Temporary'})</td></tr>
            <tr><th>Location</th><td>${escapeHtml(data.location)}</td></tr>
        </table>`;
    }
    el.innerHTML = html;
}

// ===== HTTP Headers =====
function renderHeaders(data) {
    const el = $('headersContent');
    if (!data || !data.success) {
        // Not measured, not a defect of the site: amber, not red.
        el.innerHTML = `<p class="status status-warn">${escapeHtml(data?.error || 'Headers check failed')}</p>`;
        return;
    }

    const score = data.score;
    const barColor = score >= 70 ? 'var(--green)' : score >= 40 ? 'var(--orange)' : 'var(--red)';

    let html = `<div class="header-bar">
        <span style="font-weight:600">${escapeHtml(String(score))}%</span>
        <div class="progress-bar"><div class="progress-fill" style="width:${score}%;background:${barColor}"></div></div>
    </div>`;

    if (data.server) {
        html += `<p style="font-size:0.82rem;color:var(--text-muted);margin-bottom:0.75rem">Server: ${escapeHtml(data.server)}</p>`;
    }

    html += '<table class="data-table">';
    for (const [hdr, val] of Object.entries(data.headers_found || {})) {
        html += `<tr><th><span class="status status-pass"></span> ${escapeHtml(hdr)}</th><td style="font-size:0.8rem">${escapeHtml(val)}</td></tr>`;
    }
    for (const hdr of (data.headers_missing || [])) {
        html += `<tr><th><span class="status status-fail"></span> ${escapeHtml(hdr)}</th><td style="color:var(--text-muted)">Not set</td></tr>`;
    }
    html += '</table>';

    // A Report-Only policy is a staged change, so show what it would alter
    // rather than leaving the work-in-progress invisible.
    const delta = data.csp_delta || {};
    if (delta.has_report_only) {
        const fmt = entries => (entries || [])
            .map(e => `<code>${escapeHtml(e.directive)}</code> ${escapeHtml((e.sources || []).join(' '))}`)
            .join(', ');
        html += '<p style="margin:0.9rem 0 0.35rem;font-weight:600">CSP Report-Only (staged)</p>';
        if (delta.identical) {
            html += '<p class="status status-warn">Identical to the enforced policy — it can only report violations you already block.</p>';
        } else {
            html += '<table class="data-table">';
            if ((delta.stricter || []).length) {
                html += `<tr><th>Would stop allowing</th><td style="font-size:0.8rem">${fmt(delta.stricter)}</td></tr>`;
            }
            if ((delta.looser || []).length) {
                html += `<tr><th>Would start allowing</th><td style="font-size:0.8rem">${fmt(delta.looser)}</td></tr>`;
            }
            if ((delta.added_directives || []).length) {
                html += `<tr><th>Adds directive</th><td style="font-size:0.8rem">${fmt(delta.added_directives)}</td></tr>`;
            }
            if ((delta.removed_directives || []).length) {
                html += `<tr><th>Drops directive</th><td style="font-size:0.8rem">${fmt(delta.removed_directives)}</td></tr>`;
            }
            html += '</table>';
            html += '<p class="http-meta"><span>Nothing is blocked by this — it only reports. Check the reporting endpoint in the policy (e.g. uriports) for report-only violations before promoting it to the enforced header.</span></p>';
        }
    }
    el.innerHTML = html;
}

// ===== IPv6 =====
function renderIpv6(data) {
    const el = $('ipv6Content');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }

    let html = '<table class="data-table">';
    const aaaaText = (data.aaaa_records || []).map(escapeHtml).join(', ') || 'None';
    html += `<tr><th>Web (AAAA)</th><td><span class="status ${data.web_pass ? 'status-pass' : 'status-fail'}">${aaaaText}</span></td></tr>`;

    if (data.mx_ipv6 && Object.keys(data.mx_ipv6).length > 0) {
        const mxText = Object.entries(data.mx_ipv6)
            .map(([h, ips]) => `${escapeHtml(h)}: ${ips.map(escapeHtml).join(', ')}`)
            .join('<br>');
        html += `<tr><th>Mail IPv6</th><td><span class="status status-pass">${mxText}</span></td></tr>`;
    } else {
        html += `<tr><th>Mail IPv6</th><td><span class="status status-fail">No mail server IPv6</span></td></tr>`;
    }

    if (data.ns_ipv6 && Object.keys(data.ns_ipv6).length > 0) {
        const nsText = Object.entries(data.ns_ipv6)
            .map(([h, ips]) => `${escapeHtml(h)}: ${ips.map(escapeHtml).join(', ')}`)
            .join('<br>');
        html += `<tr><th>NS IPv6</th><td><span class="status status-pass">${nsText}</span></td></tr>`;
    } else {
        html += `<tr><th>NS IPv6</th><td><span class="status status-fail">No nameserver IPv6</span></td></tr>`;
    }
    html += '</table>';
    el.innerHTML = html;
}

// ===== Blacklist =====
function renderBlacklist(data) {
    const el = $('blacklistContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (data.error) {
        el.innerHTML = `<p class="status status-warn">${escapeHtml(data.error)}</p>`;
        return;
    }

    let html = '';
    if (data.ip) html += `<p style="font-size:0.82rem;color:var(--text-muted);margin-bottom:0.75rem">IP: ${escapeHtml(data.ip)}</p>`;

    if (data.spamhaus_dqs === false) {
        const spamhausMsg = t('results.spamhaus_not_checked').replace('SPAMHAUS_DQS_KEY', '<code>SPAMHAUS_DQS_KEY</code>');
        html += `<p class="status status-warn" style="margin-bottom:0.75rem">${spamhausMsg} — see <a href="/admin/settings">Settings → Optional API keys</a>.</p>`;
    }

    // Clean only on the lists that answered: a list that did not is named
    // as not checked, never counted among the clean ones.
    const unmeasured = data.unmeasured || [];
    const noneAsked = !data.is_listed && data.measured === 0;
    const cls = data.is_listed ? 'status-fail' : (noneAsked ? 'status-warn' : 'status-pass');
    const msg = data.is_listed ? `Listed on ${data.listed.length} blacklist(s)!`
        : noneAsked ? 'Not measured: no blocklist could be asked'
        : unmeasured.length ? `Not listed on the ${(data.clean || []).length} blocklist(s) that answered`
        : 'Clean - not listed on any blacklist';
    html += `<p class="status ${cls}" style="margin-bottom:0.75rem">${escapeHtml(msg)}</p>`;

    // The IP threat lists fetched from their maintainers (ip_lists.py).
    const lists = data.ip_lists;
    if (lists && lists.state === 'listed') {
        html += `<p class="status status-fail" style="margin-bottom:0.5rem">${escapeHtml(`On ${lists.lists.length} IP threat list(s)`)}</p><div class="bl-list">`
            + lists.lists.map(l => `<div class="bl-item"><span class="status status-fail"></span> ${escapeHtml(l.source)}`
                + `${l.detail ? ` <span class="muted">${escapeHtml(l.detail)}</span>` : ''}`
                + `${l.credit ? ` <span class="muted">· ${escapeHtml(l.credit)}</span>` : ''}</div>`).join('') + '</div>';
    } else if (lists && lists.state === 'not_listed') {
        html += `<p class="status status-pass" style="margin-bottom:0.75rem">${escapeHtml('Not on the IP threat lists')}</p>`;
    } else if (lists && lists.state === 'not_checked') {
        html += `<p class="status status-warn" style="margin-bottom:0.75rem">${escapeHtml('No IP threat list has been downloaded yet.')}</p>`;
    }

    html += '<div class="bl-list">';
    for (const bl of (data.listed || [])) {
        html += `<div class="bl-item"><span class="status status-fail"></span> ${escapeHtml(bl)}</div>`;
    }
    for (const bl of (data.clean || [])) {
        html += `<div class="bl-item"><span class="status status-pass"></span> ${escapeHtml(bl)}</div>`;
    }
    for (const bl of unmeasured) {
        html += `<div class="bl-item" title="Did not answer, or did not list its test address"><span class="status status-warn"></span> ${escapeHtml(bl)} <span class="muted">not checked</span></div>`;
    }
    // The PBL is policy, not reputation: named, never counted as a listing.
    for (const bl of (data.policy || [])) {
        html += `<div class="bl-item"><span class="status status-pass"></span> ${escapeHtml(bl)} <span class="muted">end-user range (PBL)</span></div>`;
    }
    html += '</div>';
    if ((data.policy || []).length) html += `<p class="ct-desc">${escapeHtml('End-user range (Spamhaus PBL): this address should not send mail directly to other mail servers, like most home and office connections. It is not a reputation listing.')}</p>`;
    el.innerHTML = html;
}

// ===== Recommendations =====
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function defaultRetest(category, title, domain) {
    const target = domain || 'the domain';
    const cat = (category || '').toLowerCase();
    const titleL = (title || '').toLowerCase();
    if (cat.includes('ncsc') || cat === 'tls' || titleL.includes('cipher') || titleL.includes('hsts')) {
        return `Re-run DomainLens SSL/TLS (+ NCSC) for \`${target}\`. Cross-check https://internet.nl/site/${target}/ from NL/DE/BE if geo-restricted.`;
    }
    if (cat === 'email') {
        return `After DNS TTL, re-scan \`${target}\` in DomainLens E-mail Security (and optionally internet.nl mail).`;
    }
    if (cat === 'dns') {
        return `Re-scan \`${target}\` in DomainLens DNS/DNSSEC after propagation (\`dig +dnssec\`).`;
    }
    if (cat === 'web') {
        return `Re-run DomainLens Web Security for \`${target}\`; confirm with curl -sI from an allowed region.`;
    }
    return `Re-run a full DomainLens scan for \`${target}\` and confirm this advies item is gone.`;
}

function generateRecommendations(data) {
    const recs = [];
    const domain = data.domain;
    const add = (severity, category, title, problem, fix, reference, retest) => {
        const r = {
            severity,
            category,
            title,
            problem,
            fix,
            retest: retest || defaultRetest(category, title, domain),
        };
        if (reference) r.reference = reference;
        recs.push(r);
    };

    if (data.dnssec && !data.dnssec.signed) {
        add('medium', 'DNS', 'DNSSEC not configured',
            'DNSSEC is not fully set up. Responses cannot be cryptographically verified.',
            'Enable DNSSEC at your DNS provider. Publish a DS record at the registrar.');
    }

    if (data.spf && !data.spf.found) {
        add('high', 'Email', 'SPF record missing',
            'Anyone can spoof mail from this domain.',
            'Publish a TXT record: v=spf1 include:_spf.yourprovider.com -all');
    } else if (data.spf && data.spf.found && !data.spf.strict) {
        add('medium', 'Email', 'SPF is not strict',
            'SPF ends with ~all or ?all, so spoofed mail may still be accepted.',
            'After verifying sending sources, tighten to -all.');
    }

    if (data.dmarc && !data.dmarc.found) {
        add('high', 'Email', 'DMARC missing',
            'No DMARC policy is published.',
            'Publish _dmarc TXT: v=DMARC1; p=none; rua=mailto:dmarc@yourdomain; then move to quarantine/reject.');
    } else if (data.dmarc && data.dmarc.policy === 'none') {
        add('medium', 'Email', 'DMARC policy is p=none',
            'DMARC is only in monitor mode; spoofed mail is not blocked.',
            'After reviewing aggregate reports, change to p=quarantine or p=reject.');
    }

    if (data.dkim && !data.dkim.found) {
        add('medium', 'Email', 'No DKIM selectors detected',
            'Mail from this domain may not be DKIM-signed.',
            'Enable DKIM at your mail provider and publish the public key as <selector>._domainkey.');
    }

    if (data.mta_sts && !data.mta_sts.found) {
        add('low', 'Email', 'MTA-STS not configured',
            'Inbound mail may be delivered over insecure TLS.',
            'Publish _mta-sts TXT and host the policy at https://mta-sts.yourdomain/.well-known/mta-sts.txt.');
    }

    if (data.tlsrpt && !data.tlsrpt.found) {
        add('low', 'Email', 'TLS-RPT not configured',
            'No reporting of TLS failures on inbound mail.',
            'Publish _smtp._tls TXT: v=TLSRPTv1; rua=mailto:tls-reports@yourdomain.');
    }

    if (data.tls_deep && data.tls_deep.success) {
        const tls = data.tls_deep;
        if (['D','F','T'].includes(tls.grade)) {
            add('critical', 'TLS', 'Poor TLS grade (' + tls.grade + ')',
                'Connections are exposed to known attacks.',
                'Disable obsolete protocols, remove weak ciphers, install a trusted certificate, enable HSTS.',
                'https://ssl-config.mozilla.org/');
        }
        const protos = {};
        (tls.protocols || []).forEach(p => { protos[p.name] = p.supported; });
        if (protos['TLS 1.0']) add('high', 'TLS', 'TLS 1.0 enabled', 'TLS 1.0 is deprecated and vulnerable to BEAST.', 'Disable TLS 1.0 in the web server config.');
        if (protos['TLS 1.1']) add('high', 'TLS', 'TLS 1.1 enabled', 'TLS 1.1 is deprecated (RFC 8996).', 'Require TLS 1.2 as a minimum.');
        if (!protos['TLS 1.3']) add('low', 'TLS', 'TLS 1.3 not available', 'Missing performance and security benefits of TLS 1.3.', 'Upgrade OpenSSL and enable TLS 1.3.');

        const cs = tls.cipher_summary || {};
        if ((cs.weak||0) + (cs.insecure||0) > 0) {
            add('high', 'TLS', 'Weak ciphers accepted',
                (cs.weak||0) + ' weak and ' + (cs.insecure||0) + ' insecure cipher suites are accepted.',
                'Restrict to modern AEAD suites (ECDHE-*-GCM, CHACHA20).',
                'https://ssl-config.mozilla.org/');
        }
        if (cs.total > 0 && cs.forward_secrecy < cs.total) {
            add('medium', 'TLS', 'Forward secrecy not universal',
                'Some cipher suites lack forward secrecy.',
                'Only allow ECDHE/DHE cipher suites.');
        }
        if (tls.tls_compression) {
            add('high', 'TLS', 'TLS compression enabled (CRIME)',
                'Server vulnerable to the CRIME attack.',
                'Disable TLS compression.');
        }
        if (!tls.ocsp_stapling) {
            add('low', 'TLS', 'OCSP stapling disabled',
                'Clients may query the CA directly (slower, privacy leak).',
                'Enable OCSP stapling in your web server.');
        }
        const hsts = tls.hsts || {};
        if (!hsts.enabled) {
            add('medium', 'TLS', 'HSTS missing',
                'First-visit downgrade attacks are possible.',
                'Return Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.',
                'https://hstspreload.org/');
        }
        const cert = tls.certificate || {};
        if (cert.expired) {
            add('critical', 'Certificate', 'Certificate expired',
                'Browsers block access.',
                'Renew immediately and automate with ACME.');
        } else if (cert.days_until_expiry !== undefined && cert.days_until_expiry < 30) {
            add('high', 'Certificate', 'Certificate expires soon',
                'Certificate expires in ' + cert.days_until_expiry + ' days.',
                'Renew now and automate renewals.');
        }
        if (cert.self_signed) {
            add('high', 'Certificate', 'Self-signed certificate',
                'Browsers show warnings.',
                'Use a trusted CA (e.g. Let\'s Encrypt).');
        }
    }

    // Only a measured "no": an unverified redirect (pass null) is not a defect.
    if (data.https_redirect && data.https_redirect.pass === false) {
        add('high', 'Web', 'HTTP does not redirect to HTTPS',
            'Plain HTTP exposes users to MITM.',
            'Force a 301 redirect from HTTP to HTTPS.');
    }

    if (data.http_headers && data.http_headers.success) {
        const missing = data.http_headers.headers_missing || [];
        if (missing.length > 0) {
            const sev = missing.length >= 4 ? 'medium' : 'low';
            add(sev, 'Web', missing.length + ' security header(s) missing',
                'Recommended HTTP security headers are not set.',
                'Add: ' + missing.join(', '),
                'https://owasp.org/www-project-secure-headers/');
        }
    }

    if (data.ipv6 && !data.ipv6.has_ipv6) {
        add('low', 'Network', 'No IPv6 (AAAA) record',
            'IPv6-only clients cannot reach the domain.',
            'Publish AAAA records for your web server.');
    }

    if (data.blacklist && data.blacklist.is_listed) {
        add('critical', 'Network', 'IP listed on DNSBL',
            'Listed on: ' + (data.blacklist.listed || []).join(', '),
            'Investigate the cause and request delisting after remediation.');
    }

    if (data.osint && data.osint.summary) {
        if (data.osint.summary.listed_in_threat_feeds) {
            add('critical', 'OSINT', 'Domain appears in open threat feeds',
                'ThreatFox / URLhaus / OTX returned indicators for this domain.',
                'Investigate compromise or abuse, then clean up and request delisting.');
        }
        if ((data.osint.summary.subdomain_count || 0) >= 25) {
            add('medium', 'OSINT', 'Large Certificate Transparency footprint',
                data.osint.summary.subdomain_count + ' related hostnames found in CT logs.',
                'Inventory and retire unused hostnames to reduce attack surface.');
        }
    }

    const risky = {21:'FTP unencrypted', 23:'Telnet unencrypted', 3306:'MySQL public', 3389:'RDP exposed', 5432:'PostgreSQL public'};
    if (data.ports && data.ports.open) {
        data.ports.open.forEach(p => {
            if (risky[p.port]) {
                add('high', 'Network', 'Risky port ' + p.port + '/' + p.service + ' open',
                    risky[p.port],
                    'Close the port on the public interface or restrict via firewall/VPN.');
            }
        });
    }

    // Security audit findings (from the backend) fold straight into the list
    if (data.security && data.security.findings) {
        data.security.findings.forEach(f => {
            let problem = f.detail || '';
            if (f.evidence) problem += ' (Evidence: ' + f.evidence + ')';
            add(f.severity || 'info', f.category || 'Security',
                f.title || 'Security finding', problem,
                f.fix || 'Review and remediate this finding.');
        });
    }

    recs.sort((a,b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
    return recs;
}

// The advice as listed, and the scan it came from: the plan above the list,
// the cards in the tabs and the raw output all point into it.
let adviceRecs = [];
let adviceData = null;

function renderRecommendations(data) {
    const el = $('recommendationsContent');
    const recs = Array.isArray(data.recommendations) && data.recommendations.length
        ? data.recommendations
        : generateRecommendations(data);
    adviceRecs = recs;
    adviceData = data;
    const badge = $('recBadge');

    // Accepted risks are listed but not counted: that decision is made and
    // dated, and counting it would keep the badge alarming about it.
    const counts = {critical:0,high:0,medium:0,low:0,info:0};
    let acceptedCount = 0;
    recs.forEach(r => { if (r.accepted) acceptedCount++; else counts[r.severity]++; });

    const total = recs.length - acceptedCount;
    if (total === 0) {
        badge.textContent = '0';
        badge.className = 'tab-badge ok';
    } else {
        badge.textContent = String(total);
        badge.className = 'tab-badge';
    }

    if (recs.length === 0) {
        el.innerHTML = `<div class="rec-empty">${escapeHtml(t('advies.empty'))}</div>`;
        return;
    }

    let summary = '<div class="rec-summary">';
    SEVERITIES.forEach(s => {
        if (counts[s] > 0) {
            summary += `<span class="chip sev-${s}"><span class="chip-count">${counts[s]}</span> ${escapeHtml(s)}</span>`;
        }
    });
    if (acceptedCount > 0) {
        summary += `<span class="chip rec-accepted-chip"><span class="chip-count">${acceptedCount}</span> ${escapeHtml(t('advies.accepted'))}</span>`;
    }
    summary += '</div>';

    // Only an admin may accept a risk; the server says so on the container.
    const canAccept = el.dataset.canAccept === '1' && data.domain;
    let html = summary;
    recs.forEach((r, i) => {
        const retest = r.retest || defaultRetest(r.category, r.title, data.domain);
        const accepted = r.accepted
            ? `<p class="rec-accepted"><strong>${escapeHtml(t('advies.accepted'))}</strong> ${escapeHtml(t('advies.accepted_until'))} ${escapeHtml(r.accepted.expires_on || '')} · ${escapeHtml(t('advies.accepted_by'))}: ${escapeHtml(r.accepted.owner || '')} — ${escapeHtml(r.accepted.reason || '')}</p>`
            : canAccept && r.finding_key && r.severity !== 'info'
                ? `<p><a class="btn-ghost-sm" href="/admin/risks?domain=${encodeURIComponent(data.domain)}&finding=${encodeURIComponent(r.finding_key)}#finding">${escapeHtml(t('advies.accept'))}</a></p>`
                : '';
        html += `<article class="rec sev-${escapeHtml(r.severity)}${r.accepted ? ' rec-is-accepted' : ''}" id="rec-${i}">
            <div class="rec-head">
                <span class="rec-badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity.toUpperCase())}</span>
                <span class="rec-category">${escapeHtml(r.category)}</span>
                <h4>${escapeHtml(r.title)}</h4>
            </div>
            <div class="rec-body">
                ${accepted}
                <p><strong>${escapeHtml(t('advies.problem'))}:</strong> ${escapeHtml(r.problem)}</p>
                ${adviceEvidenceHtml(r, i)}
                <div class="rec-advies">
                    <p><strong>${escapeHtml(t('advies.fix'))}:</strong> ${escapeHtml(r.fix)}</p>
                    <p><strong>${escapeHtml(t('advies.retest'))}:</strong> ${escapeHtml(retest)}</p>
                </div>
                ${r.reference ? `<p><strong>${escapeHtml(t('advies.reference'))}:</strong> <a href="${escapeHtml(r.reference)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.reference)}</a></p>` : ''}
            </div>
        </article>`;
    });

    el.innerHTML = html;
    el.querySelectorAll('.rec-measured-open').forEach(btn => btn.addEventListener('click', () => {
        const detail = adviceAnchor(adviceRecs[Number(btn.dataset.rec)]);
        if (detail) openScoreDetail(detail);
    }));
    el.querySelectorAll('details.rec-raw').forEach(box => box.addEventListener('toggle', () => fillRawOutput(box)));
}

// What the scan measured for one item: the lines the server picked out, a
// way to the card that shows the whole measurement, and the check's raw
// output. An item without picked-out lines says so instead of showing none.
function adviceEvidenceHtml(r, i) {
    const sources = (r.sources || []).filter(s => adviceData && adviceData[s] != null);
    const lines = Array.isArray(r.evidence) ? r.evidence : [];
    if (!lines.length && !sources.length) return '';
    const detail = adviceAnchor(r);
    let html = '<div class="rec-measured"><p class="rec-measured-head"><strong>What the scan measured</strong></p>';
    html += lines.length
        ? `<ul class="rec-measured-lines">${lines.map(l => `<li><code>${escapeHtml(l)}</code></li>`).join('')}</ul>`
        : '<p class="muted">No summary for this item; the raw output of the check is below.</p>';
    html += '<div class="rec-measured-actions">';
    if (detail) {
        html += `<button type="button" class="btn-ghost-sm rec-measured-open" data-rec="${i}">${escapeHtml('Open in ' + detail.label)}</button>`;
    }
    if (sources.length) {
        html += `<details class="rec-raw" data-sources="${escapeHtml(sources.join(','))}"><summary>Raw output of the check</summary></details>`;
    }
    html += '</div></div>';
    return html;
}

// Filled when opened: a full TLS result is long, and most are never read.
function fillRawOutput(box) {
    if (!box.open || box.dataset.filled) return;
    box.dataset.filled = '1';
    box.dataset.sources.split(',').forEach(source => {
        const head = document.createElement('p');
        head.className = 'rec-raw-source';
        head.textContent = source;
        const pre = document.createElement('pre');
        pre.className = 'rec-raw-json';
        pre.textContent = JSON.stringify(adviceData ? adviceData[source] : null, null, 2);
        box.append(head, pre);
    });
}

// The card that shows the measurement an item rests on. A TLS result fills
// several cards, so the item's subject picks the one.
function adviceAnchor(r) {
    if (!r) return null;
    const source = (r.sources || [])[0];
    if (!source) return null;
    const title = String(r.title || '').toLowerCase();
    const check = String(r.check || '');
    let id = null;
    if (source === 'tls_deep' || source === 'ncsc_tls') {
        if (/cipher|forward secrecy/.test(title) || check.startsWith('cipher-')) id = 'tlsCipherCard';
        else if (/tls 1\.[0-3]/.test(title) || check.startsWith('proto-')) id = 'tlsProtocolsCard';
        else if (/hsts|ocsp|compression/.test(title) || check === 'ocsp-stapling' || check === 'tls-compression') id = 'tlsFeaturesCard';
        else if (r.category === 'Certificate' || check.startsWith('cert-')) id = 'tlsCertCard';
        else if (/tls grade/.test(title)) id = 'tlsGradeCard';
        else if (source === 'ncsc_tls') id = 'ncscTlsCard';
    }
    return cardDetail(id ? $(id) : document.querySelector(`.tab-content [data-source="${source}"]`));
}

// A card on the result page as a place to go: its tab, the tab group and a
// label that names both ("SSL/TLS › Cipher Suites"). null when not shown.
function cardDetail(el) {
    const panel = el && el.closest('.tab-content');
    if (!panel) return null;
    const tab = document.querySelector(`.tab[data-tab="${panel.id.replace(/^tab-/, '')}"]`);
    if (!tab || tab.closest('.tab-group.hidden')) return null;
    const card = el.closest('.card') || el;
    const group = tab.closest('.tab-group')?.querySelector('.tab-group-label');
    const heading = card.querySelector('h3');
    const tabName = tabLabel(tab);
    return {
        el: card, tab: tab.dataset.tab, group: group ? group.textContent.trim() : '',
        label: heading ? `${tabName} › ${heading.textContent.trim()}` : tabName,
    };
}

// The tab's own name, without the count badge some tabs carry.
function tabLabel(tab) {
    const named = tab.querySelector('[data-i18n]');
    if (named) return named.textContent.trim();
    return Array.from(tab.childNodes).filter(n => n.nodeType === Node.TEXT_NODE)
        .map(n => n.textContent).join('').trim() || tab.dataset.tab;
}

// The other way round: under the card that measured something, the advice
// it led to, so the tabs and the advice read as one report rather than two.
function linkAdviceToCards() {
    document.querySelectorAll('.card-advice').forEach(n => n.remove());
    const byCard = new Map();
    adviceRecs.forEach((r, i) => {
        const detail = adviceAnchor(r);
        if (!detail) return;
        if (!byCard.has(detail.el)) byCard.set(detail.el, []);
        byCard.get(detail.el).push(i);
    });
    byCard.forEach((items, card) => {
        const box = document.createElement('div');
        box.className = 'card-advice';
        const head = document.createElement('p');
        head.className = 'card-advice-head';
        head.textContent = 'Advice from this measurement';
        box.appendChild(head);
        const list = document.createElement('div');
        list.className = 'card-advice-items';
        items.forEach(i => {
            const r = adviceRecs[i];
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'card-advice-item' + (r.accepted ? ' rec-is-accepted' : '');
            btn.title = 'Open this item in Advice';
            const sev = document.createElement('span');
            sev.className = `rec-badge sev-${r.severity}`;
            sev.textContent = String(r.severity).toUpperCase();
            const name = document.createElement('span');
            name.textContent = r.title;
            btn.append(sev, name);
            btn.addEventListener('click', () => openAdvice(i));
            list.appendChild(btn);
        });
        box.appendChild(list);
        card.appendChild(box);
    });
}

function openAdvice(i) {
    const el = $('rec-' + i);
    if (el) openScoreDetail({ el, tab: 'recommendations' });
}

// ===== Report =====
function openReport() {
    if (!currentScanId) {
        showError('No saved scan yet. Run a scan first.');
        return;
    }
    window.open('/report/' + currentScanId, '_blank', 'noopener');
}

// ===== History Drawer =====
async function openHistory() {
    const drawer = $('historyDrawer');
    if (!drawer) return;
    drawer.classList.remove('hidden');
    showOverlay();
    await loadHistory();
}

function closeHistory() {
    // The drawers live on /reports and /monitoring now; on the scan page
    // there is nothing to close, and throwing here was being reported as a
    // network error by the caller's catch block.
    const drawer = $('historyDrawer');
    if (!drawer) return;
    // Rendered as a full page (/reports) it is a page-panel, not a drawer:
    // hiding it blanked the page with no way back but a reload.
    if (!drawer.classList.contains('drawer')) return;
    drawer.classList.add('hidden');
    syncOverlay();
}

async function loadHistory() {
    const list = $('historyList');
    const statsEl = $('historyStats');
    list.innerHTML = '<p class="history-empty">Loading…</p>';
    try {
        const resp = await fetch('/api/history?limit=100');
        const data = await resp.json();
        const stats = data.stats || {};
        statsEl.innerHTML = `<span><strong>${escapeHtml(String(stats.total_scans || 0))}</strong>scans</span>
            <span><strong>${escapeHtml(String(stats.unique_domains || 0))}</strong>domains</span>`;
        renderHistoryList(data.scans || []);
        syncCompareBar();
    } catch (err) {
        list.innerHTML = '<p class="history-empty">Failed to load history</p>';
    }
}

// Up to two scan ids picked in the history list for an old-vs-new comparison.
let compareSelection = [];

function toggleCompareSelect(id, checked) {
    if (checked) {
        compareSelection.push(id);
        // Keep only the two most recent picks; drop the oldest silently.
        if (compareSelection.length > 2) compareSelection = compareSelection.slice(-2);
    } else {
        compareSelection = compareSelection.filter(x => x !== id);
    }
    syncCompareBar();
    // Re-sync checkboxes so a dropped pick visibly clears.
    document.querySelectorAll('#historyList .history-compare-pick input').forEach(() => {});
    if (typeof lastHistoryScans !== 'undefined' && lastHistoryScans) renderHistoryList(lastHistoryScans);
}

function syncCompareBar() {
    const bar = $('historyCompareBar');
    const hint = $('historyCompareHint');
    const run = $('historyCompareRun');
    if (!bar) return;
    bar.classList.remove('hidden');
    const n = compareSelection.length;
    if (hint) hint.textContent = n === 0
        ? 'Tick two scans to compare them.'
        : (n === 1 ? '1 selected — pick one more.' : '2 selected.');
    if (run) run.disabled = n !== 2;
}

async function runHistoryCompare() {
    if (compareSelection.length !== 2) return;
    // The list is newest-first; compare older (a) against newer (b) so
    // "worse/better" reads in chronological order regardless of pick order.
    const [x, y] = compareSelection;
    const a = Math.min(x, y), b = Math.max(x, y);
    const out = $('historyCompareResult');
    out.classList.remove('hidden');
    out.innerHTML = '<p class="history-empty">Comparing…</p>';
    try {
        const resp = await fetch(`/api/compare?a=${a}&b=${b}`);
        const data = await resp.json();
        if (!resp.ok || data.error) {
            out.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'Compare failed')}</p>`;
            return;
        }
        out.innerHTML = renderCompareHtml(data);
    } catch (e) {
        out.innerHTML = '<p class="status status-fail">Network error</p>';
    }
}

function clearHistoryCompare() {
    compareSelection = [];
    const out = $('historyCompareResult');
    if (out) { out.classList.add('hidden'); out.innerHTML = ''; }
    syncCompareBar();
    if (typeof lastHistoryScans !== 'undefined' && lastHistoryScans) renderHistoryList(lastHistoryScans);
}

// The A-F rating, the same letter the dashboard and the lists use. It is
// worked out from the open findings; the TLS grade stays in the TLS tab.
function postureClass(letter) {
    // "A+", "A-" and "N/A" are not class names: aplus, aminus, na.
    return 'g-' + String(letter || 'na').toLowerCase().replace('/', '').replace('+', 'plus').replace('-', 'minus');
}

function renderPosture(posture) {
    const badge = $('postureBadge');
    if (!badge) return;
    badge.classList.toggle('hidden', !posture);
    if (!posture) return;
    badge.textContent = posture.rating;
    badge.className = 'posture-badge history-grade ' + postureClass(posture.rating);
    const c = posture.counts || {};
    badge.title = `Rating ${posture.rating}: ${posture.text}. Open: ${c.critical || 0} critical, `
        + `${c.high || 0} high, ${c.medium || 0} medium.`;
    badge.setAttribute('aria-label', badge.title);
}

// Scan result: the organisation unit of the scanned domain, and a way to
// put it in one. Needs the portfolio API, so it stays hidden for a viewer
// and when that is not reachable.
async function renderScanUnit(host) {
    const box = $('scanUnit');
    if (!box || !host) return;
    box.classList.add('hidden');
    try {
        const [unitResp, portResp] = await Promise.all([
            fetch('/api/portfolio/unit?domain=' + encodeURIComponent(host)), fetch('/api/portfolio')]);
        if (!unitResp.ok || !portResp.ok) return;
        const info = await unitResp.json();
        const units = (await portResp.json()).groups || [];
        $('scanUnitText').textContent = info.unit
            ? `${info.domain} belongs to ${info.unit.path}`
            : (units.length ? `${info.domain} is not in a unit yet` : `${info.domain} is not in the domain portfolio`);
        const select = $('scanUnitSelect');
        select.innerHTML = units.map(u =>
            `<option value="${u.id}" title="${escapeHtml(u.path)}">${escapeHtml(u.path)}</option>`).join('');
        const canEdit = box.dataset.canEdit === 'true';
        select.classList.toggle('hidden', !units.length || !canEdit);
        $('scanUnitBtn').classList.toggle('hidden', !canEdit);
        if (info.unit) select.value = String(info.unit.id);
        $('scanUnitBtn').textContent = info.unit ? 'Move to this unit' : (units.length ? 'Add to unit' : 'Add to portfolio');
        box.dataset.host = host;
        box.classList.remove('hidden');
    } catch (e) { /* the unit is an extra; the scan result stands without it */ }
}

async function assignScanUnit() {
    const box = $('scanUnit');
    const select = $('scanUnitSelect');
    try {
        const resp = await fetch('/api/portfolio/assign', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: box.dataset.host, group_id: select.classList.contains('hidden') ? null : select.value }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) { showError(data.error || 'Could not add the domain'); return; }
        renderScanUnit(box.dataset.host);
    } catch (e) { showError('Network error while adding the domain'); }
}

// Scan page: the latest scans, one per domain, so the page is not empty
// for someone who comes back to look rather than to scan.
async function initHomeStart() {
    const list = $('homeRecent');
    if (!list) return;
    try {
        const resp = await fetch('/api/history?limit=30');
        const data = await resp.json();
        const seen = new Set();
        const recent = (data.scans || []).filter(s => !seen.has(s.domain) && seen.add(s.domain)).slice(0, 6);
        list.innerHTML = recent.length
            ? recent.map(s => `<li><span><span class="history-grade mini ${postureClass(s.rating)}" title="Rating ${escapeHtml(s.rating || '?')}">${escapeHtml(s.rating || '?')}</span> `
                + `<a href="/report/${encodeURIComponent(s.id)}">${escapeHtml(s.domain)}</a></span>`
                + `<span class="muted">${escapeHtml(s.created_at ? new Date(s.created_at).toLocaleDateString() : '')}`
                + ` &middot; ${s.issues_count || 0} ${(s.issues_count || 0) === 1 ? 'finding' : 'findings'}</span></li>`).join('')
            : '<li class="muted">No scans yet. Enter a domain above to start.</li>';
    } catch (e) {
        list.innerHTML = '<li class="muted">Recent scans could not be loaded.</li>';
    }
}

let lastHistoryScans = null;

function renderHistoryList(scans) {
    lastHistoryScans = scans;
    const list = $('historyList');
    if (scans.length === 0) {
        list.innerHTML = '<p class="history-empty">No scans saved yet</p>';
        return;
    }
    list.innerHTML = '';
    scans.forEach(s => {
        const grade = s.grade || 'N/A';
        const rating = s.rating || null;
        const when = s.created_at ? new Date(s.created_at).toLocaleString() : '';
        const item = document.createElement('div');
        item.className = 'history-item';

        const gradeDiv = document.createElement('div');
        gradeDiv.className = 'history-grade ' + postureClass(rating);
        gradeDiv.textContent = rating || '?';
        // The rating from the open findings, as on the dashboard; the TLS
        // grade is named in the line below.
        gradeDiv.title = rating ? 'Rating ' + rating + ' (open findings)' : 'Not rated';
        gradeDiv.setAttribute('aria-label', gradeDiv.title);
        item.appendChild(gradeDiv);

        const main = document.createElement('div');
        main.className = 'history-main';
        const domainDiv = document.createElement('div');
        domainDiv.className = 'history-domain';
        domainDiv.textContent = s.domain;
        const metaDiv = document.createElement('div');
        metaDiv.className = 'history-meta';
        const issues = s.issues_count || 0;
        metaDiv.textContent = when + ' \u00b7 ' + (grade === 'N/A' ? '' : 'TLS ' + grade + ' \u00b7 ')
            + issues + (issues === 1 ? ' finding' : ' findings');
        main.appendChild(domainDiv);
        main.appendChild(metaDiv);
        item.appendChild(main);

        const actions = document.createElement('div');
        actions.className = 'history-item-actions';

        const cmp = document.createElement('label');
        cmp.className = 'history-compare-pick';
        cmp.title = 'Select for comparison (pick two)';
        const cmpBox = document.createElement('input');
        cmpBox.type = 'checkbox';
        cmpBox.checked = compareSelection.includes(s.id);
        cmpBox.addEventListener('click', e => e.stopPropagation());
        cmpBox.addEventListener('change', () => toggleCompareSelect(s.id, cmpBox.checked));
        cmp.appendChild(cmpBox);
        cmp.appendChild(document.createTextNode(' vs'));
        actions.appendChild(cmp);

        const loadBtn = document.createElement('button');
        loadBtn.textContent = 'Load';
        loadBtn.addEventListener('click', e => { e.stopPropagation(); loadScan(s.id); });
        actions.appendChild(loadBtn);

        const reportBtn = document.createElement('button');
        reportBtn.textContent = 'Report';
        reportBtn.addEventListener('click', e => { e.stopPropagation(); window.open('/report/' + s.id, '_blank', 'noopener'); });
        actions.appendChild(reportBtn);

        const delBtn = document.createElement('button');
        delBtn.className = 'danger';
        delBtn.textContent = '\u2715';
        delBtn.title = 'Delete';
        delBtn.addEventListener('click', e => { e.stopPropagation(); deleteScan(s.id); });
        actions.appendChild(delBtn);

        item.appendChild(actions);
        item.addEventListener('click', () => loadScan(s.id));
        list.appendChild(item);
    });
}

async function loadScan(scanId) {
    // History lives on its own page now, where there is nothing to render a
    // scan into — Load simply did nothing there. Hand it to the page that
    // can show it, which also makes a stored scan a shareable address.
    if (!$('domainInput')) {
        window.location.href = '/?scan=' + encodeURIComponent(scanId);
        return;
    }
    try {
        const resp = await fetch('/api/history/' + scanId);
        if (!resp.ok) { showError('Failed to load scan'); return; }
        const record = await resp.json();
        scanData = record.data;
        currentScanId = record.id;
        $('domainInput').value = record.domain;
        renderResults(record.data);
        closeHistory();
    } catch (err) {
        // Naming the cause matters: this fired after a successful render and
        // sent the reader off to check their connection.
        console.error('loadScan failed', err);
        showError('Could not open that scan: ' + (err && err.message ? err.message : err));
    }
}

async function deleteScan(scanId) {
    if (!confirm('Delete this scan from history?')) return;
    try {
        const resp = await fetch('/api/history/' + scanId, { method: 'DELETE' });
        if (!resp.ok) {
            showError('Failed to delete scan');
            return;
        }
        // Deleting a monitor's baseline is a side effect the database applies
        // silently, so it gets said out loud rather than discovered later in
        // monitoring as a report link that no longer goes anywhere.
        const data = await resp.json().catch(() => ({}));
        const affected = data.monitors_affected || [];
        if (affected.length) {
            const names = affected.map(m => m.name || m.target).join(', ');
            showError(`Deleted. ${names} lost the report it compares against; the next check re-establishes it.`);
        }
        await loadHistory();
    } catch (err) {
        showError('Failed to delete scan');
    }
}

async function clearHistory() {
    if (!confirm('Delete ALL saved scans? This cannot be undone.')) return;
    try {
        const resp = await fetch('/api/history', { method: 'DELETE' });
        if (resp.ok) await loadHistory();
    } catch (err) {
        showError('Failed to clear history');
    }
}

// ===== Monitor Drawer =====
async function openMonitors() {
    const drawer = $('monitorsDrawer');
    if (!drawer) return;
    monitorsDrawerOpen = true;
    drawer.classList.remove('hidden');
    showOverlay();
    syncImportMode();
    await loadMonitors();
    await loadRapid7Imports();
}

function closeMonitors() {
    const drawer = $('monitorsDrawer');
    if (!drawer) return;
    // Included as a full page (/monitoring) the block is a page-panel, not a
    // drawer: there are no results behind it to reveal, so closing it after a
    // scan just blanked the page.
    if (!drawer.classList.contains('drawer')) return;
    monitorsDrawerOpen = false;
    drawer.classList.add('hidden');
    syncOverlay();
}

function syncImportMode() {
    const mode = $('importModeInput').value;
    $('ovhFields').classList.toggle('hidden', mode !== 'ovhcloud');
    $('zoneTextInput').classList.toggle('hidden', mode !== 'zone_file');
}

async function loadMonitors() {
    const list = $('monitorList');
    const statsEl = $('monitorStats');
    const schedulerEl = $('schedulerStatus');
    list.innerHTML = '<p class="history-empty">Loading…</p>';
    try {
        const resp = await fetch('/api/monitors');
        const data = await resp.json();
        if (handleAuthFailure(resp, data)) return;
        const stats = data.stats || {};
        statsEl.innerHTML = `<span><strong>${escapeHtml(String(stats.total_monitors || 0))}</strong>monitors</span>
            <span><strong>${escapeHtml(String(stats.enabled_monitors || 0))}</strong>enabled</span>
            <span><strong>${escapeHtml(String(stats.due_monitors || 0))}</strong>due</span>
            <span><strong>${escapeHtml(String(stats.event_count || 0))}</strong>events</span>`;
        const scheduler = data.scheduler || {};
        const dnsDown = (scheduler.state || {}).dns_down_since;
        schedulerEl.innerHTML = `<p class="status ${scheduler.enabled ? 'status-pass' : 'status-warn'}">${scheduler.enabled ? 'Background scheduler enabled' : 'Background scheduler disabled'}</p>
            <p class="monitor-meta">Poll interval: ${escapeHtml(String(scheduler.poll_seconds || 0))} seconds</p>`
            + (dnsDown ? `<p class="status status-fail">DNS does not answer on this server since ${escapeHtml(formatWhen(dnsDown))}. Scheduled scans wait until it does, rather than rating every domain F.</p>` : '');
        lastMonitors = data.monitors || [];
        renderScanPlan(data.plan);
        await loadMonitorUnits();
        renderMonitorList(lastMonitors);
        renderMonitorEvents(data.events || []);
    } catch (err) {
        list.innerHTML = '<p class="history-empty">Failed to load monitors</p>';
        schedulerEl.innerHTML = '';
    }
}

function reportLink(scanId, label, timestamp) {
    const when = timestamp ? ' · ' + escapeHtml(new Date(timestamp).toLocaleString()) : '';
    return `<a href="/report/${escapeHtml(String(scanId))}" target="_blank" rel="noopener">${escapeHtml(label)}${when}</a>`;
}

function monitorReportLinks(m) {
    // Two reports, deliberately separate. The monitor check is the run that
    // change detection is based on; the latest scan is simply the newest
    // report for this domain, including manual scans the monitor never saw.
    // Showing only the monitor's own scan was what made the link look stale.
    const links = [];
    if (m.last_scan_id) {
        links.push(reportLink(m.last_scan_id, 'monitor check', m.last_scan_at));
    } else if (m.last_scan_at) {
        // The scan_id is a foreign key with ON DELETE SET NULL, so deleting a
        // scan from the history silently empties it. Saying "not scanned yet"
        // there is simply false — the monitor ran, its report is gone.
        links.push(`<span class="muted">monitor check · ${escapeHtml(new Date(m.last_scan_at).toLocaleString())} · report deleted</span>`);
    } else {
        links.push('<span class="muted">no monitor check yet</span>');
    }
    const latest = m.latest_scan;
    if (latest && latest.id && String(latest.id) !== String(m.last_scan_id)) {
        links.push(reportLink(latest.id, 'latest scan', latest.created_at));
    }
    return links.join(' · ');
}

// Organisation units for the monitor list, its filter and the add form.
let lastMonitors = [];
let monitorUnits = [];

function monitorUnitOptions() {
    return monitorUnits.map(u =>
        `<option value="${u.id}" title="${escapeHtml(u.path)}">${escapeHtml(u.path)}</option>`).join('');
}

async function loadMonitorUnits() {
    try {
        const resp = await fetch('/api/portfolio');
        if (!resp.ok) return;
        monitorUnits = (await resp.json()).groups || [];
    } catch (e) { monitorUnits = []; }
    const filter = $('monitorUnitFilter');
    if (filter) {
        const wanted = filter.value || new URLSearchParams(location.search).get('unit') || '';
        filter.innerHTML = '<option value="">All units</option>' + monitorUnitOptions()
            + '<option value="none">Not in a unit</option>';
        filter.value = wanted;
    }
    const input = $('monitorUnitInput');
    if (input) {
        const keep = input.value;
        input.innerHTML = '<option value="">Keep as it is / none</option>' + monitorUnitOptions();
        input.value = keep;
    }
}

function monitorUnitScope() {
    const value = ($('monitorUnitFilter') || {}).value || '';
    if (!value || value === 'none') return value;
    const found = new Set([Number(value)]);
    let grew = true;
    while (grew) {
        grew = false;
        monitorUnits.forEach(u => { if (found.has(u.parent_id) && !found.has(u.id)) { found.add(u.id); grew = true; } });
    }
    return found;
}

async function setMonitorUnit(m, unitId) {
    try {
        const resp = await fetch(`/api/monitors/${m.id}`, {
            method: 'PATCH', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ org_unit_id: unitId }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) { showError(data.error || 'Could not change the unit'); return; }
    } catch (e) { showError('Network error while changing the unit'); }
    loadMonitors();
}

// Monitors as a table, in sections per unit in the order of the
// organisation tree. A unit filter shows that unit and the units below it;
// the search narrows on host, label and unit. Each row says how the domain
// stands (rating, open critical/high) and what last changed, so the list
// answers "where is it bad" without opening reports.
function renderMonitorList(monitors) {
    const list = $('monitorList');
    if (monitors.length === 0) {
        list.innerHTML = '<p class="history-empty">No monitors configured yet</p>';
        return;
    }
    const scope = monitorUnitScope();
    const query = (($('monitorSearch') || {}).value || '').trim().toLowerCase();
    const shown = monitors.filter(m => (!scope
        || (scope === 'none' ? !m.org_unit : (m.org_unit && scope.has(m.org_unit.id))))
        && (!query || [m.name, m.target, m.org_unit && m.org_unit.path]
            .some(v => v && String(v).toLowerCase().includes(query))));
    if (!shown.length) {
        list.innerHTML = '<p class="history-empty">No monitors match</p>';
        return;
    }
    const order = new Map(monitorUnits.map((u, i) => [u.id, i]));
    const rank = m => (m.org_unit ? (order.has(m.org_unit.id) ? order.get(m.org_unit.id) : 1e6) : 1e7);
    const sorted = shown.slice().sort((a, b) => rank(a) - rank(b) || String(a.target).localeCompare(String(b.target)));

    const table = document.createElement('table');
    table.className = 'data-table monitor-table stack-table';
    table.innerHTML = '<thead><tr><th>Host</th><th>Rating</th><th>Last change</th><th>Reports</th><th></th></tr></thead>';
    const body = document.createElement('tbody');
    let currentHeading = null;
    sorted.forEach(m => {
        const heading = m.org_unit ? m.org_unit.path : 'Not in a unit';
        if (monitorUnits.length && heading !== currentHeading) {
            currentHeading = heading;
            const head = document.createElement('tr');
            head.className = 'monitor-unit-row';
            head.innerHTML = `<th colspan="5">${escapeHtml(heading)}</th>`;
            body.appendChild(head);
        }
        const row = document.createElement('tr');
        if (!m.enabled) row.className = 'monitor-paused';
        const p = m.posture;
        const rating = p
            ? `<span class="history-grade mini ${postureClass(p.rating)}" title="Rating ${escapeHtml(p.rating)}">${escapeHtml(p.rating)}</span>`
              + ` <span class="muted">${p.counts.critical} crit · ${p.counts.high} high</span>`
            : '<span class="muted">Not scanned yet</span>';
        const ev = m.last_event;
        const change = ev
            ? `<span class="sev-text sev-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span> ${escapeHtml(ev.summary)}`
              + `<div class="muted">${escapeHtml(new Date(ev.created_at).toLocaleString())}</div>`
            : '<span class="muted">No changes yet</span>';
        row.innerHTML = `<td><div class="monitor-name">${escapeHtml(monitorDisplayName(m))}${m.enabled ? '' : ' <span class="muted">(paused)</span>'}</div>`
            + `<div class="monitor-meta">${escapeHtml(m.target)} · ${escapeHtml(monitorScheduleLabel(m))} · `
            + `${escapeHtml(monitorScopeLabel(m.checks))} · watches ${escapeHtml(m.record_type || 'A')} record`
            + `${monitorAlertsLabel(m.alerts)}</div>`
            + (m.enabled && m.next_scan_at ? `<div class="monitor-meta">Next scan ${escapeHtml(formatWhen(m.next_scan_at))}</div>` : '')
            + '</td>'
            + `<td class="nowrap">${rating}</td><td>${change}</td>`
            + `<td class="monitor-meta">${monitorReportLinks(m)}</td>`;

        const actions = document.createElement('td');
        actions.className = 'monitor-row-actions';
        const scanBtn = document.createElement('button');
        scanBtn.className = 'btn-ghost-sm';
        scanBtn.textContent = 'Run now';
        scanBtn.title = 'Run this monitor\'s scan immediately, regardless of its schedule';
        scanBtn.addEventListener('click', () => runMonitorScan(m.id, scanBtn));
        actions.appendChild(scanBtn);

        const scheduleBtn = document.createElement('button');
        scheduleBtn.className = 'btn-ghost-sm';
        scheduleBtn.textContent = 'Schedule…';
        scheduleBtn.title = 'How often and at what time this monitor scans';
        scheduleBtn.addEventListener('click', () => toggleScheduleEditor(m, row));
        actions.appendChild(scheduleBtn);

        const alertsBtn = document.createElement('button');
        alertsBtn.className = 'btn-ghost-sm';
        alertsBtn.textContent = 'Alerts…';
        alertsBtn.title = 'Which events of this monitor send a notification, and when an expiring certificate is reported';
        alertsBtn.addEventListener('click', () => toggleAlertsEditor(m, row));
        actions.appendChild(alertsBtn);

        const toggleBtn = document.createElement('button');
        toggleBtn.className = 'btn-ghost-sm';
        toggleBtn.textContent = m.enabled ? 'Pause' : 'Enable';
        toggleBtn.addEventListener('click', () => toggleMonitor(m));
        actions.appendChild(toggleBtn);

        if (monitorUnits.length) {
            const unitSel = document.createElement('select');
            unitSel.className = 'monitor-unit-select';
            unitSel.title = 'Organisation unit of this domain';
            unitSel.setAttribute('aria-label', 'Organisation unit');
            unitSel.innerHTML = (m.org_unit ? '' : '<option value="">Not in a unit</option>') + monitorUnitOptions();
            unitSel.value = m.org_unit ? String(m.org_unit.id) : '';
            unitSel.addEventListener('change', () => setMonitorUnit(m, unitSel.value));
            actions.appendChild(unitSel);
        }

        const delBtn = document.createElement('button');
        delBtn.className = 'btn-ghost-sm danger';
        delBtn.textContent = 'Delete';
        delBtn.addEventListener('click', () => deleteMonitor(m.id));
        actions.appendChild(delBtn);

        row.appendChild(actions);
        body.appendChild(row);
    });
    table.appendChild(body);
    const wrap = document.createElement('div');
    wrap.className = 'users-table-wrap';
    wrap.appendChild(table);
    list.innerHTML = '';
    list.appendChild(wrap);
}

// Renders the same grouped check catalog the scan form offers, so a monitor
// can be scoped to specific checks instead of always re-running everything.
async function initMonitorChecks() {
    const groups = $('monitorChecksGroups');
    const allCb = $('monitorChecksAll');
    const toggle = $('monitorChecksToggle');
    if (!groups || !allCb || !toggle) return;
    let catalog = [];
    try {
        catalog = (await (await fetch('/api/checks')).json()).catalog || [];
    } catch (e) { return; }
    groups.innerHTML = catalog.map(g => `
        <fieldset class="monitor-check-group">
            <legend>${escapeHtml(g.group)}</legend>
            ${g.checks.map(c =>
                `<label><input type="checkbox" class="monitor-check-item" value="${escapeHtml(c.key)}"> ${escapeHtml(c.label)}</label>`
            ).join('')}
        </fieldset>`).join('');

    toggle.addEventListener('click', () => {
        const hidden = groups.classList.toggle('hidden');
        toggle.setAttribute('aria-expanded', String(!hidden));
    });
    // "Monitor everything" and specific picks are mutually exclusive: ticking
    // a specific check clears "everything", and re-ticking "everything" clears
    // the specific picks, so the intent sent to the server is never ambiguous.
    allCb.addEventListener('change', () => {
        if (allCb.checked) {
            groups.querySelectorAll('.monitor-check-item').forEach(i => { i.checked = false; });
        }
    });
    groups.querySelectorAll('.monitor-check-item').forEach(cb => {
        cb.addEventListener('change', () => {
            if (cb.checked) allCb.checked = false;
            const any = groups.querySelector('.monitor-check-item:checked');
            if (!any) allCb.checked = true;
        });
    });
}

// Monitors used to be named "host (A)" by default, which read as if they only
// watched an A record while each run was a full scan. That generated name is
// shown as the host; a name someone chose is shown as they wrote it.
function monitorDisplayName(m) {
    const generated = `${m.target} (${m.record_type})`;
    return m.name === generated ? m.target : m.name;
}

// The scans one after another from one time of day, so a hundred monitors
// do not all start at once; a monitor added later takes the next free time.
function renderScanPlan(plan) {
    const status = $('planStatus');
    if (!status) return;
    $('planClearBtn').classList.toggle('hidden', !plan);
    $('planApplyBtn').textContent = plan ? 'Re-plan all scans' : 'Plan all scans';
    if (!plan) {
        status.textContent = 'Not planned: each monitor scans one interval after its last run.';
        return;
    }
    $('planStart').value = plan.start;
    $('planSpacing').value = plan.spacing;
    const notes = [`Planned: ${plan.monitors} monitor(s) from ${plan.start} to ${plan.last}, ${plan.spacing} min apart.`];
    if (plan.outside) notes.push(`${plan.outside} monitor(s) outside the plan.`);
    if (!plan.in_order) notes.push('No longer in line since monitors were added, removed or changed.');
    if (plan.outside || !plan.in_order) notes.push('Re-plan to put every monitor back in line.');
    status.textContent = notes.join(' ');
}

async function applyScanPlan() {
    const start = $('planStart').value;
    if (!start) { showError('Choose a start time'); return; }
    try {
        const resp = await fetch('/api/monitors/plan', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ start, spacing_minutes: Number($('planSpacing').value || 2), scan_tz: browserTimeZone(),
                                   schedule_minutes: ($('planFrequency') || {}).value || null }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) { showError(data.error || 'Could not plan the scans'); return; }
        showToast(`${data.planned} monitor(s) planned from ${data.plan.start} to ${data.plan.last}.`);
        await loadMonitors();
    } catch (e) { showError('Network error while planning the scans'); }
}

async function clearScanPlan() {
    if (!confirm('Remove the time of every monitor? Each then scans one interval after its last run.')) return;
    try {
        const resp = await fetch('/api/monitors/plan', { method: 'DELETE' });
        if (!resp.ok) { showError('Could not remove the times'); return; }
        showToast('Times removed.');
        await loadMonitors();
    } catch (e) { showError('Network error while removing the times'); }
}

// "daily at 03:00": the time in the zone it was chosen in, which is named
// only when it is not the viewer's own.
function monitorScheduleLabel(m) {
    let label = formatFrequency(m.schedule_minutes);
    if (m.scan_time) {
        label += ` at ${m.scan_time}`;
        if (m.scan_tz && m.scan_tz !== browserTimeZone()) label += ` (${m.scan_tz})`;
    }
    return label;
}

function browserTimeZone() {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (e) { return 'UTC'; }
}

function formatWhen(iso) {
    return new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
}

function monitorFrequencyOptions(current) {
    const presets = Array.from(document.querySelectorAll('#monitorSchedulePreset option'))
        .filter(o => o.value !== 'custom').map(o => [Number(o.value), o.textContent]);
    const list = presets.length ? presets
        : [15, 30, 60, 360, 720, 1440, 10080].map(n => [n, formatFrequency(n)]);
    if (!list.some(([n]) => n === Number(current))) list.push([Number(current), formatFrequency(current)]);
    return list.map(([n, label]) =>
        `<option value="${n}"${n === Number(current) ? ' selected' : ''}>${escapeHtml(label)}</option>`).join('');
}

// How often and at what time, set on the monitor itself. Without a time a
// monitor runs one interval after its last run, so its hour drifts with
// every late or manual run; with one it stays there.
function toggleScheduleEditor(m, row) {
    const cell = row.querySelector('td');
    const open = cell.querySelector('.monitor-schedule-edit');
    if (open) { open.remove(); return; }
    const box = document.createElement('div');
    box.className = 'monitor-schedule-edit';
    box.innerHTML = `<select class="mon-sched-freq" aria-label="Frequency">${monitorFrequencyOptions(m.schedule_minutes)}</select>`
        + `<label class="mon-sched-at">at <input type="time" class="mon-sched-time" value="${escapeHtml(m.scan_time || '')}"></label>`
        + '<button type="button" class="btn-primary-lite mon-sched-save">Save</button>'
        + '<button type="button" class="btn-ghost-sm mon-sched-cancel">Cancel</button>'
        + '<p class="login-hint">Without a time the monitor scans one interval after its last run. With a time, daily and weekly scans run then; shorter intervals count from it.</p>';
    box.querySelector('.mon-sched-cancel').addEventListener('click', () => box.remove());
    box.querySelector('.mon-sched-save').addEventListener('click', async () => {
        const body = {
            schedule_minutes: Number(box.querySelector('.mon-sched-freq').value),
            scan_time: box.querySelector('.mon-sched-time').value || '',
            scan_tz: browserTimeZone(),
        };
        try {
            const resp = await fetch('/api/monitors/' + m.id, {
                method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
            const data = await resp.json();
            if (!resp.ok || data.error) { showError(data.error || 'Failed to update monitor'); return; }
            const next = data.monitor && data.monitor.enabled && data.monitor.next_scan_at;
            showToast(next ? `Schedule saved. Next scan ${formatWhen(next)}.` : 'Schedule saved.');
            await loadMonitors();
        } catch (e) { showError('Network error while updating monitor'); }
    });
    cell.appendChild(box);
    box.querySelector('.mon-sched-freq').focus();
}

const MONITOR_NOTIFY_CHOICES = [
    ['default', 'As in Settings → Notifications'],
    ['critical', 'Critical only'],
    ['high', 'High and above'],
    ['medium', 'Medium and above'],
    ['low', 'Low and above'],
    ['info', 'Every change'],
    ['off', 'Off: no notifications'],
];

// Only what differs from the defaults, so an ordinary monitor stays short.
function monitorAlertsLabel(alerts) {
    if (!alerts) return '';
    const parts = [];
    if (alerts.notify === 'off') parts.push('notifications off');
    else if (alerts.notify && alerts.notify !== 'default') parts.push(`notifies from ${alerts.notify}`);
    if (alerts.cert_days && alerts.cert_days !== 30) parts.push(`certificate warning ${alerts.cert_days} days ahead`);
    return parts.length ? ' · ' + escapeHtml(parts.join(' · ')) : '';
}

// How loud this monitor is. The general threshold applies to every monitor;
// a test domain can be quieted and the main site made louder without
// touching the others. ServiceNow keeps its own threshold.
function toggleAlertsEditor(m, row) {
    const cell = row.querySelector('td');
    const open = cell.querySelector('.monitor-alerts-edit');
    if (open) { open.remove(); return; }
    const alerts = m.alerts || { notify: 'default', cert_days: 30 };
    const box = document.createElement('div');
    box.className = 'monitor-schedule-edit monitor-alerts-edit';
    box.innerHTML = '<label>Notify <select class="mon-alert-notify" aria-label="Notifications">'
        + MONITOR_NOTIFY_CHOICES.map(([v, label]) =>
            `<option value="${v}"${v === alerts.notify ? ' selected' : ''}>${escapeHtml(label)}</option>`).join('')
        + '</select></label>'
        + `<label>Certificate warning <input type="number" class="mon-alert-cert" min="1" max="90" value="${Number(alerts.cert_days) || 30}"> days ahead</label>`
        + '<button type="button" class="btn-primary-lite mon-alert-save">Save</button>'
        + '<button type="button" class="btn-ghost-sm mon-alert-cancel">Cancel</button>'
        + '<p class="login-hint">An expired or expiring certificate, a removed SPF or DMARC record and a weaker DMARC policy are reported as events of their own, high or critical.</p>';
    box.querySelector('.mon-alert-cancel').addEventListener('click', () => box.remove());
    box.querySelector('.mon-alert-save').addEventListener('click', async () => {
        const body = { alerts: {
            notify: box.querySelector('.mon-alert-notify').value,
            cert_days: Number(box.querySelector('.mon-alert-cert').value),
        } };
        try {
            const resp = await fetch('/api/monitors/' + m.id, {
                method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
            const data = await resp.json();
            if (!resp.ok || data.error) { showError(data.error || 'Failed to update monitor'); return; }
            showToast('Alert settings saved.');
            await loadMonitors();
        } catch (e) { showError('Network error while updating monitor'); }
    });
    cell.appendChild(box);
    box.querySelector('.mon-alert-notify').focus();
}

function monitorScopeLabel(checks) {
    if (!Array.isArray(checks) || checks.length === 0 || checks.includes('all')) return 'full scan';
    return checks.length === 1 ? '1 check' : `${checks.length} checks`;
}

function collectMonitorChecks() {
    const allCb = $('monitorChecksAll');
    const groups = $('monitorChecksGroups');
    if (!allCb || !groups || allCb.checked) return ['all'];
    const picked = Array.from(groups.querySelectorAll('.monitor-check-item:checked')).map(c => c.value);
    return picked.length ? picked : ['all'];
}

// A host whose registered domain is already in the portfolio belongs to
// that domain's unit: the form chooses it and says so, rather than showing
// "none" for a monitor that will count under a unit anyway.
let monitorUnitTimer = null;
function monitorUnitLookupSoon() {
    clearTimeout(monitorUnitTimer);
    monitorUnitTimer = setTimeout(monitorUnitLookup, 350);
}

async function monitorUnitLookup() {
    const select = $('monitorUnitInput');
    const note = $('monitorUnitFound');
    if (!select || !note) return;
    const host = $('monitorDomainInput').value.trim();
    if (!host || !host.includes('.')) { note.textContent = ''; return; }
    let info;
    try {
        const resp = await fetch(`/api/portfolio/unit?domain=${encodeURIComponent(host)}`);
        if (!resp.ok) { note.textContent = ''; return; }
        info = await resp.json();
    } catch (e) { note.textContent = ''; return; }
    if ($('monitorDomainInput').value.trim() !== host) return;   // typed on meanwhile
    if (info.unit) {
        if (!select.dataset.manual) select.value = String(info.unit.id);
        note.textContent = `${info.domain} is in ${info.unit.path} in the domain portfolio; this monitor counts there.`;
    } else {
        if (!select.dataset.manual) select.value = '';
        note.textContent = `${info.domain} is not in the domain portfolio yet. Choose a unit to add it there.`;
    }
}

async function createMonitor() {
    const domain = $('monitorDomainInput').value.trim();
    if (!domain) {
        showError('Enter a domain or hostname to monitor');
        return;
    }
    const name = $('monitorNameInput').value.trim();
    const schedule_minutes = Number($('monitorScheduleInput').value || 1440);
    const scan_time = ($('monitorTimeInput') || {}).value || '';
    const record_type = $('monitorTypeInput').value;
    const checks = collectMonitorChecks();
    const org_unit_id = ($('monitorUnitInput') || {}).value || null;
    try {
        const resp = await fetch('/api/monitors', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain, target: domain, name, schedule_minutes, record_type, checks, org_unit_id,
                                   scan_time, scan_tz: browserTimeZone() }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) {
            showError(data.error || 'Failed to create monitor');
            return;
        }
        $('monitorDomainInput').value = '';
        $('monitorNameInput').value = '';
        if ($('monitorTimeInput')) $('monitorTimeInput').value = '';
        if ($('monitorUnitInput')) { $('monitorUnitInput').value = ''; delete $('monitorUnitInput').dataset.manual; }
        if ($('monitorUnitFound')) $('monitorUnitFound').textContent = '';
        await loadMonitors();
    } catch (err) {
        showError('Network error while creating monitor');
    }
}

async function importMonitors() {
    const mode = $('importModeInput').value;
    const domain = $('importDomainInput').value.trim();
    if (!domain) {
        showError('Enter the zone name to import');
        return;
    }

    const payload = {
        mode,
        domain,
        zone_name: domain,
        schedule_minutes: Number($('monitorScheduleInput').value || 1440),
    };
    if (mode === 'zone_file') {
        payload.zone_text = $('zoneTextInput').value;
    } else {
        payload.endpoint = $('ovhEndpointInput').value.trim();
        payload.app_key = $('ovhAppKeyInput').value.trim();
        payload.app_secret = $('ovhAppSecretInput').value.trim();
        payload.consumer_key = $('ovhConsumerKeyInput').value.trim();
    }

    try {
        const resp = await fetch('/api/monitors/import', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) {
            showError(data.error || 'Failed to import monitors');
            return;
        }
        showToast(`Imported ${data.imported} monitor(s) from ${mode === 'zone_file' ? 'the zone file' : 'OVHcloud'}.`);
        await loadMonitors();
    } catch (err) {
        showError('Network error while importing monitors');
    }
}

async function runMonitorScan(monitorId, btn) {
    // The scan runs on the server either way; what was missing was any sign
    // that it had started. This block renders as its own page (/monitoring),
    // which has no progress bar at all, so the percentage goes on the button
    // that was just pressed.
    const label = btn ? btn.textContent : null;
    const setLabel = text => { if (btn) btn.textContent = text; };
    if (btn) btn.disabled = true;
    setLabel('Starting…');
    try {
        const resp = await fetch('/api/monitors/' + monitorId + '/scan/start', { method: 'POST' });
        const data = await resp.json();
        if (handleAuthFailure(resp, data)) return;
        // 409 means this domain is already being scanned — follow that job
        // instead of starting a second one against the same domain.
        if ((!resp.ok && resp.status !== 409) || !data.job_id) {
            showError(data.error || 'Monitor scan failed');
            return;
        }
        rememberJob(data.job_id, data.domain);
        showScanning(data.domain);
        await followJob(data.job_id, {
            onProgress: job => setLabel(job ? `Scanning… ${job.percent || 0}%` : 'Run now'),
            onDone: async job => {
                await loadMonitors();
                if (job.status !== 'error') closeMonitors();
            },
        });
    } catch (err) {
        showError('Network error while running monitor scan');
    } finally {
        // loadMonitors() re-renders the list, so this button may already be
        // detached; restoring it then would write to nothing.
        if (btn && btn.isConnected) {
            btn.disabled = false;
            if (label) btn.textContent = label;
        }
    }
}

async function runDueMonitors() {
    try {
        const resp = await fetch('/api/monitors/run-due', { method: 'POST' });
        const data = await resp.json();
        if (!resp.ok || data.error) {
            showError(data.error || 'Failed to run due monitors');
            return;
        }
        if ((data.processed || 0) === 0) {
            showError(data.running ? 'Scheduler is already processing monitors' : 'No due monitors to run');
        }
        await loadMonitors();
    } catch (err) {
        showError('Network error while running due monitors');
    }
}

async function toggleMonitor(monitor) {
    try {
        const resp = await fetch('/api/monitors/' + monitor.id, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: !monitor.enabled }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) {
            showError(data.error || 'Failed to update monitor');
            return;
        }
        await loadMonitors();
    } catch (err) {
        showError('Network error while updating monitor');
    }
}

async function deleteMonitor(monitorId) {
    if (!confirm('Delete this monitor?')) return;
    try {
        const resp = await fetch('/api/monitors/' + monitorId, { method: 'DELETE' });
        if (resp.ok) await loadMonitors();
        else showError('Failed to delete monitor');
    } catch (err) {
        showError('Network error while deleting monitor');
    }
}

// The latest few only: every event, filtered, is on Monitoring -> Monitor
// events. A hundred lines here pushed "Add monitors" off the page.
const MONITOR_EVENTS_SHOWN = 5;

function renderMonitorEvents(events) {
    const el = $('monitorEventList');
    if (!el) return;
    if (!events.length) {
        el.innerHTML = '<p class="history-empty">No monitor events yet</p>';
        return;
    }
    el.innerHTML = events.slice(0, MONITOR_EVENTS_SHOWN).map(event => {
        const when = event.created_at ? new Date(event.created_at).toLocaleString() : '';
        // An event is a point in time, so this links to the scan that
        // detected it — deliberately not the newest report. "open scan
        // report" read as "the current one" and made the link look stale.
        const scanLink = event.scan_id
            ? ` · <a href="/report/${escapeHtml(String(event.scan_id))}" target="_blank" rel="noopener">report at time of change</a>`
            : ' · <span class="muted">report deleted</span>';
        const snLink = event.servicenow_number
            ? ` · <span class="muted">${escapeHtml(event.servicenow_number)}</span>`
            : '';
        // Change events know the scan they were measured against, so offer a
        // full old-vs-new drill-down on demand.
        const prev = event.details && event.details.previous_scan_id;
        const changeLink = (event.event_type === 'scan_changed' && prev && event.scan_id)
            ? ` · <a href="#" class="event-diff-link" data-a="${escapeHtml(String(prev))}" data-b="${escapeHtml(String(event.scan_id))}">what changed?</a>`
            : '';
        return `<div class="event-item sev-${escapeHtml(event.severity)}">
            <div class="event-head">
                <input type="checkbox" class="event-select" value="${escapeHtml(String(event.id))}" aria-label="Select this event">
                <span class="rec-badge sev-${escapeHtml(event.severity)}">${escapeHtml((event.severity || 'info').toUpperCase())}</span>
                <span class="monitor-meta">${escapeHtml(event.monitor_name || event.monitor_target || '')} · ${escapeHtml(when)}</span>
            </div>
            <div class="event-summary">${escapeHtml(event.summary)}</div>
            <div class="monitor-meta">${escapeHtml(event.event_type || '')}${scanLink}${changeLink}${snLink}</div>
            <div class="event-diff hidden"></div>
        </div>`;
    }).join('');

    el.querySelectorAll('.event-select').forEach(cb => cb.addEventListener('change', syncEventSelection));
    syncEventSelection();
    el.querySelectorAll('.event-diff-link').forEach(link => {
        link.addEventListener('click', async e => {
            e.preventDefault();
            const panel = link.closest('.event-item').querySelector('.event-diff');
            if (!panel.classList.contains('hidden')) { panel.classList.add('hidden'); return; }
            panel.classList.remove('hidden');
            panel.innerHTML = '<p class="history-empty">Comparing…</p>';
            try {
                const resp = await fetch(`/api/compare?a=${link.dataset.a}&b=${link.dataset.b}`);
                const data = await resp.json();
                panel.innerHTML = (!resp.ok || data.error)
                    ? `<p class="status status-fail">${escapeHtml(data.error || 'Compare failed')}</p>`
                    : renderCompareHtml(data);
            } catch (err) {
                panel.innerHTML = '<p class="status status-fail">Network error</p>';
            }
        });
    });
}

// An event raised in error -- an outage of the scanner read as a change of
// the domain -- can be removed, so it stops counting and alarming.
function selectedEventIds() {
    return Array.from(document.querySelectorAll('#monitorEventList .event-select:checked')).map(cb => Number(cb.value));
}

function syncEventSelection() {
    const tools = $('eventTools');
    if (!tools) return;
    const n = selectedEventIds().length;
    tools.classList.toggle('hidden', !n);
    $('eventSelCount').textContent = n ? `${n} event(s) selected` : '';
}

async function deleteSelectedEvents() {
    const ids = selectedEventIds();
    if (!ids.length) return;
    if (!confirm(`Delete ${ids.length} event(s)? They are removed from the history; the reports they point to stay.`)) return;
    try {
        const resp = await fetch('/api/monitor-events/delete', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids }),
        });
        const data = await resp.json();
        if (!resp.ok || data.error) { showError(data.error || 'Could not delete the events'); return; }
        showToast(`${data.deleted} event(s) deleted.`);
        await loadMonitors();
    } catch (e) { showError('Network error while deleting the events'); }
}

// ===== Remediation plan =====
// The order to work in, as links into the list below. It used to repeat each
// item's fix and retest in full, so every urgent item was on the page twice.
function renderRemediationPlan(data) {
    const el = $('remediationPlan');
    if (!el) return;
    const plan = adviceRecs
        .map((r, i) => ({ r, i }))
        .filter(({ r }) => ['critical', 'high', 'medium'].includes(r.severity) && !r.accepted)
        .slice(0, 12);
    if (!plan.length) {
        el.innerHTML = `<div class="rec-empty">${escapeHtml(t('advies.none_priority'))}</div>`;
        return;
    }
    el.innerHTML = `<h4 class="remediation-head">${escapeHtml(t('advies.priority'))}</h4><ol class="remediation-list">` +
        plan.map(({ r, i }) => `<li class="sev-${escapeHtml(r.severity)}"><button type="button" class="remediation-link" data-rec="${i}">`
            + `<span class="rec-badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity.toUpperCase())}</span> `
            + `<span>${escapeHtml(r.title)}</span></button></li>`).join('') +
        '</ol>';
    el.querySelectorAll('.remediation-link').forEach(btn =>
        btn.addEventListener('click', () => openAdvice(Number(btn.dataset.rec))));
}

// ===== Weak authentication =====
function renderWeakAuth(data) {
    const el = $('weakAuthContent');
    if (!el) return;
    if (!data) {
        el.innerHTML = '<p class="status status-warn">Weak-auth check not selected.</p>';
        return;
    }
    if (data.skipped) {
        el.innerHTML = `<p class="status status-warn">${escapeHtml(data.detail || 'Disabled in config (weak_auth.enabled=false).')}</p>`;
        return;
    }
    if (!data.success) {
        el.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'Weak-auth scan failed')}</p>`;
        return;
    }
    const protectedCount = (data.protected_endpoints || []).length;
    const findings = data.findings || [];
    let html = `<p>${escapeHtml(data.detail || '')}</p>`;
    html += `<table class="data-table"><tr><th>Protected endpoints</th><td>${protectedCount}</td></tr>`;
    html += `<tr><th>Attempts</th><td>${escapeHtml(String(data.attempts || 0))}</td></tr>`;
    html += `<tr><th>Weak credentials</th><td><span class="status ${findings.length ? 'status-fail' : 'status-pass'}">${findings.length ? 'FOUND' : 'None detected'}</span></td></tr></table>`;
    if (findings.length) {
        html += '<table class="data-table"><thead><tr><th>URL</th><th>User</th><th>Password</th><th>Method</th><th>Status</th></tr></thead><tbody>';
        for (const f of findings) {
            html += `<tr><td><code>${escapeHtml(f.url || '')}</code></td><td>${escapeHtml(f.username || '')}</td><td><code>${escapeHtml(f.password_masked || '••••')}</code></td><td>${escapeHtml(f.method || '')}</td><td>${escapeHtml(String(f.status_code || ''))}</td></tr>`;
        }
        html += '</tbody></table>';
    }
    el.innerHTML = html;
}

// ===== JS Dependencies & Secrets (passive) =====
function renderJsScan(data) {
    const el = $('jsScanContent');
    if (!el) return;
    if (!data) {
        el.innerHTML = '<p class="status status-warn">JS scan not selected.</p>';
        return;
    }
    if (!data.success) {
        el.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'JS scan failed')}</p>`;
        return;
    }
    const libs = data.vulnerable_libraries || [];
    const secrets = data.secrets_found || [];
    const missingSri = data.missing_sri || [];

    // What was looked at, so "none detected" is read against it: a script
    // that could not be fetched was not found clean.
    const found = data.scripts_found ?? data.scripts_analyzed ?? 0;
    const coverage = [`${data.scripts_analyzed || 0} file(s) analyzed`,
        `${found} script(s) on the page`, `${data.inline_scripts || 0} inline script(s)`];
    if (data.chunks_followed) coverage.push(`${data.chunks_followed} code chunk(s) followed`);
    if (data.scripts_failed) coverage.push(`${data.scripts_failed} could not be fetched`);
    const maps = data.source_maps || [];
    const nothing = !(data.scripts_analyzed || 0) && !(data.inline_scripts || 0);
    let html = `<table class="data-table">`;
    html += `<tr><th>Base URL</th><td><code>${escapeHtml(data.base_url || '')}</code></td></tr>`;
    html += `<tr><th>Coverage</th><td>${escapeHtml(coverage.join(' · '))}</td></tr>`;
    html += `<tr><th>Vulnerable libraries</th><td><span class="status ${libs.length ? 'status-fail' : 'status-pass'}">${libs.length ? `${libs.length} found` : 'None detected'}</span></td></tr>`;
    html += `<tr><th>Exposed secrets</th><td><span class="status ${secrets.length ? 'status-fail' : (nothing ? 'status-warn' : 'status-pass')}">${secrets.length ? `${secrets.length} found` : (nothing ? 'Nothing to analyze' : 'None detected')}</span></td></tr>`;
    html += `<tr><th>Public source maps</th><td><span class="status ${maps.length ? 'status-warn' : 'status-pass'}">${maps.length ? `${maps.length} found` : 'None'}</span></td></tr>`;
    html += `<tr><th>Missing SRI</th><td><span class="status ${missingSri.length ? 'status-warn' : 'status-pass'}">${missingSri.length ? `${missingSri.length} tag(s)` : 'None'}</span></td></tr>`;
    html += `</table>`;

    if (libs.length) {
        html += '<p style="margin-top:0.75rem;font-weight:600">Vulnerable libraries:</p>';
        html += '<table class="data-table"><thead><tr><th>Library</th><th>Version</th><th>CVEs</th><th>Source</th></tr></thead><tbody>';
        for (const lib of libs) {
            html += `<tr><td>${escapeHtml(lib.library)}</td><td>${escapeHtml(lib.version)}</td><td>${escapeHtml((lib.cves || []).join(', '))}</td><td style="word-break:break-all"><code>${escapeHtml(lib.source || '')}</code></td></tr>`;
        }
        html += '</tbody></table>';
    }

    if (secrets.length) {
        html += '<p style="margin-top:0.75rem;font-weight:600">Exposed secrets:</p>';
        html += '<table class="data-table stack-table"><thead><tr><th>Severity</th><th>Type</th><th>Masked value</th><th>Source</th></tr></thead><tbody>';
        for (const s of secrets) {
            const also = s.also_in ? ` <span class="muted">+${escapeHtml(String(s.also_in))} other file(s)</span>` : '';
            html += `<tr><td>${s.severity ? sevBadge(s.severity) : ''}</td><td>${escapeHtml(s.type)}</td><td><code>${escapeHtml(s.masked_value)}</code></td><td style="word-break:break-all"><code>${escapeHtml(s.source || '')}</code>${also}</td></tr>`;
        }
        html += '</tbody></table>';
    }

    if (maps.length) {
        html += '<p style="margin-top:0.75rem;font-weight:600">Public source maps (original source readable by anyone):</p><ul>';
        for (const m of maps) html += `<li style="word-break:break-all"><code>${escapeHtml(m)}</code></li>`;
        html += '</ul>';
    }

    if (missingSri.length) {
        html += '<p style="margin-top:0.75rem;font-weight:600">Third-party tags without SRI:</p>';
        html += '<table class="data-table"><thead><tr><th>Tag</th><th>Source</th></tr></thead><tbody>';
        for (const m of missingSri) {
            html += `<tr><td>${escapeHtml(m.tag)}</td><td style="word-break:break-all"><code>${escapeHtml(m.src || '')}</code></td></tr>`;
        }
        html += '</tbody></table>';
    }

    el.innerHTML = html;
}

// ===== Own infrastructure =====
// Open relay and open resolver, per host. A host that would not talk to the
// scanner was not measured -- usually the right behaviour, never a finding.
function renderOwnInfra(data) {
    const el = $('ownInfraContent');
    if (!el || !data) return;
    const verdict = (value, yes, no) => value === true
        ? `<span class="status status-fail">${escapeHtml(yes)}</span>`
        : value === false ? `<span class="status status-pass">${escapeHtml(no)}</span>`
        : '<span class="status status-warn">Not measured</span>';
    const part = (title, result, rows) => {
        if (!result) return '';
        if (result.state !== 'measured') {
            return `<p><strong>${escapeHtml(title)}:</strong> <span class="muted">${escapeHtml(result.reason || 'Not tested')}</span></p>`;
        }
        return `<p style="margin-top:0.5rem"><strong>${escapeHtml(title)}</strong></p>`
            + '<table class="data-table stack-table"><thead><tr><th>Host</th><th>Result</th><th>Detail</th></tr></thead><tbody>'
            + rows.join('') + '</tbody></table>';
    };
    const relay = data.relay || {};
    const resolver = data.resolver || {};
    el.innerHTML = part('Open relay', relay, (relay.hosts || []).map(h =>
            `<tr><td><code>${escapeHtml(h.host)}</code></td><td>${verdict(h.relays, 'Relays for strangers', 'Refuses to relay')}</td><td>${escapeHtml(h.detail || '')}</td></tr>`))
        + part('Open resolver', resolver, (resolver.nameservers || []).map(n =>
            `<tr><td><code>${escapeHtml(n.address)}</code></td><td>${verdict(n.recurses, 'Resolves for anyone', 'Refuses recursion')}</td><td>${escapeHtml(n.detail || '')}</td></tr>`));
}

// ===== Active Vulnerability Scan =====
function renderActiveScan(data) {
    const el = $('activeScanContent');
    if (!el) return;
    if (!data) {
        el.innerHTML = '<p class="status status-warn">Active scan not selected.</p>';
        return;
    }
    if (data.skipped) {
        el.innerHTML = `<p class="status status-warn">${escapeHtml(data.detail || 'Disabled in config (active_scan.enabled=false).')}</p>`;
        return;
    }
    if (!data.success) {
        el.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'Active scan failed')}</p>`;
        return;
    }
    const findings = data.findings || [];
    let html = `<p>${escapeHtml(data.detail || '')}</p>`;
    html += `<table class="data-table">`;
    html += `<tr><th>Pages crawled</th><td>${escapeHtml(String(data.pages_crawled || 0))}</td></tr>`;
    html += `<tr><th>Targets discovered</th><td>${escapeHtml(String(data.targets_discovered || 0))}</td></tr>`;
    html += `<tr><th>Requests sent</th><td>${escapeHtml(String(data.attempts || 0))} / ${escapeHtml(String(data.max_requests || 0))}</td></tr>`;
    html += `<tr><th>Vulnerabilities</th><td><span class="status ${findings.length ? 'status-fail' : 'status-pass'}">${findings.length ? `${findings.length} FOUND` : 'None detected'}</span></td></tr>`;
    html += `</table>`;

    if (findings.length) {
        html += '<table class="data-table"><thead><tr><th>Type</th><th>URL</th><th>Param</th><th>Evidence</th></tr></thead><tbody>';
        for (const f of findings) {
            html += `<tr><td>${escapeHtml(f.type)}</td><td style="word-break:break-all"><code>${escapeHtml(f.url || '')}</code></td><td>${escapeHtml(f.param || '')}</td><td>${escapeHtml(f.evidence || '')}</td></tr>`;
        }
        html += '</tbody></table>';
    }

    el.innerHTML = html;
}

// ===== HubSpot / Cloudflare =====
function renderHubspot(data) {
    const summaryEl = $('hubspotSummary');
    const findingsEl = $('hubspotFindings');
    if (!summaryEl || !findingsEl) return;
    if (!data || !data.success) {
        summaryEl.innerHTML = `<p class="status status-warn">${escapeHtml(data?.error || 'HubSpot/Cloudflare scan not available')}</p>`;
        findingsEl.innerHTML = '';
        return;
    }
    const hs = data.hubspot || {};
    const cf = data.cloudflare || {};
    summaryEl.innerHTML = `<table class="data-table">
        <tr><th>HubSpot</th><td><span class="status ${hs.detected ? 'status-pass' : 'status-warn'}">${hs.detected ? 'Detected' : 'Not detected'}</span></td></tr>
        <tr><th>Cloudflare</th><td><span class="status ${cf.detected ? 'status-pass' : 'status-warn'}">${cf.detected ? 'Detected' : 'Not detected'}</span></td></tr>
        <tr><th>Behind Cloudflare</th><td>${data.behind_cloudflare ? 'Yes' : 'No'}</td></tr>
        <tr><th>Portal IDs</th><td>${escapeHtml((hs.portal_ids || []).join(', ') || '-')}</td></tr>
        <tr><th>Cookies</th><td>${escapeHtml((data.cookies_seen || []).join(', ') || '-')}</td></tr>
        <tr><th>Final status</th><td>${escapeHtml(String(data.final_status || '-'))}</td></tr>
    </table>`;

    const findings = data.findings || [];
    if (!findings.length) {
        findingsEl.innerHTML = '<div class="rec-empty">No HubSpot/Cloudflare remediation items.</div>';
        return;
    }
    findingsEl.innerHTML = findings.map(f => `<article class="rec sev-${escapeHtml(f.severity)}">
        <div class="rec-head">
            <span class="rec-badge sev-${escapeHtml(f.severity)}">${escapeHtml((f.severity || 'info').toUpperCase())}</span>
            <h4>${escapeHtml(f.title)}</h4>
        </div>
        <div class="rec-body">
            <p><strong>${escapeHtml(t('advies.problem'))}:</strong> ${escapeHtml(f.problem || '')}</p>
            <p><strong>${escapeHtml(t('advies.fix'))}:</strong> ${escapeHtml(f.fix || '')}</p>
            ${f.reference ? `<p><strong>${escapeHtml(t('advies.reference'))}:</strong> <a href="${escapeHtml(f.reference)}" target="_blank" rel="noopener noreferrer">${escapeHtml(f.reference)}</a></p>` : ''}
        </div>
    </article>`).join('');
}

// ===== Rapid7 InsightVM / Nexpose =====
function renderRapid7(data) {
    const summaryEl = $('rapid7Summary');
    const findingsEl = $('rapid7Findings');
    if (!summaryEl || !findingsEl) return;

    if (!data) {
        summaryEl.innerHTML = `<p class="status status-warn">${escapeHtml(t('rapid7_ui.empty'))}</p>`;
        findingsEl.innerHTML = '';
        return;
    }
    if (data.disabled) {
        summaryEl.innerHTML = `<p class="status status-warn">${escapeHtml(t('rapid7_ui.disabled'))}</p>`;
        findingsEl.innerHTML = '';
        return;
    }
    if (!data.success) {
        summaryEl.innerHTML = `<p class="status status-warn">${escapeHtml(data.error || t('rapid7_ui.empty'))}</p>`;
        findingsEl.innerHTML = '';
        return;
    }

    const bySev = data.by_severity || {};
    const sevChips = Object.keys(bySev).map(s =>
        `<span class="chip sev-${escapeHtml(s)}"><span class="chip-count">${escapeHtml(String(bySev[s]))}</span> ${escapeHtml(s)}</span>`
    ).join('');
    summaryEl.innerHTML = `<table class="data-table">
        <tr><th>Matched findings</th><td>${escapeHtml(String(data.finding_count || 0))}</td></tr>
        <tr><th>By severity</th><td><div class="rec-summary">${sevChips || '-'}</div></td></tr>
        <tr><th>Source</th><td>InsightVM / Nexpose export</td></tr>
    </table>`;

    const findings = data.findings || [];
    if (!findings.length) {
        findingsEl.innerHTML = `<div class="rec-empty">${escapeHtml(t('rapid7_ui.empty'))}</div>`;
        return;
    }
    findingsEl.innerHTML = findings.map(f => {
        const cves = (f.cves || []).join(', ');
        const host = f.hostname || f.asset_ip || '-';
        const loc = f.port ? `${host}:${f.port}` : host;
        return `<article class="rec sev-${escapeHtml(f.severity || 'info')}">
            <div class="rec-head">
                <span class="rec-badge sev-${escapeHtml(f.severity || 'info')}">${escapeHtml((f.severity || 'info').toUpperCase())}</span>
                <h4>${escapeHtml(f.title || '')}</h4>
            </div>
            <div class="rec-body">
                <p><strong>Asset:</strong> ${escapeHtml(loc)}</p>
                ${f.cvss != null ? `<p><strong>CVSS:</strong> ${escapeHtml(String(f.cvss))}</p>` : ''}
                ${cves ? `<p><strong>CVE:</strong> ${escapeHtml(cves)}</p>` : ''}
                ${f.description ? `<p><strong>${escapeHtml(t('advies.problem'))}:</strong> ${escapeHtml(f.description)}</p>` : ''}
                ${f.solution ? `<p><strong>${escapeHtml(t('advies.fix'))}:</strong> ${escapeHtml(f.solution)}</p>` : ''}
            </div>
        </article>`;
    }).join('');
}

async function uploadRapid7Export() {
    const input = $('rapid7FileInput');
    const status = $('rapid7ImportStatus');
    if (!input || !input.files || !input.files[0]) {
        showError('Select a CSV or XLSX InsightVM/Nexpose export first.');
        return;
    }
    const form = new FormData();
    form.append('file', input.files[0]);
    if (status) status.innerHTML = `<p class="history-empty">${escapeHtml(t('common.loading'))}</p>`;
    try {
        const resp = await fetch('/api/vuln-imports', { method: 'POST', body: form });
        const data = await resp.json();
        if (handleAuthFailure(resp, data)) return;
        if (!resp.ok) {
            showError(data.error || 'Import failed');
            if (status) status.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'Import failed')}</p>`;
            return;
        }
        const s = data.summary || {};
        if (status) {
            status.innerHTML = `<p class="status status-pass">Imported ${escapeHtml(String(s.findings || 0))} findings across ${escapeHtml(String(s.assets || 0))} assets.</p>`;
        }
        await loadRapid7Imports();
    } catch (err) {
        showError(t('errors.network'));
    }
}

async function syncRapid7Api() {
    const status = $('rapid7ImportStatus');
    if (status) status.innerHTML = `<p class="history-empty">${escapeHtml(t('common.loading'))}</p>`;
    try {
        const resp = await fetch('/api/vuln-imports/sync', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
        });
        const data = await resp.json();
        if (handleAuthFailure(resp, data)) return;
        if (!resp.ok || !data.ok) {
            showError(data.error || 'API sync failed');
            if (status) status.innerHTML = `<p class="status status-fail">${escapeHtml(data.error || 'API sync failed')}</p>`;
            return;
        }
        const s = data.summary || {};
        if (status) {
            status.innerHTML = `<p class="status status-pass">API sync (${escapeHtml(data.mode || '')}): ${escapeHtml(String(s.findings || data.findings_stored || 0))} findings · ${escapeHtml(String(s.assets || 0))} assets</p>`;
        }
        await loadRapid7Imports();
    } catch (err) {
        showError(t('errors.network'));
    }
}

async function loadRapid7Imports() {
    const list = $('rapid7ImportList');
    if (!list) return;
    list.innerHTML = `<p class="history-empty">${escapeHtml(t('common.loading'))}</p>`;
    try {
        const resp = await fetch('/api/vuln-imports');
        const data = await resp.json();
        if (handleAuthFailure(resp, data)) return;
        const imports = data.imports || [];
        if (!imports.length) {
            list.innerHTML = `<p class="history-empty">${escapeHtml(t('rapid7_ui.empty'))}</p>`;
            return;
        }
        list.innerHTML = imports.map(item => {
            const by = (item.summary && item.summary.by_severity) || {};
            const sev = Object.keys(by).map(k => `${k}:${by[k]}`).join(' · ') || '-';
            return `<div class="event-item">
                <strong>${escapeHtml(item.filename || ('#' + item.id))}</strong>
                <div class="monitor-meta">${escapeHtml(item.source_format || '')} · ${escapeHtml(String(item.finding_count || 0))} findings · ${escapeHtml(sev)}</div>
                <div class="monitor-meta">${escapeHtml(item.imported_at || '')}</div>
            </div>`;
        }).join('');
    } catch (err) {
        list.innerHTML = `<p class="status status-fail">${escapeHtml(t('errors.network'))}</p>`;
    }
}

function formatCacheAge(seconds) {
    const n = Number(seconds) || 0;
    if (n < 3600) return `${Math.max(1, Math.round(n / 60))} min`;
    const hours = n / 3600;
    return hours < 24 ? `${Math.round(hours)} h` : `${Math.round(hours / 24)} d`;
}

function cacheNote(section) {
    if (!section || !section.cached) return '';
    return `<p class="monitor-meta">Reused from an earlier lookup ${escapeHtml(formatCacheAge(section.cache_age_seconds))} ago — tick "Force fresh third-party lookups" to query again.</p>`;
}

// ===== OSINT =====

// "Not configured" and "zero detections" are different answers and must not
// render the same: without an API key VirusTotal never ran, so a green 0 there
// would be a verdict about something that was never checked.
function vtSummaryCell(s, vt) {
    if (!s.virustotal_measured) {
        // No key is "not configured"; a key whose lookup failed is not measured.
        return vt && !vt.skipped && vt.error
            ? '<span class="status status-warn">Not measured</span>'
            : '<span class="muted">not configured</span>';
    }
    const mal = Number(s.virustotal_malicious || 0);
    const susp = Number(s.virustotal_suspicious || 0);
    const cls = mal >= 2 ? 'status-fail' : ((mal + susp) > 0 ? 'status-warn' : 'status-pass');
    return `<span class="status ${cls}">${escapeHtml(String(mal))} malicious / ${escapeHtml(String(susp))} suspicious</span>`;
}

function renderOsint(data) {
    const summaryEl = $('osintSummary');
    const ctEl = $('osintCt');
    const ipEl = $('osintIp');
    const wbEl = $('osintWayback');
    const threatEl = $('osintThreats');
    if (!summaryEl) return;

    if (!data || !data.success) {
        const msg = `<p class="status status-warn">${escapeHtml(data?.error || 'OSINT not available')}</p>`;
        summaryEl.innerHTML = msg;
        ctEl.innerHTML = ipEl.innerHTML = wbEl.innerHTML = threatEl.innerHTML = '';
        return;
    }

    const s = data.summary || {};
    // A source that was not reached has no count: null is "not measured",
    // never 0 and never green.
    const count = v => (v === null ? '<span class="status status-warn">Not measured</span>' : escapeHtml(String(v || 0)));
    const threatCell = s.threat_hits === null
        ? count(null)
        : `<span class="status ${s.listed_in_threat_feeds ? 'status-fail' : 'status-pass'}">${escapeHtml(String(s.threat_hits || 0))}</span>`;
    const dnsNote = (s.dns_failures || []).length >= 2
        ? `<p class="status status-warn">This server could not look up ${escapeHtml(String(s.dns_failures.length))} of the sources during the scan: its own DNS did not answer. Those results are not measured; scan again later.</p>`
        : '';
    // Cached data is still an answer, but it is yesterday's answer, and a
    // silent reuse would read as a fresh confirmation that nothing changed.
    summaryEl.innerHTML = cacheNote(data) + dnsNote + `<table class="data-table">
        <tr><th>Related hostnames (CT)</th><td>${count(s.subdomain_count)}</td></tr>
        <tr><th>Wayback snapshots</th><td>${count(s.wayback_count)}</td></tr>
        <tr><th>Threat feed hits</th><td>${threatCell}</td></tr>
        <tr><th>VirusTotal detections</th><td>${vtSummaryCell(s, data.sources?.virustotal)}</td></tr>
        <tr><th>IP</th><td>${escapeHtml(s.ip || '-')}</td></tr>
        <tr><th>ASN</th><td>${escapeHtml(s.asn || '-')}</td></tr>
        <tr><th>Country</th><td>${escapeHtml(s.country || '-')}</td></tr>
    </table>`;

    const ct = data.sources?.certificate_transparency || {};
    if (!ct.success) {
        ctEl.innerHTML = `<p class="status status-warn">${escapeHtml(ct.error || 'crt.sh lookup failed')}</p>`;
    } else {
        const hosts = (ct.subdomains || []).slice(0, 40).map(h => `<div class="dns-record"><span class="record-type">HOST</span><span class="dns-value">${escapeHtml(h)}</span></div>`).join('');
        ctEl.innerHTML = `<p class="status status-pass">${escapeHtml(String(ct.subdomain_count || 0))} related hostname(s) · ${escapeHtml(String(ct.certificate_count || 0))} cert row(s)</p>${hosts || '<p class="history-empty">No related hostnames found</p>'}`;
    }

    const ip = data.sources?.ip_context || {};
    if (!ip.success) {
        ipEl.innerHTML = `<p class="status status-warn">${escapeHtml(ip.error || 'IP context unavailable')}</p>`;
    } else {
        const g = ip.geo || {};
        const loc = ip.location || {};
        // None is "not measured": without ip-api.com there is no hosting or
        // proxy verdict, and "No" would have been a claim nobody made.
        const nm = '<span class="muted">Not measured</span>';
        const flag = v => (v === null || v === undefined ? nm : (v ? 'Yes' : 'No'));
        const place = loc.state === 'measured' ? escapeHtml([g.city, g.country].filter(Boolean).join(', ') || '-')
            : loc.state === 'not_configured' ? '<span class="muted">Not configured</span>' : nm;
        const net = ip.network || {};
        const sources = [net.source && `Network: ${net.source}`, loc.state === 'measured' && loc.source && `Location: ${loc.source}`].filter(Boolean).join(' · ');
        ipEl.innerHTML = `<table class="data-table">
            <tr><th>IP</th><td>${escapeHtml(ip.ip || '-')}</td></tr>
            <tr><th>ASN</th><td>${escapeHtml(g.asn || '-')}</td></tr>
            <tr><th>Prefix</th><td>${escapeHtml(g.prefix || '-')}</td></tr>
            <tr><th>Registered in</th><td>${escapeHtml(g.registered_country || '-')}</td></tr>
            <tr><th>Location</th><td>${place}</td></tr>
            <tr><th>Hosting</th><td>${flag(g.hosting)}</td></tr>
            <tr><th>Proxy</th><td>${flag(g.proxy)}</td></tr>
        </table>` + (sources ? `<p class="http-meta"><span>${escapeHtml(sources)}</span></p>` : '')
            + (loc.state === 'measured' && loc.attribution ? `<p class="http-meta"><span>${escapeHtml(loc.attribution)}</span></p>` : '');
    }

    const wb = data.sources?.wayback || {};
    if (!wb.success) {
        wbEl.innerHTML = `<p class="status status-warn">${escapeHtml(wb.error || 'Wayback lookup failed')}</p>`;
    } else if (!(wb.snapshots || []).length) {
        wbEl.innerHTML = '<p class="history-empty">No Wayback snapshots found</p>';
    } else {
        wbEl.innerHTML = (wb.snapshots || []).map(s => `<div class="dns-record"><span class="record-type">${escapeHtml(String(s.status || ''))}</span><span class="dns-value"><a href="${escapeHtml(s.archive_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.timestamp)} · ${escapeHtml(s.url)}</a></span></div>`).join('');
    }

    const tf = data.sources?.threatfox || {};
    const uh = data.sources?.urlhaus || {};
    const otx = data.sources?.otx || {};
    const vt = data.sources?.virustotal || {};
    let threatHtml = '';
    [tf, uh, otx, vt].forEach(src => {
        if (!src || !src.source) return;
        if (src.skipped) {
            // The raw message is just a bare env var name; say where it goes.
            threatHtml += `<p class="status status-warn">${escapeHtml(src.source)}: ${escapeHtml(src.message || 'not configured')} — see <a href="/admin/settings">Settings → Optional API keys</a> for where to set this.</p>`;
            return;
        }
        if (!src.success) {
            // The source in its own element, so the message after it is a
            // sentence of its own (and translated as one).
            threatHtml += `<p class="status status-warn"><span class="feed-src">${escapeHtml(src.source)}</span> <span>${escapeHtml(src.error || 'failed')}</span></p>`;
            return;
        }
        // VirusTotal counts engines, not feed hits, and one lone detection
        // among ~90 engines is usually a false positive — so it gets its own
        // wording and only turns red once engines agree.
        if (src === vt) {
            const mal = Number(src.malicious || 0);
            const susp = Number(src.suspicious || 0);
            const vtCls = mal >= 2 ? 'status-fail' : ((mal + susp) > 0 ? 'status-warn' : 'status-pass');
            const rep = (src.reputation === null || src.reputation === undefined)
                ? '' : ` · community score ${escapeHtml(String(src.reputation))}`;
            threatHtml += `<p class="status ${vtCls}">${escapeHtml(src.source)}: ${escapeHtml(String(mal))} malicious, ${escapeHtml(String(susp))} suspicious of ${escapeHtml(String(mal + susp + Number(src.harmless || 0) + Number(src.undetected || 0)))} engines${rep}</p>`;
            if ((src.flagged_by || []).length) {
                threatHtml += `<p class="http-meta"><span>Flagged by: ${escapeHtml((src.flagged_by || []).join(', '))}</span></p>`;
            }
            if (mal === 1 && !susp) {
                threatHtml += '<p class="http-meta"><span>A single engine disagreeing with the rest is commonly a false positive — confirm on the VirusTotal report before acting.</span></p>';
            }
            return;
        }
        const count = src.hit_count || src.url_count || src.pulses || 0;
        const cls = count > 0 ? 'status-fail' : 'status-pass';
        threatHtml += `<p class="status ${cls}">${escapeHtml(src.source)}: ${escapeHtml(String(count))} hit(s)</p>`;
        // A partial result: the threat signal came through, only the extra
        // context did not. Say so instead of implying the whole feed failed.
        if (src.passive_dns_error) {
            threatHtml += `<p class="http-meta"><span>Passive DNS unavailable (${escapeHtml(src.passive_dns_error)}) — the pulse count above is still valid.</span></p>`;
        }
    });
    threatEl.innerHTML = threatHtml || '<p class="history-empty">No threat intel results</p>';
}

// ===== Ports =====
function renderPorts(data) {
    const el = $('portsContent');
    if (!data) { el.innerHTML = '<p>-</p>'; return; }
    if (data.error) {
        el.innerHTML = `<p class="status status-warn">${escapeHtml(data.error)}</p>`;
        return;
    }

    let html = '';
    if (data.ip) html += `<p style="font-size:0.82rem;color:var(--text-muted);margin-bottom:0.75rem">IP: ${escapeHtml(data.ip)}</p>`;
    html += `<p style="margin-bottom:0.75rem">${escapeHtml(String(data.open?.length || 0))} open port(s) found</p>`;

    html += '<div class="port-grid">';
    for (const p of (data.open || [])) {
        html += `<div class="port-item port-open"><span class="port-dot"></span> ${escapeHtml(String(p.port))} <span style="color:var(--text-muted)">${escapeHtml(p.service)}</span></div>`;
    }
    for (const p of (data.closed || [])) {
        html += `<div class="port-item port-closed"><span class="port-dot"></span> ${escapeHtml(String(p.port))} <span style="color:var(--text-muted)">${escapeHtml(p.service)}</span></div>`;
    }
    html += '</div>';
    el.innerHTML = html;
}

