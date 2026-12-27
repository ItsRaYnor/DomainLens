// Shared by every page, and loaded before the page's own scripts.
//
// escapeHtml is what keeps text from a scanned site from becoming markup. It
// stood in seven files; a gap closed in one would have stayed open in six.

function escapeHtml(value) {
    return String(value === null || value === undefined ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function on(id, event, handler) {
    const el = document.getElementById(id);
    if (el) el.addEventListener(event, handler);
    return el;
}

// A moment as the page shows it; '' for no moment at all, and the text itself
// when it is not one, rather than "Invalid Date".
function whenText(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso)
        : d.toLocaleString(DomainLensI18n.dateLocale(), { dateStyle: 'medium', timeStyle: 'short' });
}

function formatCacheAge(seconds) {
    const n = Number(seconds) || 0;
    if (n < 3600) return `${Math.max(1, Math.round(n / 60))} min`;
    const hours = n / 3600;
    return hours < 24 ? `${Math.round(hours)} h` : `${Math.round(hours / 24)} d`;
}
