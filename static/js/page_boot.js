// Minimal bootstrap for pages whose only client-side need is translations.
// Kept as an external file because the app serves a strict CSP
// (script-src 'self', no 'unsafe-inline'), so inline <script> is blocked.
(function () {
    'use strict';
    // A form that destroys something asks first. The question is in
    // data-confirm: an onsubmit attribute is inline script, which the CSP
    // blocks, and a blocked question is a form that submits without asking.
    document.addEventListener('submit', e => {
        const question = e.target.dataset.confirm;
        if (question && !window.confirm(question)) e.preventDefault();
    });
    document.addEventListener('DOMContentLoaded', () => {
        try {
            DomainLensI18n.init(DomainLensI18n.pageLocale());
        } catch (e) {
            console.error('i18n init failed', e);
        }
    });
})();
