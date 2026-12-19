// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// Runs before first paint: colour the page in the theme it will open in, so nothing flashes.
// Enhanced navigation removes this inline style and body data-theme, because the server
// document does not have them. light-dark() then treats color-scheme: normal as light, while
// the galaxy falls through to the operating system scheme. Put the saved theme back.
(function () {
    function apply() {
        try {
            var saved = JSON.parse(localStorage.getItem('sigyll-portal-theme') || 'null');
            // The theme component saves the accent colour beside the mode and puts a saved one back over the
            // page's own, so a browser that last saw an earlier accent would keep it. Only the mode is kept.
            if (saved && (saved.primaryColor || saved.neutralColor)) {
                saved = { mode: saved.mode };
                localStorage.setItem('sigyll-portal-theme', JSON.stringify(saved));
            }
            var mode = saved && saved.mode;
            var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
            var root = document.documentElement;
            root.style.backgroundColor = dark ? '#0b1220' : '#f3f4f8';
            root.style.colorScheme = dark ? 'dark' : 'light';
            if (document.body) document.body.dataset.theme = dark ? 'dark' : 'light';
        } catch (e) { }
    }

    apply();

    function hook() {
        if (window.Blazor && window.Blazor.addEventListener)
            window.Blazor.addEventListener('enhancedload', apply);
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', hook);
    else hook();
})();
