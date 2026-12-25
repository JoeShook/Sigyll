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
            // FluentUI keeps the theme under this key and applies it when its script starts.
            var key = 'fluentui-blazor:theme-settings';
            var saved = JSON.parse(localStorage.getItem(key) || 'null');
            // A choice made before the theme moved to that key is carried over once.
            var old = JSON.parse(localStorage.getItem('sigyll-portal-theme') || 'null');
            if (old) {
                if ((!saved || !saved.mode) && (old.mode === 'dark' || old.mode === 'light')) {
                    saved = saved || {};
                    saved.mode = old.mode;
                    localStorage.setItem(key, JSON.stringify(saved));
                }
                localStorage.removeItem('sigyll-portal-theme');
            }
            var mode = saved && saved.mode;
            var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
            var root = document.documentElement;
            root.style.backgroundColor = dark ? '#0b1220' : '#f3f4f8';
            root.style.colorScheme = dark ? 'dark' : 'light';
            // FluentUI marks the dark theme with data-theme on the body and leaves it off in the light one.
            if (document.body) {
                if (dark) document.body.dataset.theme = 'dark';
                else delete document.body.dataset.theme;
            }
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
