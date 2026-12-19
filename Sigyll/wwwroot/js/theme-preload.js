// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// Runs before first paint: colour the page in the theme it will open in, so nothing flashes.
try {
    var saved = JSON.parse(localStorage.getItem('sigil-theme') || 'null');
    // The theme component saves the accent colour beside the mode and puts a saved one back over the page's own,
    // so a browser that last saw an earlier accent would keep it. Only the mode is the operator's choice.
    if (saved && (saved.primaryColor || saved.neutralColor)) {
        saved = { mode: saved.mode };
        localStorage.setItem('sigil-theme', JSON.stringify(saved));
    }
    var mode = saved && saved.mode;
    var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.style.backgroundColor = dark ? '#0b1220' : '#f3f4f8';
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
} catch (e) { }
