// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// Runs before first paint: colour the page in the theme it will open in, so nothing flashes.
try {
    // FluentUI keeps the theme under this key and applies it when its script starts.
    var key = 'fluentui-blazor:theme-settings';
    var saved = JSON.parse(localStorage.getItem(key) || 'null');
    // A choice made before the theme moved to that key is carried over once.
    var old = JSON.parse(localStorage.getItem('sigil-theme') || 'null');
    if (old) {
        if ((!saved || !saved.mode) && (old.mode === 'dark' || old.mode === 'light')) {
            saved = saved || {};
            saved.mode = old.mode;
            localStorage.setItem(key, JSON.stringify(saved));
        }
        localStorage.removeItem('sigil-theme');
    }
    var mode = saved && saved.mode;
    var dark = mode === 'dark' || (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.style.backgroundColor = dark ? '#0b1220' : '#f3f4f8';
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
} catch (e) { }
