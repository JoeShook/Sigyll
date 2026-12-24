// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// On a narrow screen the nav menu starts collapsed, so the page (and the landing galaxy) get the width.
// Expanding it again is the menu button. Crossing back to a wide window opens it, which is how it is drawn.
(function () {
    var narrow = window.matchMedia('(max-width: 860px)');
    var wasNarrow = narrow.matches;

    function expander() {
        return document.querySelector('.fluent-nav-menu .expander');
    }

    function fitNav() {
        var button = expander();
        if (!button) return false;
        var nav = document.querySelector('.fluent-nav-menu');
        var wide = nav && nav.getBoundingClientRect().width > 80;
        if (narrow.matches && wide && button.getAttribute('aria-expanded') !== 'false') button.click();
        nav = document.querySelector('.fluent-nav-menu');
        return !narrow.matches || (nav && nav.getBoundingClientRect().width <= 80);
    }

    // The menu's click handler arrives with the Fluent script, after this file. Retry until the rail collapses.
    var tries = 0;
    function untilFit() {
        tries += 1;
        if (!fitNav() && tries < 40) window.setTimeout(untilFit, 100);
    }

    function onChange() {
        var button = expander();
        if (button && !narrow.matches && wasNarrow && button.getAttribute('aria-expanded') !== 'true')
            button.click();
        wasNarrow = narrow.matches;
        tries = 0;
        untilFit();
    }

    untilFit();
    narrow.addEventListener('change', onChange);
    window.addEventListener('load', untilFit);
    if (window.Blazor && window.Blazor.addEventListener)
        window.Blazor.addEventListener('enhancedload', untilFit);
})();

// The header's menu button. On a phone-width screen its checkbox opens the menu over the page (look.css). On a
// wider one the same press folds the menu down to its icons and back, through the menu's own hidden control.
document.addEventListener('change', function (e) {
    if (!e.target || e.target.id !== 'app-nav-toggle') return;
    if (window.matchMedia('(max-width: 640px)').matches) return;
    var own = document.querySelector('.fluent-nav-menu .expander');
    if (own) own.click();
});

// Development-only demo logins on the Login page: a button carries the account to fill in; you still press Log in.
document.addEventListener('click', function (e) {
    var btn = e.target && e.target.closest && e.target.closest('[data-demo-email]');
    if (!btn) return;
    document.getElementById('Input.Email').value = btn.dataset.demoEmail;
    document.getElementById('Input.Password').value = btn.dataset.demoPassword;
});

// "Show password" on the account forms (ShowPassword.razor). Listeners sit on the document so they keep
// working across enhanced navigation. Submitting a form, or coming back to a page from the browser's cache,
// hides the passwords again. Keep this block the same in sigyll.js and portal.js.
(function () {
    function apply(box, show) {
        box.checked = show;
        (box.dataset.showPassword || '').split(' ').forEach(function (id) {
            var input = id && document.getElementById(id);
            if (input) input.type = show ? 'text' : 'password';
        });
    }
    function hideAll(root) {
        root.querySelectorAll('[data-show-password]').forEach(function (box) { apply(box, false); });
    }
    document.addEventListener('change', function (e) {
        var box = e.target && e.target.closest && e.target.closest('[data-show-password]');
        if (box) apply(box, box.checked);
    });
    document.addEventListener('submit', function (e) { hideAll(e.target); }, true);
    window.addEventListener('pageshow', function () { hideAll(document); });
})();

// The phone menu (MainLayout.razor) is a ticked checkbox; following one of its links closes it.
document.addEventListener('click', function (e) {
    if (!(e.target && e.target.closest && e.target.closest('.app-nav a'))) return;
    var toggle = document.getElementById('app-nav-toggle');
    if (toggle) toggle.checked = false;
});

// A bar across the top while a page is on its way (look.css, .nav-progress), so a link or a form that takes a
// while visibly took the press. It waits a moment first: a page that arrives at once shows nothing.
(function () {
    var showAfter = 150;
    var bar = document.createElement('div');
    bar.className = 'nav-progress';
    bar.setAttribute('role', 'progressbar');
    bar.setAttribute('aria-label', 'Loading the page');
    bar.hidden = true;
    var timer = 0;

    function start() {
        if (timer || !bar.hidden) return;
        timer = window.setTimeout(function () {
            timer = 0;
            // Blazor swaps the body's content when a page arrives; put the bar back if it went with it.
            if (!bar.isConnected) document.body.appendChild(bar);
            bar.hidden = false;
            document.documentElement.setAttribute('aria-busy', 'true');
        }, showAfter);
    }

    function stop() {
        window.clearTimeout(timer);
        timer = 0;
        bar.hidden = true;
        document.documentElement.removeAttribute('aria-busy');
    }

    if (window.Blazor && window.Blazor.addEventListener) {
        window.Blazor.addEventListener('enhancednavigationstart', start);
        window.Blazor.addEventListener('enhancednavigationend', stop);
        window.Blazor.addEventListener('enhancedload', stop);
    }
    // A page the browser loads whole (the sign-in redirects, a download) replaces this document, bar and all.
    // Coming back to this one from the browser's cache must not find the bar still running.
    window.addEventListener('pageshow', stop);
})();

// A button with data-copy puts that text on the clipboard and says so for a moment. On the document, so it
// works on pages drawn later.
document.addEventListener('click', function (e) {
    var button = e.target && e.target.closest && e.target.closest('[data-copy]');
    if (!button || !navigator.clipboard) return;
    // The words are in their own element when the button also holds an icon.
    var words = button.querySelector('[data-copy-label]') || button;
    navigator.clipboard.writeText(button.getAttribute('data-copy')).then(function () {
        if (button.dataset.copied) return;
        button.dataset.copied = words.textContent;
        words.textContent = 'Copied';
        window.setTimeout(function () {
            words.textContent = button.dataset.copied;
            delete button.dataset.copied;
        }, 1500);
    });
});

// The account menu in the header is a <details> (MainLayout.razor): it opens by itself. A press anywhere else,
// Escape, or following one of its links closes it.
(function () {
    function open() {
        return document.querySelector('[data-account-menu][open]');
    }
    document.addEventListener('click', function (e) {
        var menu = open();
        if (!menu) return;
        var inside = e.target && e.target.closest && e.target.closest('[data-account-menu]') === menu;
        if (!inside || e.target.closest('.account-menu-panel a')) menu.removeAttribute('open');
    });
    document.addEventListener('keydown', function (e) {
        var menu = open();
        if (e.key !== 'Escape' || !menu) return;
        menu.removeAttribute('open');
        menu.querySelector('summary').focus();
    });
})();
