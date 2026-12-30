// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// The side menu folds down to its icons from the header's menu button. On a narrow screen it starts folded, so the
// page (and the landing galaxy) get the width; crossing back to a wide window opens it. The layout is drawn
// without a circuit, and enhanced navigation draws the menu open again, so the state is kept here.
(function () {
    var narrow = window.matchMedia('(max-width: 860px)');
    var collapsed = narrow.matches;

    function apply() {
        var nav = document.querySelector('.app-nav');
        if (!nav) return;
        nav.classList.toggle('collapsed', collapsed);
    }

    // The header's menu button. On a phone-width screen its checkbox opens the menu over the page (look.css). On a
    // wider one the same press folds the menu down to its icons and back.
    document.addEventListener('change', function (e) {
        if (!e.target || e.target.id !== 'app-nav-toggle') return;
        if (window.matchMedia('(max-width: 640px)').matches) return;
        collapsed = !collapsed;
        apply();
    });
    narrow.addEventListener('change', function () {
        collapsed = narrow.matches;
        apply();
    });

    apply();
    document.addEventListener('DOMContentLoaded', apply);
    if (window.Blazor && window.Blazor.addEventListener)
        window.Blazor.addEventListener('enhancedload', apply);
})();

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
    // A link the browser follows itself, as Sign in is so that it can go on to the sign-in provider, starts no
    // enhanced navigation; the bar starts on the press. A download leaves the page where it is, so it gets no bar.
    document.addEventListener('click', function (e) {
        var link = e.target && e.target.closest && e.target.closest('[data-enhance-nav="false"]');
        if (link && !link.hasAttribute('download') && !e.defaultPrevented && e.button === 0
            && !e.ctrlKey && !e.metaKey && !e.shiftKey) start();
    });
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

// A session ends after a while without activity. An open page makes no requests of its own, so while the person is
// active this calls the server to keep the session alive, and once they have been idle for the time in the page's
// sigyll-idle-minutes (App.razor) it leaves for the page that says so. Activity in one window counts for the others.
// The server holds a session to the same limits without this script.
(function () {
    var key = 'sigyll-portal-last-activity';
    var last = 0, lastPing = 0, signedIn = false, leaving = false;

    // Read each time: signing in or out can change the page without loading it whole.
    function idleMs() {
        var meta = document.querySelector('meta[name="sigyll-idle-minutes"]');
        var ms = meta ? parseFloat(meta.content) * 60000 : 0;
        return ms > 0 ? ms : 0;
    }
    function latest() {
        var shared = 0;
        try { shared = Number(localStorage.getItem(key)) || 0; } catch (e) { /* no storage: this window only */ }
        return Math.max(last, Math.min(shared, Date.now()));
    }
    function touch() {
        last = Date.now();
        try { localStorage.setItem(key, String(last)); } catch (e) { /* no storage: this window only */ }
    }
    function leave(reason) {
        if (leaving) return;
        leaving = true;
        location.href = '/Account/SessionExpired?reason=' + encodeURIComponent(reason)
            + '&returnUrl=' + encodeURIComponent(location.pathname + location.search);
    }
    function ping() {
        lastPing = Date.now();
        fetch('/Account/KeepAlive', { method: 'POST', credentials: 'same-origin' }).then(function (response) {
            if (response.status === 401) return response.text().then(leave);
        }).catch(function () { /* no network: the next one tries again */ });
    }
    // Whether the page can stay.
    function check() {
        var idle = idleMs();
        if (!idle || leaving) { signedIn = false; return false; }
        if (!signedIn) {
            // Opening the page is activity, and has just been a request.
            signedIn = true;
            touch();
            lastPing = last;
            return true;
        }
        if (Date.now() - latest() >= idle) { leave('idle'); return false; }
        if (latest() > lastPing && Date.now() - lastPing >= Math.min(90000, idle / 3)) ping();
        return true;
    }
    // Checked before it counts: the first movement after a computer wakes must not bring an idle session back.
    function active() {
        if (Date.now() - last < 1000) return;
        if (check()) touch();
    }

    ['mousedown', 'mousemove', 'keydown', 'wheel', 'touchstart'].forEach(function (name) {
        document.addEventListener(name, active, { passive: true });
    });
    document.addEventListener('visibilitychange', function () { if (!document.hidden) check(); });
    window.addEventListener('pageshow', function (e) {
        if (!e.persisted) return;
        // Back from the browser's cache: the session may have ended since.
        leaving = false;
        if (check()) ping();
    });
    window.setInterval(check, 15000);
    check();
})();
