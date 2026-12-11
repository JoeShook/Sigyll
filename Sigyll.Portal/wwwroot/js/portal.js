// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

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
