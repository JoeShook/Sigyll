// Confirming it's you without leaving the page (ConfirmItsYou.razor, /Account/ConfirmInPlace).
// The page gives a one-time ticket; this sends it with the passkey or authenticator code, in a request of the
// browser's own so the session cookie is stamped, and then tells the page to collect the result.
window.sigyllConfirm = (function () {
    var endpoint = '/Account/ConfirmInPlace';
    var bound = null;      // { page, ticket, goId, codeId }
    var start = null;      // what the endpoint said: method, account, anti-forgery header and token
    var busy = false;
    var promptId = null;   // the id of the prompt's own dialog
    var pending = null;    // the passkey request in progress, so closing the prompt can end it

    function panelOf(dialog) {
        return dialog.shadowRoot && dialog.shadowRoot.querySelector('dialog');
    }

    // A modal dialog makes everything outside it unclickable, and that includes the box a password manager's
    // extension puts in the page to offer a passkey: the prompt would wait for a choice nobody can make. So while
    // the browser asks for the passkey, the open dialogs stay where they are but stop being modal, over a shade
    // of their own that keeps the page behind them out of reach.
    function lowerDialogs() {
        var dialogs = Array.from(document.querySelectorAll('fluent-dialog'));
        // In the order they lie: the prompt is on top of whatever was open before it.
        dialogs.sort(function (a, b) { return (a.id === promptId ? 1 : 0) - (b.id === promptId ? 1 : 0); });
        var panels = dialogs.map(panelOf).filter(function (panel) { return panel && panel.open && panel.matches(':modal'); });
        if (panels.length === 0) return null;

        var shade = document.createElement('div');
        shade.id = 'confirm-its-you-shade';
        shade.style.position = 'fixed';
        shade.style.top = shade.style.right = shade.style.bottom = shade.style.left = '0';
        shade.style.zIndex = '9000';
        shade.style.backgroundColor = 'rgba(0, 0, 0, 0.4)';
        document.body.appendChild(shade);
        var styles = panels.map(function (panel, index) {
            var style = panel.style.cssText;
            panel.close();
            panel.style.position = 'fixed';
            panel.style.inset = '0';
            panel.style.margin = 'auto';
            panel.style.zIndex = String(9001 + index);
            panel.show();
            return style;
        });
        return { panels: panels, styles: styles, shade: shade };
    }

    function raiseDialogs(lowered) {
        if (!lowered) return;
        lowered.panels.forEach(function (panel, index) {
            var stillOpen = panel.open;   // the page may have closed it meanwhile (Cancel)
            if (stillOpen) panel.close();
            panel.style.cssText = lowered.styles[index];
            if (stillOpen) panel.showModal();
        });
        lowered.shade.remove();
    }

    function isOpen(dialog) {
        var panel = dialog.shadowRoot && dialog.shadowRoot.querySelector('dialog');
        return !!panel && panel.open;
    }

    async function load() {
        var response = await fetch(endpoint, { credentials: 'same-origin', cache: 'no-store' });
        if (!response.ok) throw new Error('The server responded with status ' + response.status + '.');
        start = await response.json();
        return start;
    }

    async function passkey() {
        if (!window.PublicKeyCredential || typeof PublicKeyCredential.parseRequestOptionsFromJSON !== 'function')
            throw new Error('This browser is missing some passkey features. Update it and try again.');
        var headers = {};
        headers[start.headerName] = start.token;
        var response = await fetch('/Account/PasskeyRequestOptions?username=' + encodeURIComponent(start.account || ''),
            { method: 'POST', credentials: 'same-origin', headers: headers });
        if (!response.ok) throw new Error('The server responded with status ' + response.status + '.');
        var options = PublicKeyCredential.parseRequestOptionsFromJSON(await response.json());
        var credential;
        var lowered = lowerDialogs();
        pending = new AbortController();
        try {
            credential = await navigator.credentials.get({ publicKey: options, signal: pending.signal });
        } finally {
            pending = null;
            raiseDialogs(lowered);
        }
        // Identity requires clientExtensionResults; some authenticators leave it out (see PasskeySubmit.razor.js).
        var json = typeof credential.toJSON === 'function' ? credential.toJSON() : credential;
        if (json && typeof json === 'object' && json.clientExtensionResults == null) json.clientExtensionResults = {};
        return JSON.stringify(json);
    }

    async function confirm() {
        if (busy || !bound) return;
        var mine = bound;
        busy = true;
        try {
            var body = { ticket: mine.ticket };
            if (start.method === 'code') {
                var field = document.getElementById(mine.codeId);
                body.code = (field && field.value || '').trim();
                if (!body.code) {
                    await mine.page.invokeMethodAsync('OnConfirmResult', false, 'Enter the code from your authenticator app.');
                    return;
                }
                await mine.page.invokeMethodAsync('OnConfirming');
            } else {
                await mine.page.invokeMethodAsync('OnConfirming');
                body.credentialJson = await passkey();
            }

            var headers = { 'Content-Type': 'application/json' };
            headers[start.headerName] = start.token;
            var response = await fetch(endpoint,
                { method: 'POST', credentials: 'same-origin', headers: headers, body: JSON.stringify(body) });
            if (!response.ok) throw new Error('The server responded with status ' + response.status + '.');
            var outcome = await response.json();
            if (outcome.lockedOut) {
                window.location.href = '/Account/Lockout';
                return;
            }
            await mine.page.invokeMethodAsync('OnConfirmResult', outcome.succeeded === true, outcome.error || null);
        } catch (error) {
            var message = error && error.name === 'NotAllowedError' ? 'No passkey was provided. Try again.'
                : error && error.name === 'AbortError' ? 'The passkey prompt was closed. Try again.'
                : (error && error.message) || 'That did not work. Try again.';
            try { await mine.page.invokeMethodAsync('OnConfirmResult', false, message); } catch (e) { }
        } finally {
            busy = false;
        }
    }

    function onClick(event) {
        if (!bound) return;
        var go = document.getElementById(bound.goId);
        if (go && (event.target === go || go.contains(event.target))) confirm();
    }

    function onKeyDown(event) {
        if (!bound || event.key !== 'Enter') return;
        var field = document.getElementById(bound.codeId);
        if (field && (event.target === field || field.contains(event.target))) {
            event.preventDefault();
            confirm();
        }
    }

    return {
        // "passkey", "code" or "none": how this operator confirms. Asked before the prompt is drawn.
        method: async function (id) {
            promptId = id;
            return (await load()).method;
        },
        // The prompt closed: a passkey request still waiting ends with it, and the dialog underneath takes keyboard
        // focus again.
        release: function () {
            if (pending) pending.abort();
            var top = Array.from(document.querySelectorAll('fluent-dialog')).filter(isOpen).pop();
            var first = top && top.querySelector('fluent-text-input, fluent-button:not([disabled])');
            if (first && first.focus) first.focus();
        },
        bind: function (page, ticket, goId, codeId) {
            if (!bound) {
                document.addEventListener('click', onClick);
                document.addEventListener('keydown', onKeyDown, true);
            }
            bound = { page: page, ticket: ticket, goId: goId, codeId: codeId };
            var field = document.getElementById(codeId);
            if (field) field.value = '';   // a code typed the last time the prompt was open
            // After the page's own key handling has put focus on Cancel.
            setTimeout(function () {
                var field = document.getElementById(codeId);
                if (field && field.focus && !field.value) field.focus();
            }, 150);
        },
        unbind: function () {
            document.removeEventListener('click', onClick);
            document.removeEventListener('keydown', onKeyDown, true);
            bound = null;
        }
    };
})();
