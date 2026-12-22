// Confirming it's you without leaving the page (ConfirmItsYou.razor, /Account/ConfirmInPlace).
// The page gives a one-time ticket; this sends it with the passkey or authenticator code, in a request of the
// browser's own so the session cookie is stamped, and then tells the page to collect the result.
window.sigyllConfirm = (function () {
    var endpoint = '/Account/ConfirmInPlace';
    var bound = null;      // { page, ticket, goId, codeId }
    var start = null;      // what the endpoint said: method, account, anti-forgery header and token
    var busy = false;
    var released = [];     // dialogs underneath whose hold on keyboard focus is suspended while the prompt is open

    // Two dialogs that both keep focus inside themselves take it from each other without end. The prompt opens
    // over whatever dialog is open, so that one lets go until the prompt closes.
    function suspendFocusHolds(promptId) {
        resumeFocusHolds();
        document.querySelectorAll('fluent-dialog').forEach(function (dialog) {
            if (dialog.id === promptId || dialog.hasAttribute('hidden') || !dialog.trapFocus) return;
            dialog.trapFocus = false;
            // The setting alone leaves the dialog listening; this stops it.
            if (typeof dialog.updateTrapFocus === 'function') dialog.updateTrapFocus(false);
            released.push(dialog);
        });
    }

    function resumeFocusHolds() {
        released.forEach(function (dialog) {
            if (!dialog.isConnected) return;
            dialog.trapFocus = true;
            if (typeof dialog.updateTrapFocus === 'function') dialog.updateTrapFocus();
        });
        released = [];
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
        var credential = await navigator.credentials.get({ publicKey: options });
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
        // The dialog underneath lets go of keyboard focus here, before the prompt appears.
        method: async function (promptId) {
            var method = (await load()).method;
            suspendFocusHolds(promptId);
            return method;
        },
        // The prompt closed: the dialog underneath holds focus again.
        release: function () {
            resumeFocusHolds();
            var top = Array.from(document.querySelectorAll('fluent-dialog')).filter(function (d) { return !d.hasAttribute('hidden'); }).pop();
            var first = top && top.querySelector('fluent-text-field, fluent-button:not([disabled])');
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
            resumeFocusHolds();
            bound = null;
        }
    };
})();
