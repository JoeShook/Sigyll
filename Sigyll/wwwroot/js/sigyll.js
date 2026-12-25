// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

window.sigilCopyText = function(text) {
    return navigator.clipboard.writeText(text).then(function() { return true; }, function() { return false; });
};

// The browser's IANA time zone (e.g. "America/Los_Angeles"), so "Local" times
// follow the operator, not the server. Empty when the browser can't tell.
// True on a phone-width screen; the same width as the narrow-screen rules in site.css.
window.sigilIsNarrowScreen = function() {
    return window.matchMedia('(max-width: 640px)').matches;
};

// Tells the Trust Domains page when the window becomes too narrow for the tree and the details side by side,
// and when it is wide enough again. Returns how it is now. One watcher at a time: a new page replaces the last.
window.sigilWatchExplorerWidth = function(dotnetRef, maxWidth) {
    if (window.sigilExplorerWidth) {
        window.sigilExplorerWidth.query.removeEventListener('change', window.sigilExplorerWidth.changed);
    }
    var query = window.matchMedia('(max-width: ' + maxWidth + 'px)');
    var changed = function() {
        try {
            dotnetRef.invokeMethodAsync('OnExplorerWidthChanged', query.matches).catch(function() { });
        } catch (err) { /* page navigated away; ref is stale */ }
    };
    query.addEventListener('change', changed);
    window.sigilExplorerWidth = { query: query, changed: changed };
    return query.matches;
};

window.sigilTimeZone = function() {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { return ''; }
};

window.sigilDownloadFile = function(url) {
    var a = document.createElement('a');
    a.href = url;
    a.download = '';
    document.body.appendChild(a);
    a.click();
    a.remove();
};

// Save in-memory binary data (base64-encoded, e.g. a freshly assembled .p12) as a file.
window.sigilDownloadBase64 = function(fileName, base64, mimeType) {
    var bin = atob(base64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    var blob = new Blob([bytes], { type: mimeType || 'application/octet-stream' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
};

// Save in-memory text (PEM CSR, private key) as a file without a server round trip.
window.sigilDownloadText = function(fileName, text, mimeType) {
    var blob = new Blob([text], { type: mimeType || 'text/plain' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
};

// FluentDataGrid quirk: when GridTemplateColumns uses minmax/fr/auto and
// ResizableColumns="true", the resize handles only become reliably grabbable
// after the first drag — Fluent's own moveHandler converts every minmax track
// to a fixed pixel width and sets tableLayout: fixed at that point. We do the
// same conversion at init so handles work from first render. Idempotent via
// data-sigil-frozen flag.
window.sigilFreezeResizableGrids = function() {
    requestAnimationFrame(function() {
        document.querySelectorAll('table.fluent-data-grid').forEach(function(grid) {
            if (grid.dataset.sigilFrozen === '1') return;
            if (grid.querySelectorAll('[actual-resize-handle], [resize-handle]').length === 0) return;
            var profile = grid.style.gridTemplateColumns || '';
            if (!/minmax\(|fr\b|\bauto\b/.test(profile)) {
                grid.dataset.sigilFrozen = '1';
                return;
            }
            var headers = grid.querySelectorAll('thead th[cell-type="columnheader"]');
            if (headers.length === 0) return;
            var widths = [];
            for (var i = 0; i < headers.length; i++) {
                var w = headers[i].clientWidth;
                if (w === 0) return; // grid not laid out yet; try next render
                widths.push(w + 'px');
            }
            grid.style.tableLayout = 'fixed';
            grid.style.gridTemplateColumns = widths.join(' ');
            grid.dataset.sigilFrozen = '1';
        });
    });
};

// Tree right-click → call back into Blazor to open the FluentMenu at the cursor.
// Done in JS because Blazor's contextmenu directive on FluentTreeItem (a web component
// with shadow DOM) doesn't fire reliably from inside the shadow content.
window.sigilInitTreeContextMenu = function(dotnetRef) {
    window.sigilTreeMenuRef = dotnetRef;
};
document.addEventListener('contextmenu', function(e) {
    // A tree row, or a certificate row or CRL in a CA's details (those carry the id a tree row would have).
    var item = e.target && e.target.closest && e.target.closest('fluent-tree-item, [data-node-id]');
    if (!item) return;
    var nodeId = item.getAttribute('data-node-id') || item.id;
    e.preventDefault();
    var ref = window.sigilTreeMenuRef;
    if (ref && nodeId) {
        try {
            ref.invokeMethodAsync('OnTreeContextMenuAsync', nodeId, e.clientX, e.clientY, false);
        } catch (err) { /* page navigated away; ref is stale */ }
    }
});
// A click on a tree row selects it and leaves its branch as it is; only the arrow opens or closes a branch.
// FluentUI 5's tree does both on any click unless the click is marked as handled, so a click that is not on
// the arrow is marked here, before the tree sees it, and the row is selected the way the tree would.
document.addEventListener('click', function(e) {
    var item = e.target && e.target.closest && e.target.closest('fluent-tree-item');
    if (!item) return;
    var path = e.composedPath ? e.composedPath() : [];
    for (var i = 0; i < path.length && path[i] !== item; i++) {
        if (path[i].getAttribute && path[i].getAttribute('part') === 'chevron') return;
    }
    e.preventDefault();
    item.selected = true;
}, true);
// A click on the tree row that is already the current one changes nothing in the tree, so the page is told:
// it is how to get back to a CA from one of its certificates. Not for the arrow that opens or closes a branch.
document.addEventListener('click', function(e) {
    var item = e.target && e.target.closest && e.target.closest('fluent-tree-item');
    if (!item || !item.id) return;
    var path = e.composedPath ? e.composedPath() : [];
    for (var i = 0; i < path.length && path[i] !== item; i++) {
        if (path[i].getAttribute && path[i].getAttribute('part') === 'chevron') return;
    }
    var ref = window.sigilTreeMenuRef;
    if (ref) {
        try { ref.invokeMethodAsync('OnTreeRowClicked', item.id); } catch (err) { /* stale ref */ }
    }
});

window.sigilFolderUpload = function(inputId) {
    var input = document.getElementById(inputId);
    if (input) {
        input.setAttribute('webkitdirectory', '');
        input.setAttribute('directory', '');
        input.click();
    }
};

// The Explorer remembers, in this browser, each trust domain's collapsed tree nodes and scroll position, and
// the tree filter. Losing it costs nothing, so a browser that refuses storage just starts from the defaults.
window.sigilExplorerState = (function () {
    function read(key) {
        try { return JSON.parse(localStorage.getItem(key) || 'null'); } catch (e) { return null; }
    }
    function write(key, value) {
        try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) { }
    }
    function treeKey(trustDomainId) { return 'sigil-explorer-tree-' + trustDomainId; }
    function updateTree(trustDomainId, change) {
        var tree = read(treeKey(trustDomainId)) || {};
        change(tree);
        write(treeKey(trustDomainId), tree);
    }
    return {
        read: function (trustDomainId) {
            return { tree: read(treeKey(trustDomainId)), filter: read('sigil-explorer-filter') };
        },
        writeCollapsed: function (trustDomainId, collapsed) {
            updateTree(trustDomainId, function (tree) { tree.collapsed = collapsed; });
        },
        writeFilter: function (filter) { write('sigil-explorer-filter', filter); },
        // Saves the element's scroll position, under the trust domain it shows when the scrolling settles.
        trackScroll: function (id, trustDomainId) {
            var el = document.getElementById(id);
            if (!el) return;
            el.dataset.sigilTrustDomain = trustDomainId;
            if (el.dataset.sigilScrollTracked) return;
            el.dataset.sigilScrollTracked = 'true';
            var timer;
            el.addEventListener('scroll', function () {
                clearTimeout(timer);
                timer = setTimeout(function () {
                    var top = el.scrollTop;
                    updateTree(el.dataset.sigilTrustDomain, function (tree) { tree.scrollTop = top; });
                }, 250);
            }, { passive: true });
        }
    };
})();

// The Explorer rebuilds its tree after every change; these keep the tree's scroll position across a rebuild.
window.sigilGetScrollTop = function(id) {
    var el = document.getElementById(id);
    return el ? el.scrollTop : 0;
};

window.sigilRestoreScrollTop = function(id, top) {
    // The rebuilt tree items lay out over a few frames: retry until the content is tall enough.
    var tries = 0;
    (function apply() {
        var el = document.getElementById(id);
        if (!el) return;
        el.scrollTop = top;
        if (el.scrollTop < top - 1 && ++tries < 30)
            requestAnimationFrame(apply);
    })();
};

window.sigilHighlightTree = function(selectedId, issuerId) {
    // Clear previous highlights
    document.querySelectorAll('fluent-tree-item').forEach(function(el) {
        var pr = el.shadowRoot && el.shadowRoot.querySelector('.positioning-region');
        if (pr) {
            pr.style.removeProperty('background-color');
            pr.style.removeProperty('border-left');
            pr.style.removeProperty('border-radius');
        }
    });
    // Apply selected highlight to shadow DOM positioning-region
    if (selectedId) {
        var sel = document.getElementById(selectedId);
        if (sel) {
            var pr = sel.shadowRoot && sel.shadowRoot.querySelector('.positioning-region');
            if (pr) {
                pr.style.backgroundColor = 'var(--sg-band)';
                pr.style.borderLeft = '3px solid var(--sg-accent-line)';
                pr.style.borderRadius = '0 4px 4px 0';
            }
        }
    }
    // Apply issuer highlight
    if (issuerId) {
        var iss = document.getElementById(issuerId);
        if (iss) {
            var pr = iss.shadowRoot && iss.shadowRoot.querySelector('.positioning-region');
            if (pr) {
                pr.style.backgroundColor = 'rgba(25, 118, 210, 0.3)';
                pr.style.borderLeft = '3px solid #1976d2';
                pr.style.borderRadius = '0 4px 4px 0';
            }
        }
    }
};

// A dialog's visible panel is the <dialog> element inside the fluent-dialog (its shadow part "dialog").
function sigilDialogPanel(dialog) {
    return dialog && dialog.shadowRoot && dialog.shadowRoot.querySelector('dialog');
}

window.sigilDialogResize = (function() {
    document.addEventListener('mousedown', function(e) {
        var handle = e.target.closest('.sigil-resize-handle');
        if (!handle) return;
        e.preventDefault();
        var dialog = handle.closest('fluent-dialog');
        var panel = sigilDialogPanel(dialog);
        if (!panel) return;
        var rect = panel.getBoundingClientRect();
        var centerX = rect.left + rect.width / 2;
        // Capture the dialog's declared min-width once and honor it during resize.
        var floorW = parseInt(dialog.getAttribute('data-sigil-min-width'));
        if (!floorW) {
            floorW = parseInt(getComputedStyle(panel).minWidth) || 500;
            dialog.setAttribute('data-sigil-min-width', floorW);
        }
        function onMove(ev) {
            var newW = Math.max(floorW, 2 * (ev.clientX - centerX));
            // The dialog's own width comes from a rule outside it, which an ordinary inline width would lose to.
            panel.style.setProperty('width', newW + 'px', 'important');
        }
        function onUp() {
            document.removeEventListener('mousemove', onMove);
            document.removeEventListener('mouseup', onUp);
        }
        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);
    });
})();

// Dialogs can be dragged by their header, to see what is behind them. The panel is shifted with a transform,
// kept on screen, and put back in the centre when the dialog closes.
(function() {
    var interactive = 'button, a, input, select, textarea, label, fluent-button, fluent-anchor-button, fluent-link, '
        + 'fluent-text-input, fluent-dropdown, fluent-checkbox, fluent-switch, [role="button"]';

    document.addEventListener('mousedown', function(e) {
        if (e.button !== 0) return;
        var header = e.target.closest('.sg-dialog-header');
        if (!header || e.target.closest(interactive)) return;
        var dialog = header.closest('fluent-dialog');
        var panel = sigilDialogPanel(dialog);
        if (!panel) return;
        e.preventDefault();

        var startX = e.clientX, startY = e.clientY;
        var originX = parseFloat(dialog.dataset.sigyllDragX) || 0;
        var originY = parseFloat(dialog.dataset.sigyllDragY) || 0;
        var rect = panel.getBoundingClientRect();
        // Keep at least this much of the header inside the window, so the dialog can always be dragged back.
        var keep = 48;
        var minDx = keep - rect.right, maxDx = window.innerWidth - keep - rect.left;
        var minDy = -rect.top, maxDy = window.innerHeight - keep - rect.top;

        function onMove(ev) {
            var dx = Math.min(maxDx, Math.max(minDx, ev.clientX - startX));
            var dy = Math.min(maxDy, Math.max(minDy, ev.clientY - startY));
            dialog.dataset.sigyllDragX = originX + dx;
            dialog.dataset.sigyllDragY = originY + dy;
            panel.style.transform = 'translate(' + (originX + dx) + 'px, ' + (originY + dy) + 'px)';
        }
        function onUp() {
            document.removeEventListener('mousemove', onMove);
            document.removeEventListener('mouseup', onUp);
        }
        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);
    });

    // A fluent-dialog says when it has opened or closed.
    document.addEventListener('toggle', function(e) {
        var dialog = e.target;
        if (!dialog || dialog.localName !== 'fluent-dialog') return;
        var panel = sigilDialogPanel(dialog);
        if (!panel || panel.open) return;
        delete dialog.dataset.sigyllDragX;
        delete dialog.dataset.sigyllDragY;
        panel.style.transform = '';
    }, true);
})();

// A dialog written in a page (SgDialog) closes from its own buttons. Escape would close it without telling the
// page what to do with what was typed, so the key is kept from the dialog; the Trust Domains page gives it a
// meaning of its own (explorer-keys.js). A list of choices open inside the dialog still closes on Escape.
document.addEventListener('keydown', function(e) {
    if (e.key !== 'Escape') return;
    var open = Array.from(document.querySelectorAll('fluent-dialog.sg-dialog')).some(function(dialog) {
        var panel = sigilDialogPanel(dialog);
        return panel && panel.open;
    });
    if (open) e.preventDefault();
}, true);

window.sigilColResize = function(table) {
    if (!table) return;
    var cols = table.querySelectorAll('col');
    var handles = table.querySelectorAll('.col-resize');
    handles.forEach(function(handle, i) {
        handle.addEventListener('mousedown', function(e) {
            e.preventDefault();
            var startX = e.pageX;
            var startW = cols[i].offsetWidth || parseInt(getComputedStyle(cols[i]).width);
            function onMove(ev) {
                var newW = Math.max(40, startW + ev.pageX - startX);
                cols[i].style.width = newW + 'px';
            }
            function onUp() {
                document.removeEventListener('mousemove', onMove);
                document.removeEventListener('mouseup', onUp);
            }
            document.addEventListener('mousemove', onMove);
            document.addEventListener('mouseup', onUp);
        });
    });
};

window.sigilInitDragDrop = function(dotnetHelper, dragItems, dropTargets) {
    // Clean up any previous drag state
    document.querySelectorAll('[draggable="true"]').forEach(function(el) {
        el.removeAttribute('draggable');
    });

    dragItems.forEach(function(item) {
        var el = document.getElementById('tree-' + item.thumbprint);
        if (!el) return;
        el.setAttribute('draggable', 'true');
        el.style.cursor = 'grab';
        el.dataset.dragCertId = item.id;
        el.dataset.dragEntity = item.entityType;
    });

    dropTargets.forEach(function(target) {
        var el = document.getElementById('tree-' + target.thumbprint);
        if (!el) return;
        el.dataset.dropCaId = target.id;
        el.dataset.dropCaName = target.name;
    });

    // Event delegation on the document (handles shadow DOM tree items)
    if (window._sigilDragCleanup) window._sigilDragCleanup();

    function onDragStart(e) {
        var src = e.target.closest('[data-drag-cert-id]');
        if (!src) return;
        e.dataTransfer.setData('text/plain', src.dataset.dragCertId + '|' + src.dataset.dragEntity);
        e.dataTransfer.effectAllowed = 'move';
        src.classList.add('sigil-dragging');
        // Highlight all drop targets
        document.querySelectorAll('[data-drop-ca-id]').forEach(function(t) {
            t.classList.add('sigil-drop-target');
        });
    }
    function onDragOver(e) {
        var tgt = e.target.closest('[data-drop-ca-id]');
        if (!tgt) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        tgt.classList.add('sigil-drag-over');
    }
    function onDragLeave(e) {
        var tgt = e.target.closest('[data-drop-ca-id]');
        if (!tgt) return;
        tgt.classList.remove('sigil-drag-over');
    }
    function onDrop(e) {
        var tgt = e.target.closest('[data-drop-ca-id]');
        if (!tgt) return;
        e.preventDefault();
        var data = e.dataTransfer.getData('text/plain').split('|');
        var certId = parseInt(data[0]);
        var entityType = data[1];
        var caId = parseInt(tgt.dataset.dropCaId);
        var caName = tgt.dataset.dropCaName;
        cleanup();
        dotnetHelper.invokeMethodAsync('OnDragDropRenew', certId, entityType, caId, caName);
    }
    function onDragEnd() {
        cleanup();
    }
    function cleanup() {
        document.querySelectorAll('.sigil-dragging').forEach(function(el) { el.classList.remove('sigil-dragging'); });
        document.querySelectorAll('.sigil-drop-target').forEach(function(el) { el.classList.remove('sigil-drop-target'); });
        document.querySelectorAll('.sigil-drag-over').forEach(function(el) { el.classList.remove('sigil-drag-over'); });
    }

    document.addEventListener('dragstart', onDragStart);
    document.addEventListener('dragover', onDragOver);
    document.addEventListener('dragleave', onDragLeave);
    document.addEventListener('drop', onDrop);
    document.addEventListener('dragend', onDragEnd);

    window._sigilDragCleanup = function() {
        document.removeEventListener('dragstart', onDragStart);
        document.removeEventListener('dragover', onDragOver);
        document.removeEventListener('dragleave', onDragLeave);
        document.removeEventListener('drop', onDrop);
        document.removeEventListener('dragend', onDragEnd);
    };
};

// Development-only demo logins on the Login page: a button carries the account to fill in; you still press Log in.
document.addEventListener('click', function (e) {
    var btn = e.target && e.target.closest && e.target.closest('[data-demo-email]');
    if (!btn) return;
    document.getElementById('Input.Email').value = btn.dataset.demoEmail;
    document.getElementById('Input.Password').value = btn.dataset.demoPassword;
});

// Operator sessions end after a period of inactivity. An interactive page makes no requests of its own, so while the
// operator is active this pings the server to keep the sign-in cookie sliding, and once idle for the configured time
// (App.razor's sigyll-idle-minutes) it signs out. The server enforces the same limits without this script.
(function () {
    var meta = document.querySelector('meta[name="sigyll-idle-minutes"]');
    if (!meta) return;
    var idleMs = parseFloat(meta.content) * 60000;
    if (!(idleMs > 0)) return;
    var pingMs = Math.min(5 * 60000, idleMs / 3);
    var lastActivity = Date.now();
    var lastPing = Date.now();
    ['mousedown', 'mousemove', 'keydown', 'wheel', 'touchstart'].forEach(function (name) {
        document.addEventListener(name, function () { lastActivity = Date.now(); }, { passive: true });
    });
    setInterval(function () {
        var now = Date.now();
        if (now - lastActivity >= idleMs) {
            location.href = '/Account/SessionExpired';
            return;
        }
        if (lastActivity > lastPing && now - lastPing >= pingMs) {
            lastPing = now;
            fetch('/Account/KeepAlive', { method: 'POST', credentials: 'same-origin' }).then(function (response) {
                if (response.redirected || response.status === 401) location.href = '/Account/SessionExpired';
            }, function () { });
        }
    }, 15000);
})();

// Recovery code fields (data-recovery-code): type the code as XXXXX-XXXXX — letters upper-cased and the dash
// put in as you go. Delegated, so it also works after enhanced navigation. The server normalizes the same way.
(function () {
    function format(value) {
        var code = value.replace(/[^0-9a-z]/gi, '').toUpperCase().slice(0, 10);
        return code.length > 5 ? code.slice(0, 5) + '-' + code.slice(5) : code;
    }
    document.addEventListener('input', function (e) {
        var field = e.target;
        if (!(field instanceof HTMLInputElement) || !field.hasAttribute('data-recovery-code')) return;
        // Keep the caret after the same number of code characters it was after before formatting.
        var before = field.value.slice(0, field.selectionStart || 0).replace(/[^0-9a-z]/gi, '').length;
        var formatted = format(field.value);
        if (formatted === field.value) return;
        field.value = formatted;
        var caret = before > 5 || (before === 5 && formatted.length > 5) ? before + 1 : before;
        field.setSelectionRange(caret, caret);
    });
})();

// After the password step for a passkey operator, the login page marks its passkey button
// (data-passkey-autostart): start the passkey prompt straight away instead of waiting for a click.
(function () {
    var button = document.querySelector('button[data-passkey-autostart]');
    if (!button || !window.customElements) return;
    customElements.whenDefined('passkey-submit').then(function () { button.click(); });
})();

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
