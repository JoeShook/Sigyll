// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

window.sigilCopyText = function(text) {
    return navigator.clipboard.writeText(text).then(function() { return true; }, function() { return false; });
};

// The browser's IANA time zone (e.g. "America/Los_Angeles"), so "Local" times
// follow the operator, not the server. Empty when the browser can't tell.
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

// FluentDataGrid v4 quirk: when GridTemplateColumns uses minmax/fr/auto and
// ResizableColumns="true", the resize handles only become reliably grabbable
// after the first drag — Fluent's own moveHandler converts every minmax track
// to a fixed pixel width and sets tableLayout: fixed at that point. We do the
// same conversion at init so handles work from first render. Idempotent via
// data-sigil-frozen flag.
window.sigilFreezeResizableGrids = function() {
    requestAnimationFrame(function() {
        document.querySelectorAll('table.fluent-data-grid').forEach(function(grid) {
            if (grid.dataset.sigilFrozen === '1') return;
            if (grid.querySelectorAll('.actual-resize-handle').length === 0) return;
            var profile = grid.style.gridTemplateColumns || '';
            if (!/minmax\(|fr\b|\bauto\b/.test(profile)) {
                grid.dataset.sigilFrozen = '1';
                return;
            }
            var headers = grid.querySelectorAll('thead .column-header');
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
    var item = e.target && e.target.closest && e.target.closest('fluent-tree-item');
    if (!item) return;
    e.preventDefault();
    var ref = window.sigilTreeMenuRef;
    if (ref && item.id) {
        try {
            ref.invokeMethodAsync('OnTreeContextMenuAsync', item.id, e.clientX, e.clientY);
        } catch (err) { /* page navigated away; ref is stale */ }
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
                pr.style.backgroundColor = 'rgba(45, 106, 79, 0.4)';
                pr.style.borderLeft = '3px solid #2d6a4f';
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

window.sigilDialogResize = (function() {
    document.addEventListener('mousedown', function(e) {
        var handle = e.target.closest('.sigil-resize-handle');
        if (!handle) return;
        e.preventDefault();
        var dialog = handle.closest('fluent-dialog');
        if (!dialog) return;
        var control = dialog.shadowRoot && dialog.shadowRoot.querySelector('[part="control"]');
        var target = control || dialog;
        var rect = target.getBoundingClientRect();
        var centerX = rect.left + rect.width / 2;
        // Capture the dialog's declared min-width once and honor it during resize.
        // (After the first resize we overwrite style.minWidth, so we cache it.)
        var floorW = parseInt(dialog.getAttribute('data-sigil-min-width'));
        if (!floorW) {
            floorW = parseInt(dialog.style.minWidth)
                  || parseInt(getComputedStyle(dialog).minWidth)
                  || 500;
            dialog.setAttribute('data-sigil-min-width', floorW);
        }
        function onMove(ev) {
            var newW = Math.max(floorW, 2 * (ev.clientX - centerX));
            dialog.style.setProperty('--dialog-width', newW + 'px');
            dialog.style.minWidth = newW + 'px';
        }
        function onUp() {
            document.removeEventListener('mousemove', onMove);
            document.removeEventListener('mouseup', onUp);
        }
        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);
    });
})();

// Dialogs can be dragged by their header, to see what is behind them. The visible panel is the shadow part
// "control"; it is shifted with a transform, kept on screen, and put back in the centre when the dialog closes.
(function() {
    var interactive = 'button, a, input, select, textarea, label, fluent-button, fluent-anchor, fluent-text-field, '
        + 'fluent-select, fluent-combobox, fluent-checkbox, fluent-switch, [role="button"]';

    function panelOf(dialog) {
        return dialog.shadowRoot && dialog.shadowRoot.querySelector('[part="control"]');
    }

    document.addEventListener('mousedown', function(e) {
        if (e.button !== 0) return;
        var header = e.target.closest('.fluent-dialog-header');
        if (!header || e.target.closest(interactive)) return;
        var dialog = header.closest('fluent-dialog');
        var panel = dialog && panelOf(dialog);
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

    new MutationObserver(function(records) {
        records.forEach(function(record) {
            var dialog = record.target;
            if (dialog.localName !== 'fluent-dialog' || !dialog.hasAttribute('hidden')) return;
            delete dialog.dataset.sigyllDragX;
            delete dialog.dataset.sigyllDragY;
            var panel = panelOf(dialog);
            if (panel) panel.style.transform = '';
        });
    }).observe(document.documentElement, { attributes: true, attributeFilter: ['hidden'], subtree: true });
})();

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

// Certificate Explorer keyboard: the tree (arrows, expand/collapse, Enter), a jump into the detail
// panel and back, and dialogs (first field, Esc, focus trap, focus returned to the opener).
window.sigilInitExplorerKeys = function (dotnetRef) {
    window.sigilExplorerKeysRef = dotnetRef;
    if (window.sigilExplorerKeysBound) return;
    window.sigilExplorerKeysBound = true;

    var lastTreeItemId = null;
    var focusStack = [];
    var pendingReturn = null;
    var pendingReturnAt = 0;

    function callNet(method, args) {
        var ref = window.sigilExplorerKeysRef;
        if (!ref) {
            console.warn('sigyll keys: no circuit ref for ' + method);
            return;
        }
        try {
            var pending = ref.invokeMethodAsync.apply(ref, [method].concat(args || []));
            if (pending && pending.catch) pending.catch(function (err) {
                console.warn('sigyll keys ' + method + ' failed', err);
            });
        } catch (e) {
            console.warn('sigyll keys ' + method + ' threw', e);
        }
    }

    function deepActive() {
        var el = document.activeElement;
        while (el && el.shadowRoot && el.shadowRoot.activeElement)
            el = el.shadowRoot.activeElement;
        return el;
    }

    function rememberElement(el) {
        if (!el || el === document.body || el === document.documentElement) return null;
        if (!el.id)
            el.id = 'sigyll-return-' + Math.random().toString(36).slice(2, 10);
        return el.id;
    }

    // The click that opens a dialog is gone by the time the dialog's hidden attribute drops,
    // and the render has moved focus. Remember the button on the way in.
    function noteReturnTarget(e) {
        if (topExplorerDialog()) return;
        var el = e.target && e.target.closest
            ? (e.target.closest('fluent-button, button, fluent-tree-item, a') || e.target)
            : e.target;
        var id = rememberElement(el);
        if (!id) return;
        pendingReturn = id;
        pendingReturnAt = Date.now();
    }

    function rememberFocus() {
        if (pendingReturn && Date.now() - pendingReturnAt < 2500) {
            focusStack.push(pendingReturn);
            pendingReturn = null;
            return;
        }
        focusStack.push(rememberElement(deepActive()));
    }

    function restoreFocus() {
        var id = focusStack.pop();
        if (!id) return;
        var el = document.getElementById(id);
        if (el && el.focus) setTimeout(function () { el.focus(); }, 30);
    }

    function topExplorerDialog() {
        var open = document.querySelectorAll('fluent-dialog[id^="dialog-"]:not([hidden])');
        return open.length ? open[open.length - 1] : null;
    }

    var fieldSelector = [
        'fluent-text-field:not([disabled]):not([readonly])',
        'fluent-text-area:not([disabled]):not([readonly])',
        'fluent-select:not([disabled])',
        'fluent-number-field:not([disabled])',
        'fluent-date-picker:not([disabled])',
        'fluent-search:not([disabled])',
        'fluent-combobox:not([disabled])',
        'fluent-checkbox:not([disabled])',
        'fluent-radio-group:not([disabled])',
        'input:not([type="hidden"]):not([disabled]):not([readonly])',
        'textarea:not([disabled]):not([readonly])',
        'select:not([disabled])'
    ].join(', ');

    function focusFirst(dialog, attempt) {
        if (!dialog || dialog.hasAttribute('hidden')) return;
        var field = dialog.querySelector(fieldSelector) || dialog.querySelector('fluent-button:not([disabled]), button:not([disabled])');
        if (field && field.focus) {
            field.focus();
            return;
        }
        if ((attempt || 0) < 6)
            setTimeout(function () { focusFirst(dialog, (attempt || 0) + 1); }, 40);
    }

    var tabSelector = [
        'fluent-button:not([disabled])',
        'fluent-text-field:not([disabled])',
        'fluent-text-area:not([disabled])',
        'fluent-select:not([disabled])',
        'fluent-number-field:not([disabled])',
        'fluent-date-picker:not([disabled])',
        'fluent-search:not([disabled])',
        'fluent-combobox:not([disabled])',
        'fluent-checkbox:not([disabled])',
        'fluent-radio:not([disabled])',
        'fluent-anchor[href]',
        'a[href]',
        'button:not([disabled])',
        'input:not([disabled]):not([type="hidden"])',
        'textarea:not([disabled])',
        'select:not([disabled])'
    ].join(', ');

    function tabbable(dialog) {
        return Array.from(dialog.querySelectorAll(tabSelector)).filter(function (el) {
            if (el.closest('[hidden]')) return false;
            if (el.disabled) return false;
            var style = window.getComputedStyle(el);
            return style.display !== 'none' && style.visibility !== 'hidden';
        });
    }

    function indexOfFocus(items, node) {
        var current = node;
        while (current) {
            for (var i = 0; i < items.length; i++) {
                if (items[i] === current || items[i].contains(current)) return i;
            }
            var root = current.getRootNode && current.getRootNode();
            current = root && root.host ? root.host : current.parentElement;
        }
        return -1;
    }

    // A closed FluentSelect keeps a listbox in its shadow tree. Escape should close that popup
    // first, and close the dialog only when the list is not open.
    function selectPopupOpen(node) {
        var current = node;
        while (current) {
            if (current.localName === 'fluent-select' && current.getAttribute('aria-expanded') === 'true')
                return true;
            var root = current.getRootNode && current.getRootNode();
            current = root && root.host ? root.host : current.parentElement;
        }
        return false;
    }

    function isExpanded(item) {
        if (typeof item.expanded === 'boolean') return item.expanded;
        return item.hasAttribute('expanded');
    }

    function visibleItems() {
        var root = document.getElementById('explorer-tree-scroll');
        if (!root) return [];
        return Array.from(root.querySelectorAll('fluent-tree-item')).filter(function (item) {
            var parent = item.parentElement;
            while (parent && parent.id !== 'explorer-tree-scroll') {
                if (parent.localName === 'fluent-tree-item' && !isExpanded(parent)) return false;
                parent = parent.parentElement;
            }
            return true;
        });
    }

    function ensureTabStop() {
        var root = document.getElementById('explorer-tree-scroll');
        if (!root) return;
        var items = visibleItems();
        if (!items.length) {
            root.tabIndex = 0;
            return;
        }
        root.tabIndex = -1;
        var active = items.find(function (el) {
            return el === document.activeElement || (el.contains && el.contains(document.activeElement));
        });
        var current = active || items.find(function (el) { return el.tabIndex === 0; }) || items[0];
        items.forEach(function (el) { el.tabIndex = el === current ? 0 : -1; });
    }

    function focusItem(item) {
        if (!item) return;
        ensureTabStop();
        item.tabIndex = 0;
        visibleItems().forEach(function (el) { if (el !== item) el.tabIndex = -1; });
        item.focus();
        if (item.id) lastTreeItemId = item.id;
        if (item.scrollIntoView) item.scrollIntoView({ block: 'nearest' });
    }

    function parentItem(item) {
        var parent = item.parentElement;
        while (parent) {
            if (parent.localName === 'fluent-tree-item') return parent;
            parent = parent.parentElement;
        }
        return null;
    }

    function firstChildItem(item) {
        for (var i = 0; i < item.children.length; i++) {
            if (item.children[i].localName === 'fluent-tree-item') return item.children[i];
        }
        return item.querySelector('fluent-tree-item');
    }

    function hasChildren(item) {
        return !!firstChildItem(item);
    }

    function setExpanded(item, expanded) {
        item.expanded = expanded;
        if (expanded) item.setAttribute('expanded', '');
        else item.removeAttribute('expanded');
        if (item.id) callNet('OnTreeKeyboardExpanded', [item.id, expanded]);
    }

    function focusDetails() {
        var summary = document.getElementById('cert-detail-summary');
        var panel = document.getElementById('cert-detail-panel');
        var target = summary || panel;
        if (target && target.focus) target.focus();
    }

    function focusTree() {
        var item = lastTreeItemId && document.getElementById(lastTreeItemId);
        if (item && item.localName === 'fluent-tree-item') {
            focusItem(item);
            return;
        }
        var items = visibleItems();
        if (items.length) focusItem(items[0]);
        else {
            var root = document.getElementById('explorer-tree-scroll');
            if (root) root.focus();
        }
    }

    window.sigilFocusCertificateDetails = focusDetails;
    window.sigilFocusCertificateTree = focusTree;

    document.addEventListener('pointerdown', noteReturnTarget, true);
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') noteReturnTarget(e);
    }, true);

    new MutationObserver(function (records) {
        records.forEach(function (record) {
            var dialog = record.target;
            if (!dialog || dialog.localName !== 'fluent-dialog') return;
            if (!dialog.id || dialog.id.indexOf('dialog-') !== 0) return;
            var nowHidden = dialog.hasAttribute('hidden');
            var wasHidden = record.oldValue !== null;
            if (wasHidden && !nowHidden) {
                rememberFocus();
                setTimeout(function () { focusFirst(dialog, 0); }, 30);
            } else if (!wasHidden && nowHidden) {
                restoreFocus();
            }
        });
    }).observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['hidden'],
        attributeOldValue: true,
        subtree: true
    });

    document.addEventListener('focusin', function (e) {
        var root = document.getElementById('explorer-tree-scroll');
        if (!root || !e.target || !root.contains(e.target)) return;
        var item = e.target.closest && e.target.closest('fluent-tree-item');
        if (item && item.id) lastTreeItemId = item.id;
        ensureTabStop();
    });

    document.addEventListener('keydown', function (e) {
        var dialog = topExplorerDialog();
        if (dialog) {
            if (e.key === 'Escape') {
                var active = deepActive();
                if (selectPopupOpen(active))
                    return;
                e.preventDefault();
                e.stopPropagation();
                callNet('CloseExplorerDialog', [dialog.id]);
                return;
            }
            if (e.key === 'Tab') {
                var items = tabbable(dialog);
                if (!items.length) {
                    e.preventDefault();
                    e.stopPropagation();
                    return;
                }
                var index = indexOfFocus(items, deepActive());
                if (e.shiftKey) {
                    if (index <= 0) {
                        e.preventDefault();
                        e.stopPropagation();
                        items[items.length - 1].focus();
                    }
                } else if (index < 0 || index === items.length - 1) {
                    e.preventDefault();
                    e.stopPropagation();
                    items[0].focus();
                }
            }
            return;
        }

        var inDetails = e.target && e.target.closest && e.target.closest('#cert-detail-panel');
        if (inDetails && (e.key === 'Escape' || (e.altKey && e.key === 'ArrowLeft'))) {
            var typing = e.target.closest('input, textarea, fluent-text-field, fluent-text-area, fluent-search, [contenteditable="true"]');
            if (e.key === 'Escape' && typing) return;
            e.preventDefault();
            e.stopPropagation();
            focusTree();
            return;
        }

        var treeRoot = document.getElementById('explorer-tree-scroll');
        if (!treeRoot || !e.target || !treeRoot.contains(e.target)) return;
        if (e.altKey && e.key === 'ArrowRight') {
            e.preventDefault();
            e.stopPropagation();
            focusDetails();
            return;
        }
        if (e.altKey || e.metaKey || e.ctrlKey) return;

        var item = e.target.closest && e.target.closest('fluent-tree-item');
        var items = visibleItems();
        if (!item) {
            if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && items.length) {
                e.preventDefault();
                e.stopPropagation();
                focusItem(e.key === 'ArrowUp' ? items[items.length - 1] : items[0]);
            }
            return;
        }

        var index = items.indexOf(item);
        if (e.key === 'ArrowDown' && index >= 0 && index < items.length - 1) {
            e.preventDefault();
            e.stopPropagation();
            focusItem(items[index + 1]);
        } else if (e.key === 'ArrowUp' && index > 0) {
            e.preventDefault();
            e.stopPropagation();
            focusItem(items[index - 1]);
        } else if (e.key === 'Home' && items.length) {
            e.preventDefault();
            e.stopPropagation();
            focusItem(items[0]);
        } else if (e.key === 'End' && items.length) {
            e.preventDefault();
            e.stopPropagation();
            focusItem(items[items.length - 1]);
        } else if (e.key === 'ArrowRight') {
            e.preventDefault();
            e.stopPropagation();
            if (hasChildren(item) && !isExpanded(item)) setExpanded(item, true);
            else if (hasChildren(item) && isExpanded(item)) {
                var child = firstChildItem(item);
                if (child) focusItem(child);
            } else focusDetails();
        } else if (e.key === 'ArrowLeft') {
            e.preventDefault();
            e.stopPropagation();
            if (hasChildren(item) && isExpanded(item)) setExpanded(item, false);
            else {
                var parent = parentItem(item);
                if (parent) focusItem(parent);
            }
        } else if (e.key === 'Enter') {
            e.preventDefault();
            e.stopPropagation();
            if (item.id) {
                lastTreeItemId = item.id;
                callNet('OnTreeKeyboardSelect', [item.id]);
            }
        }
    }, true);
};
