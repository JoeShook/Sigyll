// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// Keyboard support for the Trust Domains page: the tree, the jump between the tree and the
// details, the More menu and the tree's context menu, and the dialogs opened from the page.
// Dialog ids are owned by TrustDomainDialogs (dialog-entry- asks before discarding edits,
// dialog-confirm- closes on Escape). FluentMenu still closes a menu on Escape and Tab; this
// script moves focus on the arrows and activates an item, and sends focus back to the tree
// row when the tree's context menu closes.
(function (root) {
    'use strict';

    var dismissLabels = ['Cancel', 'Keep editing', 'Later', 'Close'];
    var fieldSelector = [
        'fluent-text-input', 'fluent-textarea', 'fluent-dropdown',
        'fluent-checkbox', 'fluent-switch', 'fluent-radio',
        'input', 'textarea', 'select'
    ].join(', ');
    var tabSelector = [
        'fluent-button:not([disabled])', 'fluent-text-input:not([disabled])',
        'fluent-textarea:not([disabled])', 'fluent-dropdown:not([disabled])',
        'fluent-checkbox:not([disabled])', 'fluent-switch:not([disabled])',
        'fluent-radio:not([disabled])', 'fluent-anchor-button[href]', 'fluent-link[href]', 'a[href]',
        'button:not([disabled])', 'input:not([disabled]):not([type="hidden"])',
        'textarea:not([disabled])', 'select:not([disabled])'
    ].join(', ');

    var bound = false;
    var lastTreeItemId = null;
    var lastMoreButton = null;
    var focusStack = [];
    var pendingReturn = null;
    var pendingReturnAt = 0;
    var baselines = new WeakMap();
    var edited = new WeakMap();
    var openDialogs = new WeakSet();

    function callNet(method, args) {
        var ref = root.sigilExplorerKeysRef;
        if (!ref) return;
        try {
            var pending = ref.invokeMethodAsync.apply(ref, [method].concat(args || []));
            if (pending && pending.catch) pending.catch(function () { });
        } catch (e) { /* circuit gone */ }
    }

    function closestAcross(node, selector) {
        var current = node;
        while (current) {
            if (current.matches && current.matches(selector)) return current;
            var owner = current.getRootNode && current.getRootNode();
            current = owner && owner.host ? owner.host : current.parentElement;
        }
        return null;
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

    function treeRoot() {
        return document.getElementById('explorer-tree-scroll');
    }

    function isExpanded(item) {
        if (!item) return false;
        if (typeof item.expanded === 'boolean') return item.expanded;
        return item.hasAttribute('expanded');
    }

    function visibleItems() {
        var rootEl = treeRoot();
        if (!rootEl) return [];
        return Array.from(rootEl.querySelectorAll('fluent-tree-item')).filter(function (item) {
            var parent = item.parentElement;
            while (parent && parent !== rootEl) {
                if (parent.localName === 'fluent-tree-item' && !isExpanded(parent)) return false;
                parent = parent.parentElement;
            }
            return !item.hasAttribute('hidden');
        });
    }

    function ensureTabStop() {
        var rootEl = treeRoot();
        if (!rootEl) return;
        var view = rootEl.querySelector('fluent-tree-view');
        if (view) view.tabIndex = -1;
        var items = visibleItems();
        if (!items.length) {
            rootEl.tabIndex = 0;
            return;
        }
        rootEl.tabIndex = -1;
        var active = items.find(function (el) {
            return el === document.activeElement || (el.contains && el.contains(document.activeElement));
        });
        var current = active || items.find(function (el) { return el.tabIndex === 0; }) || items[0];
        items.forEach(function (el) { el.tabIndex = el === current ? 0 : -1; });
        markTreeItems(items);
    }

    function markTreeItems(items) {
        (items || visibleItems()).forEach(function (item) {
            if (!item.getAttribute('aria-haspopup')) item.setAttribute('aria-haspopup', 'menu');
            if (!item.getAttribute('aria-keyshortcuts'))
                item.setAttribute('aria-keyshortcuts', 'Enter Space ArrowUp ArrowDown ArrowLeft ArrowRight Shift+F10 Alt+ArrowRight');
        });
    }

    function focusItem(item) {
        if (!item) return;
        var items = visibleItems();
        items.forEach(function (el) { el.tabIndex = el === item ? 0 : -1; });
        var rootEl = treeRoot();
        if (rootEl) rootEl.tabIndex = -1;
        item.focus();
        if (item.id) lastTreeItemId = item.id;
        if (item.scrollIntoView) item.scrollIntoView({ block: 'nearest' });
    }

    function focusItemById(id) {
        if (topDialog()) return;
        var rootEl = treeRoot();
        var active = document.activeElement;
        // A round trip can land after the operator has already moved to another row.
        if (rootEl && active && active.localName === 'fluent-tree-item' && rootEl.contains(active) && active.id && active.id !== id)
            return;
        var item = id && document.getElementById(id);
        if (item && item.localName === 'fluent-tree-item') focusItem(item);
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
            var rootEl = treeRoot();
            if (rootEl) rootEl.focus();
        }
    }

    function focusDetails() {
        var panel = document.getElementById('cert-detail-panel');
        if (panel && panel.focus) panel.focus();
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
        return null;
    }

    function setExpanded(item, expanded) {
        item.expanded = expanded;
        if (expanded) item.setAttribute('expanded', '');
        else item.removeAttribute('expanded');
        item.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        if (item.id) callNet('OnTreeKeyboardExpanded', [item.id, expanded]);
        ensureTabStop();
    }

    function dialogKind(dialog) {
        var id = dialog && dialog.id || '';
        if (id.indexOf('dialog-entry-') === 0) return 'entry';
        if (id.indexOf('dialog-confirm-') === 0) return 'confirm';
        return null;
    }

    // A fluent-dialog is open when the <dialog> element inside it is.
    function dialogOpen(dialog) {
        var panel = dialog && dialog.shadowRoot && dialog.shadowRoot.querySelector('dialog');
        return !!panel && panel.open;
    }

    function topDialog() {
        var open = Array.from(document.querySelectorAll('fluent-dialog')).filter(function (dialog) {
            return dialogKind(dialog) && dialogOpen(dialog);
        });
        return open.length ? open[open.length - 1] : null;
    }

    function labelOf(el) {
        return (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
    }

    function isDisabled(el) {
        return !el || el.hasAttribute('disabled') || el.disabled === true || el.getAttribute('aria-disabled') === 'true';
    }

    function dismissButton(dialog) {
        var buttons = Array.from(dialog.querySelectorAll('fluent-button, button')).filter(function (button) {
            return !isDisabled(button);
        });
        for (var i = 0; i < dismissLabels.length; i++) {
            var matches = buttons.filter(function (button) { return labelOf(button) === dismissLabels[i]; });
            if (matches.length) return matches[matches.length - 1];
        }
        return null;
    }

    function clickDismiss(dialogId) {
        var dialog = document.getElementById(dialogId);
        var button = dialog && dismissButton(dialog);
        if (!button) return false;
        button.click();
        return true;
    }

    function fieldValue(el) {
        var name = el.localName;
        if (name === 'input' && (el.type === 'checkbox' || el.type === 'radio'))
            return el.checked ? '1' : '0';
        if (name === 'fluent-checkbox' || name === 'fluent-switch' || name === 'fluent-radio')
            return el.checked ? '1' : '0';
        if (typeof el.value === 'string' || typeof el.value === 'number') return String(el.value);
        return '';
    }

    function snapshot(dialog) {
        return Array.from(dialog.querySelectorAll(fieldSelector)).map(fieldValue).join('\u0001');
    }

    function isDirty(dialog) {
        if (edited.get(dialog)) return true;
        var snap = snapshot(dialog);
        var known = baselines.get(dialog);
        if (known === undefined) {
            baselines.set(dialog, snap);
            return false;
        }
        if (snap === known) return false;
        // A value changed while the operator is in a field, even if the field did not emit input.
        // A plan that arrives while focus is still on the dialog's chrome is not an edit.
        var active = deepActive();
        var field = active && closestAcross(active, fieldSelector);
        if (field && (dialog === field || dialog.contains(field))) return true;
        baselines.set(dialog, snap);
        return false;
    }

    function noteEdited(e) {
        if (e && e.isTrusted === false) return;
        var node = e && e.target ? e.target : e;
        var dialog = closestAcross(node, 'fluent-dialog');
        if (!dialog || dialogKind(dialog) !== 'entry') return;
        if (!closestAcross(node, fieldSelector)) return;
        edited.set(dialog, true);
    }

    function isTypingKey(e) {
        return e.key === 'Backspace' || e.key === 'Delete' || (e.key && e.key.length === 1 && !e.altKey && !e.ctrlKey && !e.metaKey);
    }

    function selectPopupOpen(node) {
        var current = node;
        while (current) {
            var name = current.localName;
            if (name === 'fluent-dropdown'
                && (current.active === true || current.hasAttribute('active') || current.getAttribute('aria-expanded') === 'true'))
                return true;
            var owner = current.getRootNode && current.getRootNode();
            current = owner && owner.host ? owner.host : current.parentElement;
        }
        return false;
    }

    function focusFirst(dialog, attempt) {
        if (!dialog || !dialogOpen(dialog)) return;
        var target = null;
        if (dialogKind(dialog) === 'confirm')
            target = dismissButton(dialog);
        if (!target)
            target = dialog.querySelector(fieldSelector + ', fluent-button:not([disabled]), button:not([disabled])');
        if (target && !isDisabled(target) && target.focus) {
            target.focus();
            return;
        }
        if ((attempt || 0) < 8)
            setTimeout(function () { focusFirst(dialog, (attempt || 0) + 1); }, 40);
    }

    function tabbable(dialog) {
        return Array.from(dialog.querySelectorAll(tabSelector)).filter(function (el) {
            if (el.closest('[hidden]')) return false;
            if (isDisabled(el)) return false;
            // Only an explicit tabindex="-1" takes a control out of the Tab order.
            if (el.getAttribute('tabindex') === '-1') return false;
            var style = window.getComputedStyle(el);
            return style.display !== 'none' && style.visibility !== 'hidden';
        });
    }

    function indexOfFocus(items, node) {
        var current = node;
        while (current) {
            for (var i = 0; i < items.length; i++) {
                if (items[i] === current || (items[i].contains && items[i].contains(current))) return i;
            }
            var owner = current.getRootNode && current.getRootNode();
            current = owner && owner.host ? owner.host : current.parentElement;
        }
        return -1;
    }

    function noteReturnTarget(node) {
        if (topDialog()) return;
        var menu = closestAcross(node, 'fluent-menu');
        var el = closestAcross(node, 'fluent-tree-item')
            || closestAcross(node, 'fluent-button.sg-more')
            || (menu && menu.classList.contains('sg-more-menu') ? lastMoreButton : null)
            || (menu && lastTreeItemId ? document.getElementById(lastTreeItemId) : null)
            || closestAcross(node, 'fluent-button, button, a');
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

    // A menu's items are in a fluent-menu-list, which is shown as a popover.
    function menuIsOpen(menu) {
        var list = menu && menu.querySelector('fluent-menu-list');
        if (!list) return false;
        try { return list.matches(':popover-open'); }
        catch (e) { return false; }
    }

    function enabledMenuItems(menu) {
        return Array.from(menu.querySelectorAll('fluent-menu-item')).filter(function (item) {
            if (isDisabled(item)) return false;
            var style = window.getComputedStyle(item);
            return style.display !== 'none' && style.visibility !== 'hidden';
        });
    }

    function focusMenuById(menuId, edge, attempt) {
        var menu = menuId && document.getElementById(menuId);
        var items = menu && menuIsOpen(menu) ? enabledMenuItems(menu) : [];
        if (!items.length) {
            if ((attempt || 0) < 25)
                setTimeout(function () { focusMenuById(menuId, edge, (attempt || 0) + 1); }, 40);
            return;
        }
        items[edge === 'last' ? items.length - 1 : 0].focus();
    }

    function moveMenu(menu, delta) {
        var items = enabledMenuItems(menu);
        if (!items.length) return;
        var current = closestAcross(deepActive(), 'fluent-menu-item');
        var index = items.indexOf(current);
        if (index < 0) index = delta > 0 ? -1 : items.length;
        var next = index + delta;
        if (next < 0) next = 0;
        if (next >= items.length) next = items.length - 1;
        items[next].focus();
    }

    function openContextMenu(item) {
        if (!item || !item.id) return;
        lastTreeItemId = item.id;
        var rect = item.getBoundingClientRect();
        callNet('OnTreeContextMenuAsync', [item.id, Math.round(rect.left + 28), Math.round(rect.bottom - 4), true]);
    }

    // A fluent-dialog says when it has opened or closed; so does a menu's list of items.
    function onToggle(e) {
        var target = e.target;
        if (target && target.localName === 'fluent-menu-list') {
            onMenuToggle(target);
            return;
        }
        var dialog = target;
        if (!dialog || dialog.localName !== 'fluent-dialog' || !dialogKind(dialog)) return;
        var nowOpen = dialogOpen(dialog);
        var wasOpen = openDialogs.has(dialog);
        if (!wasOpen && nowOpen) {
            openDialogs.add(dialog);
            rememberFocus();
            edited.delete(dialog);
            baselines.delete(dialog);
            setTimeout(function () {
                if (dialogOpen(dialog) && !edited.get(dialog))
                    baselines.set(dialog, snapshot(dialog));
            }, 50);
            setTimeout(function () { focusFirst(dialog, 0); }, 30);
        } else if (wasOpen && !nowOpen) {
            openDialogs.delete(dialog);
            edited.delete(dialog);
            baselines.delete(dialog);
            restoreFocus();
        }
    }

    // The tree's context menu has no button of its own to give focus back to: when it closes with focus
    // left nowhere, the tree row it was opened from takes it.
    function onMenuToggle(list) {
        var menu = list.parentElement;
        if (!menu || menu.id !== 'tree-context-menu' || menuIsOpen(menu)) return;
        setTimeout(function () {
            if (topDialog()) return;
            var active = deepActive();
            if (!active || active === document.body || menu.contains(active)) focusTree();
        }, 0);
    }

    function onKeyDown(e) {
        var dialog = topDialog();
        if (dialog) {
            if (e.key === 'Escape') {
                if (selectPopupOpen(deepActive())) return;
                var dismiss = dismissButton(dialog);
                // A missing or disabled dismiss button means the dialog is busy. Swallow Escape
                // so the dialog's own handler cannot close it underneath the operation.
                e.preventDefault();
                e.stopPropagation();
                if (!dismiss) return;
                if (dialogKind(dialog) === 'entry' && isDirty(dialog))
                    callNet('PromptDiscard', [dialog.id]);
                else
                    dismiss.click();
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

        var menu = closestAcross(e.target, 'fluent-menu');
        if (menu && menuIsOpen(menu)) {
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                e.stopPropagation();
                moveMenu(menu, e.key === 'ArrowDown' ? 1 : -1);
                return;
            }
            if (e.key === 'Home' || e.key === 'End') {
                e.preventDefault();
                e.stopPropagation();
                var menuItems = enabledMenuItems(menu);
                if (menuItems.length)
                    menuItems[e.key === 'Home' ? 0 : menuItems.length - 1].focus();
                return;
            }
            if (e.key === 'Enter' || e.key === ' ') {
                var item = closestAcross(e.target, 'fluent-menu-item');
                if (item && !isDisabled(item)) {
                    e.preventDefault();
                    e.stopPropagation();
                    noteReturnTarget(e.target);
                    item.click();
                }
                return;
            }
            // Escape and Tab reach FluentMenu, which closes the menu and focuses its anchor.
            return;
        }

        var more = closestAcross(e.target, 'fluent-button.sg-more');
        if (more && !e.altKey && !e.ctrlKey && !e.metaKey
            && (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ')) {
            e.preventDefault();
            e.stopPropagation();
            var edge = e.key === 'ArrowUp' ? 'last' : 'first';
            var wasOpen = menuIsOpen(document.getElementById(more.getAttribute('aria-controls')));
            if (wasOpen && (e.key === 'Enter' || e.key === ' ')) {
                more.click();
                return;
            }
            if (!wasOpen) more.click();
            lastMoreButton = more;
            focusMenuById(more.getAttribute('aria-controls'), edge, 0);
            return;
        }

        var inDetails = closestAcross(e.target, '#cert-detail-panel');
        if (inDetails && e.altKey && e.key === 'ArrowLeft') {
            e.preventDefault();
            e.stopPropagation();
            focusTree();
            return;
        }
        if (inDetails && e.key === 'Escape') {
            var typing = closestAcross(e.target, 'input, textarea, fluent-text-input, fluent-textarea, [contenteditable="true"]');
            if (typing) return;
            e.preventDefault();
            e.stopPropagation();
            focusTree();
            return;
        }

        var rootEl = treeRoot();
        if (!rootEl || !e.target || !rootEl.contains(e.target)) return;
        if (e.altKey && e.key === 'ArrowRight') {
            e.preventDefault();
            e.stopPropagation();
            focusDetails();
            return;
        }
        if (e.altKey || e.ctrlKey || e.metaKey) return;

        var treeItem = closestAcross(e.target, 'fluent-tree-item');
        var items = visibleItems();
        if ((e.shiftKey && e.key === 'F10') || e.key === 'ContextMenu') {
            if (!treeItem) return;
            e.preventDefault();
            e.stopPropagation();
            openContextMenu(treeItem);
            return;
        }
        if (!treeItem) {
            if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && items.length) {
                e.preventDefault();
                e.stopPropagation();
                focusItem(e.key === 'ArrowUp' ? items[items.length - 1] : items[0]);
            }
            return;
        }

        var itemIndex = items.indexOf(treeItem);
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
            e.preventDefault();
            e.stopPropagation();
            if (e.key === 'Home') focusItem(items[0]);
            else if (e.key === 'End') focusItem(items[items.length - 1]);
            else if (e.key === 'ArrowDown' && itemIndex >= 0 && itemIndex < items.length - 1) focusItem(items[itemIndex + 1]);
            else if (e.key === 'ArrowUp' && itemIndex > 0) focusItem(items[itemIndex - 1]);
            return;
        }
        if (e.key === 'ArrowRight') {
            e.preventDefault();
            e.stopPropagation();
            var child = firstChildItem(treeItem);
            if (child && !isExpanded(treeItem)) setExpanded(treeItem, true);
            else if (child && isExpanded(treeItem)) focusItem(child);
            return;
        }
        if (e.key === 'ArrowLeft') {
            e.preventDefault();
            e.stopPropagation();
            if (firstChildItem(treeItem) && isExpanded(treeItem)) setExpanded(treeItem, false);
            else {
                var parent = parentItem(treeItem);
                if (parent) focusItem(parent);
            }
            return;
        }
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            e.stopPropagation();
            var expand = !!firstChildItem(treeItem) && !isExpanded(treeItem);
            if (expand) setExpanded(treeItem, true);
            if (treeItem.id) {
                lastTreeItemId = treeItem.id;
                callNet('OnTreeKeyboardActivate', [treeItem.id, expand]);
            }
        }
    }

    function watchTree() {
        ensureTabStop();
        var rootEl = treeRoot();
        if (!rootEl || rootEl.dataset.sigyllKeys) return;
        rootEl.dataset.sigyllKeys = '1';
        new MutationObserver(function () { ensureTabStop(); }).observe(rootEl, { childList: true, subtree: true });
    }

    function init(dotnetRef) {
        root.sigilExplorerKeysRef = dotnetRef;
        watchTree();
        if (bound) return;
        bound = true;

        document.addEventListener('pointerdown', function (e) { noteReturnTarget(e.target); }, true);
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') noteReturnTarget(e.target);
        }, true);
        document.addEventListener('input', noteEdited, true);
        document.addEventListener('change', noteEdited, true);
        document.addEventListener('keydown', function (e) {
            if (isTypingKey(e)) noteEdited(e);
        }, true);
        document.addEventListener('focusin', function (e) {
            var more = closestAcross(e.target, 'fluent-button.sg-more');
            if (more) lastMoreButton = more;
            var anchor = closestAcross(e.target, '#tree-context-anchor');
            if (anchor) {
                focusTree();
                return;
            }
            var rootEl = treeRoot();
            if (!rootEl || !e.target || !rootEl.contains(e.target)) return;
            var item = closestAcross(e.target, 'fluent-tree-item');
            if (item && item.id) lastTreeItemId = item.id;
            ensureTabStop();
        });
        document.addEventListener('keydown', onKeyDown, true);
        document.addEventListener('toggle', onToggle, true);
    }

    root.sigilExplorerKeys = {
        init: init,
        watchTree: watchTree,
        focusTreeItem: focusItemById,
        focusMenu: function (menuId) { focusMenuById(menuId, 'first', 0); },
        clickDismiss: clickDismiss
    };
})(typeof globalThis !== 'undefined' ? globalThis : this);
