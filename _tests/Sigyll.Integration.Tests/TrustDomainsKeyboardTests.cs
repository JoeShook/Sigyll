#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Playwright;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The Trust Domains keyboard script against a page that has the same ids and roles as the real one.
/// Skipped unless <c>SIGYLL_KEY_TESTS=1</c>, which needs Playwright's Chromium
/// (<c>pwsh bin/Debug/net10.0/playwright.ps1 install chromium</c> from this project).
/// </summary>
public sealed class KeyBrowserFactAttribute : FactAttribute
{
    public KeyBrowserFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("SIGYLL_KEY_TESTS") != "1")
            Skip = "Keyboard browser test. Set SIGYLL_KEY_TESTS=1 (needs Playwright Chromium).";
    }
}

public class TrustDomainsKeyboardTests
{
    private static string ScriptPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            var path = Path.Combine(dir.FullName, "Sigyll", "wwwroot", "js", "explorer-keys.js");
            if (File.Exists(path)) return path;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("explorer-keys.js was not found from the test output directory.");
    }

    [KeyBrowserFact]
    public async Task Tree_MoreMenu_AndDialogs_FollowTheKeyboard()
    {
        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });
        var page = await browser.NewPageAsync();
        page.SetDefaultTimeout(10_000);
        await page.SetContentAsync(Fixture);
        await page.AddScriptTagAsync(new() { Path = ScriptPath() });
        await page.EvaluateAsync("""
            () => {
                window.calls = [];
                window.activated = [];
                sigilExplorerKeys.init({
                    invokeMethodAsync: (name, ...args) => {
                        window.calls.push(name + ':' + args.join(','));
                        return Promise.resolve();
                    }
                });
            }
            """);

        var domain = page.Locator("#tree-td-1");
        await domain.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("tree-root");

        await page.Keyboard.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("tree-leaf");
        await page.Keyboard.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("tree-crl-9");
        await page.Keyboard.PressAsync("ArrowUp");
        (await ActiveId(page)).ShouldBe("tree-leaf");

        // Left on a leaf moves to its parent. Left again closes that parent, so Down skips its children.
        await page.Keyboard.PressAsync("ArrowLeft");
        (await ActiveId(page)).ShouldBe("tree-root");
        await page.Keyboard.PressAsync("ArrowLeft");
        (await page.EvaluateAsync<bool>("() => document.getElementById('tree-root').expanded")).ShouldBeFalse();
        await page.Keyboard.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("tree-root");

        await page.Keyboard.PressAsync("ArrowRight");
        (await page.EvaluateAsync<bool>("() => document.getElementById('tree-root').expanded")).ShouldBeTrue();
        (await page.EvaluateAsync<string>("() => window.calls.at(-1)")).ShouldBe("OnTreeKeyboardExpanded:tree-root,true");
        await page.Keyboard.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("tree-leaf");

        await page.Keyboard.PressAsync("Enter");
        (await page.EvaluateAsync<string>("() => window.calls.at(-1)")).ShouldBe("OnTreeKeyboardActivate:tree-leaf,false");
        (await ActiveId(page)).ShouldBe("tree-leaf");

        await domain.PressAsync("ArrowRight");
        (await ActiveId(page)).ShouldBe("tree-root");

        // A collapsed branch opens and is selected together.
        await page.EvaluateAsync("() => { const d = document.getElementById('tree-td-1'); d.expanded = false; d.removeAttribute('expanded'); }");
        await domain.PressAsync("Enter");
        (await page.EvaluateAsync<bool>("() => document.getElementById('tree-td-1').expanded")).ShouldBeTrue();
        (await page.EvaluateAsync<string>("() => window.calls.filter(c => c.startsWith('OnTreeKeyboardActivate')).at(-1)"))
            .ShouldBe("OnTreeKeyboardActivate:tree-td-1,true");

        await domain.PressAsync("Alt+ArrowRight");
        (await ActiveId(page)).ShouldBe("cert-detail-panel");
        await page.Keyboard.PressAsync("Alt+ArrowLeft");
        (await ActiveId(page)).ShouldBe("tree-td-1");

        await domain.PressAsync("Shift+F10");
        (await page.EvaluateAsync<string>("() => window.calls.at(-1)")).ShouldStartWith("OnTreeContextMenuAsync:tree-td-1,");
        (await page.EvaluateAsync<bool>("() => window.calls.at(-1).endsWith(',true')")).ShouldBeTrue();

        // Focus handed back to the context menu's anchor returns to the tree row.
        await page.EvaluateAsync("() => document.getElementById('tree-context-anchor').focus()");
        (await ActiveId(page)).ShouldBe("tree-td-1");

        var more = page.Locator("#more-1");
        await more.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("mi-edit");
        await page.Keyboard.PressAsync("ArrowDown");
        (await ActiveId(page)).ShouldBe("mi-delete");
        await page.Keyboard.PressAsync("ArrowUp");
        (await ActiveId(page)).ShouldBe("mi-edit");
        await page.Keyboard.PressAsync("End");
        (await ActiveId(page)).ShouldBe("mi-delete");
        await page.Keyboard.PressAsync("Home");
        (await ActiveId(page)).ShouldBe("mi-edit");
        await page.Keyboard.PressAsync("Enter");
        (await page.EvaluateAsync<string>("() => document.getElementById('picked').textContent")).ShouldBe("Edit");

        await more.PressAsync("ArrowUp");
        (await ActiveId(page)).ShouldBe("mi-delete");
        await page.Keyboard.PressAsync(" ");
        (await page.EvaluateAsync<string>("() => document.getElementById('picked').textContent")).ShouldBe("Delete");

        await page.Locator("#opener").ClickAsync();
        await page.WaitForFunctionAsync("() => document.activeElement && document.activeElement.id === 'name'");
        await page.Keyboard.PressAsync("Tab");
        (await ActiveId(page)).ShouldBe("cancel");
        await page.Keyboard.PressAsync("Tab");
        (await ActiveId(page)).ShouldBe("create");
        await page.Keyboard.PressAsync("Tab");
        (await ActiveId(page)).ShouldBe("name");
        await page.Keyboard.PressAsync("Shift+Tab");
        (await ActiveId(page)).ShouldBe("create");

        await page.Locator("#name").PressSequentiallyAsync("Lab");
        await page.Keyboard.PressAsync("Escape");
        (await page.EvaluateAsync<bool>("() => document.getElementById('dialog-entry-add-domain').isOpen")).ShouldBeTrue();
        (await page.EvaluateAsync<string>("() => window.calls.at(-1)")).ShouldBe("PromptDiscard:dialog-entry-add-domain");

        await page.Locator("#cancel").ClickAsync();
        await page.WaitForFunctionAsync("""
            () => !document.getElementById('dialog-entry-add-domain').isOpen
                && document.activeElement && document.activeElement.id === 'opener'
            """);
        await page.Locator("#opener").ClickAsync();
        await page.WaitForFunctionAsync("() => document.activeElement && document.activeElement.id === 'name'");
        await page.Keyboard.PressAsync("Escape");
        await page.WaitForFunctionAsync("""
            () => !document.getElementById('dialog-entry-add-domain').isOpen
                && document.activeElement && document.activeElement.id === 'opener'
            """);

        // A confirmation dialog closes on Escape without asking, and focus returns to its opener.
        await page.Locator("#revoke-opener").ClickAsync();
        await page.WaitForFunctionAsync("() => document.activeElement && document.activeElement.id === 'revoke-cancel'");
        await page.Keyboard.PressAsync("Escape");
        await page.WaitForFunctionAsync("""
            () => !document.getElementById('dialog-confirm-revoke').isOpen
                && document.activeElement && document.activeElement.id === 'revoke-opener'
            """);
        (await page.EvaluateAsync<bool>("() => window.calls.some(c => c.startsWith('PromptDiscard:dialog-confirm-revoke'))")).ShouldBeFalse();
    }

    private static Task<string> ActiveId(IPage page) =>
        page.EvaluateAsync<string>("() => document.activeElement ? document.activeElement.id : ''");

    private const string Fixture = """
        <!DOCTYPE html>
        <html><body>
        <script>
          // A stand-in for FluentUI's dialog: a <dialog> element inside it, and a toggle event when it opens or closes.
          customElements.define('fluent-dialog', class extends HTMLElement {
            constructor() { super(); this.attachShadow({ mode: 'open' }).innerHTML = '<dialog part="dialog"><slot></slot></dialog>'; }
            get isOpen() { return this.shadowRoot.querySelector('dialog').open; }
            show() { this.shadowRoot.querySelector('dialog').show(); this.dispatchEvent(new Event('toggle', { bubbles: true })); }
            hide() { this.shadowRoot.querySelector('dialog').close(); this.dispatchEvent(new Event('toggle', { bubbles: true })); }
          });
        </script>
        <button id="opener" onclick="document.getElementById('dialog-entry-add-domain').show()">Add Trust Domain</button>
        <button id="revoke-opener" onclick="document.getElementById('dialog-confirm-revoke').show()">Revoke</button>
        <div id="explorer-tree-scroll">
          <fluent-tree-item id="tree-td-1" expanded>
            <fluent-tree-item id="tree-root" expanded>
              <fluent-tree-item id="tree-leaf"></fluent-tree-item>
              <fluent-tree-item id="tree-crl-9"></fluent-tree-item>
            </fluent-tree-item>
          </fluent-tree-item>
        </div>
        <div id="cert-detail-panel" tabindex="-1"></div>
        <div id="tree-context-anchor" tabindex="-1"></div>
        <fluent-button id="more-1" class="sg-more" aria-controls="more-menu-1" aria-expanded="false" tabindex="0"
            onclick="this.setAttribute('aria-expanded','true'); document.querySelector('#more-menu-1 fluent-menu-list').togglePopover();">More</fluent-button>
        <fluent-menu id="more-menu-1" class="sg-more-menu">
          <fluent-menu-list popover>
          <div class="sg-menu-heading">Issue and renew</div>
          <fluent-menu-item id="mi-edit" tabindex="0" onclick="document.getElementById('picked').textContent='Edit'">Edit</fluent-menu-item>
          <fluent-divider></fluent-divider>
          <div class="sg-menu-heading">Permanent</div>
          <fluent-menu-item id="mi-disabled" tabindex="0" disabled>Nope</fluent-menu-item>
          <fluent-menu-item id="mi-delete" tabindex="0" onclick="document.getElementById('picked').textContent='Delete'">Delete</fluent-menu-item>
          </fluent-menu-list>
        </fluent-menu>
        <div id="picked"></div>
        <fluent-dialog id="dialog-entry-add-domain">
          <input id="name" />
          <button id="cancel" onclick="document.getElementById('dialog-entry-add-domain').hide()">Cancel</button>
          <button id="create">Create</button>
        </fluent-dialog>
        <fluent-dialog id="dialog-confirm-revoke">
          <button id="revoke-do">Revoke Certificate</button>
          <button id="revoke-cancel" onclick="document.getElementById('dialog-confirm-revoke').hide()">Cancel</button>
        </fluent-dialog>
        </body></html>
        """;
}
