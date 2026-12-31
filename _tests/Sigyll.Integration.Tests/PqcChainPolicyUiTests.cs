#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.ViewModels;
using Sigyll.Data;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>
/// Skipped unless asked for with <c>SIGYLL_UI_TESTS=1</c>: needs Docker and the Playwright Chromium browser
/// (<c>pwsh bin/.../playwright.ps1 install chromium</c>), and ML-DSA support in the platform crypto library.
/// </summary>
public sealed class UiFactAttribute : FactAttribute
{
    public UiFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("SIGYLL_UI_TESTS") != "1")
            Skip = "A browser test; set SIGYLL_UI_TESTS=1 (needs Docker and Playwright Chromium).";
        else if (!MLDsa.IsSupported)
            Skip = "ML-DSA is not supported on this platform.";
    }
}

/// <summary>
/// The post-quantum chain policy in a real browser: an Admin sets it on the trust domain, the top node of the
/// Trust Domains page's tree, the Edit dialog refuses it together with "Require CA keys held in an HSM", issuance
/// then follows it, and the Explorer marks a post-quantum certificate under a classical CA. On the way it adds a
/// trust domain from the Explorer's toolbar and deletes it from the node's right-click menu.
///
/// Runs its own Sigyll over its own PostgreSQL in Docker, on a free local HTTPS port, with its own Admin.
/// <c>SIGYLL_UI_SCREENSHOTS</c> names a folder to save screenshots into.
/// </summary>
[Collection(UiTestCollection.Name)]
public class PqcChainPolicyUiTests
{
    private const string AdminEmail = "pqc-ui-admin@sigyll.test";
    private const string Password = "Pqc-ui-horse-battery-1";
    private const string KeyPassword = "pqc-ui-key-pw";

    [UiFact]
    public async Task AnAdmin_SetsThePolicy_AndTheExplorerMarksAMixedChain()
    {
        var screenshots = Environment.GetEnvironmentVariable("SIGYLL_UI_SCREENSHOTS");

        await using var postgres = new PostgreSqlBuilder("postgres:18.7").WithDatabase("sigil").Build();
        await postgres.StartAsync();
        var appDatabase = await FlywaySchema.CreateAppRoleAsync(postgres.GetConnectionString(), "sigil");
        await FlywaySchema.ApplyAsync(postgres.GetConnectionString(), "sigil");

        var port = FreePort();
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
        Environment.SetEnvironmentVariable("ConnectionStrings__SigyllDb", appDatabase);
        Environment.SetEnvironmentVariable("KeyProtection__MasterKey", Convert.ToBase64String(new byte[32]));
        Environment.SetEnvironmentVariable("Auth__BootstrapAdmin__Email", "bootstrap@sigyll.test");
        Environment.SetEnvironmentVariable("Auth__BootstrapAdmin__Password", Password);

        await using var host = new WebApplicationFactory<Program>();
        await using var factory = host.WithWebHostBuilder(builder => builder.UseStaticWebAssets());
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();
        var totpKey = await CreateAdminAsync(factory.Services);

        // Two trust domains, each with an RSA root: one the Admin will set to Refuse, one already on Warn.
        var refuse = await SeedTrustDomainAsync(factory.Services, "PQC UI Refuse", PqcChainPolicy.Off);
        var warn = await SeedTrustDomainAsync(factory.Services, "PQC UI Warn", PqcChainPolicy.Warn);

        // A third with two roots that can both sign, so an order has no CA until an Admin chooses one.
        var two = await SeedTrustDomainAsync(factory.Services, "PQC UI Two", PqcChainPolicy.Off);
        int twoRootProfileId;
        await using (var db = await factory.Services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync())
            twoRootProfileId = (await db.CertificateProfiles.SingleAsync(p => p.Name == "PQC UI Two RSA Root")).Id;
        var secondRoot = await RunAsOperatorAsync<CertificateIssuanceService, CertificateIssuanceResult>(factory.Services, issuance => issuance.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = twoRootProfileId,
            TrustDomainId = two.TrustDomainId,
            SubjectDn = "CN=PQC UI Two Other Root",
            CertificateName = "PQC UI Two Other Root",
            PfxPassword = KeyPassword,
        }));
        secondRoot.Success.ShouldBeTrue(secondRoot.Error);

        // Under Warn the ML-DSA leaf is issued, with a warning naming the RSA root.
        var mixedLeaf = await IssueAsync(factory.Services, warn, warn.MlDsaLeafProfileId, warn.RsaRootId, "mixed-leaf.example.com");
        mixedLeaf.Success.ShouldBeTrue(mixedLeaf.Error);
        mixedLeaf.Warnings.ShouldHaveSingleItem().ShouldContain("'PQC UI Warn RSA Root'");
        var crl = await RunAsOperatorAsync<CrlGenerationService, CrlGenerationResult>(factory.Services,
            crls => crls.GenerateCrlAsync(warn.RsaRootId));
        crl.IsSuccess.ShouldBeTrue(crl.Error);

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });
        var context = await browser.NewContextAsync(new BrowserNewContextOptions
        {
            BaseURL = $"https://localhost:{port}",
            IgnoreHTTPSErrors = true,
            ViewportSize = new ViewportSize { Width = 1440, Height = 1000 },
        });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(60_000);

        async Task Shot(string name)
        {
            if (!string.IsNullOrEmpty(screenshots))
                await page.ScreenshotAsync(new() { Path = Path.Combine(screenshots, $"{name}.png"), FullPage = true });
        }

        try
        {
            await SignInAsync(page, totpKey);

            // ---- The address the page had as Certificate Explorer still opens it ----
            await page.GotoAsync("/explorer");
            await page.WaitForURLAsync(url => new Uri(url).AbsolutePath == "/explorer");

            // The Dashboard's Create Trust Domain link opens the Add dialog there.
            await page.GotoAsync("/trust-domains?then=add-trust-domain");
            var linkedAdd = page.Locator("fluent-dialog", new() { HasText = "Add Trust Domain" }).Last
                .Locator("fluent-button", new() { HasText = "Cancel" });
            await linkedAdd.WaitForAsync();
            await page.WaitForURLAsync(url => new Uri(url).PathAndQuery == "/trust-domains");
            await linkedAdd.ClickAsync();

            // ---- The trust domain is the tree's top node, and its settings show in the details panel ----
            await page.GotoAsync($"/trust-domains/{refuse.TrustDomainId}");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            var domainNode = page.Locator($"#tree-td-{refuse.TrustDomainId}");
            await domainNode.WaitForAsync();
            // The live page redraws the tree once; wait for the root under the trust domain before counting.
            await domainNode.Locator("fluent-tree-item", new() { HasText = "PQC UI Refuse RSA Root" }).First.WaitForAsync();
            (await domainNode.Locator("fluent-tree-item", new() { HasText = "PQC UI Refuse RSA Root" }).CountAsync()).ShouldBe(1);
            var details = page.Locator("#trust-domain-details");
            await details.WaitForAsync();
            var detailsText = await details.InnerTextAsync();
            detailsText.ShouldContain("PQC UI Refuse");
            detailsText.ShouldContain("issued without a check");
            detailsText.ShouldContain("Root CAs");
            await Shot("0-trust-domain-node");

            // ---- Its right-click menu holds the trust domain's actions and none of a certificate's ----
            var menuItems = page.Locator("fluent-menu-item:visible");
            async Task<List<string>> OpenTreeMenuAsync(ILocator node)
            {
                // A menu left open closes on a click outside it.
                if (await menuItems.CountAsync() > 0)
                    await page.Mouse.ClickAsync(900, 900);
                await menuItems.First.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
                // The tree is prerendered; right-click until the live circuit answers.
                for (var attempt = 0; attempt < 10 && await menuItems.CountAsync() == 0; attempt++)
                {
                    await node.ClickAsync(new() { Button = MouseButton.Right, Position = new Position { X = 120, Y = 10 } });
                    try { await menuItems.First.WaitForAsync(new() { Timeout = 3000 }); }
                    catch (TimeoutException) { }
                }
                await page.WaitForTimeoutAsync(500);
                return (await menuItems.AllInnerTextsAsync()).Select(text => text.Trim()).ToList();
            }

            var rootNode = page.Locator("fluent-tree-item", new() { HasText = "PQC UI Refuse RSA Root" }).Last;
            var rootMenu = await OpenTreeMenuAsync(rootNode);
            rootMenu.ShouldContain("Revoke…");
            rootMenu.ShouldContain("Archive");
            rootMenu.ShouldNotContain("Edit…");
            rootMenu.ShouldNotContain("Back up to Vault");

            var domainMenu = await OpenTreeMenuAsync(domainNode);
            domainMenu.ShouldBe(["Edit…", "Export…", "Delete…"]);
            await Shot("1-trust-domain-menu");

            // ---- Edit…: set Refuse ----
            await menuItems.Filter(new() { HasText = "Edit…" }).ClickAsync();
            var dialog = page.Locator("fluent-dialog", new() { HasText = "Edit Trust Domain" });
            var policy = dialog.Locator("fluent-dropdown", new() { HasText = "Warn:" });
            await policy.WaitForAsync();
            await policy.ClickAsync();
            await dialog.Locator("fluent-option", new() { HasText = "Refuse:" }).ClickAsync();
            await page.WaitForTimeoutAsync(500);
            await Shot("2-edit-refuse");
            await dialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();

            await details.Filter(new() { HasText = "can't be issued under a classical" }).WaitForAsync();
            await Shot("3-details-required");
            (await PolicyOfAsync(factory.Services, refuse.TrustDomainId)).ShouldBe(PqcChainPolicy.Require);

            // Issuance now follows the policy the Admin set in the browser.
            var refused = await IssueAsync(factory.Services, refuse, refuse.MlDsaLeafProfileId, refuse.RsaRootId, "refused.example.com");
            refused.Success.ShouldBeFalse();
            refused.Error!.ShouldContain("'PQC UI Refuse RSA Root'");
            refused.Error!.ShouldContain("requires post-quantum chains");

            // ---- Refuse together with "Require CA keys held in an HSM" is blocked in the dialog ----
            await details.Locator("fluent-button", new() { HasText = "Edit" }).ClickAsync();
            await dialog.Locator("fluent-field", new() { HasText = "Require CA keys held in an HSM" }).Locator("fluent-switch").ClickAsync();
            var conflict = page.Locator("#pqc-hardware-conflict");
            await conflict.WaitForAsync();
            (await conflict.InnerTextAsync()).ShouldContain(PqcChainRule.HardwareConflict[..40]);
            (await dialog.Locator("fluent-button", new() { HasText = "Save" }).GetAttributeAsync("disabled")).ShouldNotBeNull();
            await page.WaitForTimeoutAsync(1000);
            await Shot("4-hsm-conflict");
            // One CA that can sign: nothing to choose, so the choice is not offered.
            (await dialog.Locator("#order-issuer").CountAsync()).ShouldBe(0);
            await dialog.Locator("fluent-button", new() { HasText = "Cancel" }).ClickAsync();

            // ---- Two CAs that can sign: the Admin chooses which signs orders ----
            await page.GotoAsync($"/trust-domains/{two.TrustDomainId}");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await details.Filter(new() { HasText = "PQC UI Two" }).WaitForAsync();
            var orderIssuer = dialog.Locator("#order-issuer");
            // The page is prerendered; click until the live circuit opens the dialog.
            for (var attempt = 0; attempt < 10 && !await orderIssuer.IsVisibleAsync(); attempt++)
            {
                await details.Locator("fluent-button", new() { HasText = "Edit" }).ClickAsync();
                try { await orderIssuer.WaitForAsync(new() { Timeout = 3000 }); }
                catch (TimeoutException) { }
            }
            var needsChoice = page.Locator("#order-issuer-warning");
            await needsChoice.WaitForAsync();
            await orderIssuer.ClickAsync();
            await page.WaitForTimeoutAsync(500);
            await Shot("4a-order-issuer-choices");
            await dialog.Locator("fluent-option", new() { HasText = "PQC UI Two Other Root" }).ClickAsync();
            await needsChoice.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
            await page.WaitForTimeoutAsync(500);
            await Shot("4b-order-issuer-chosen");
            await dialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();
            await orderIssuer.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
            await using (var db = await factory.Services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync())
                (await db.TrustDomains.SingleAsync(t => t.Id == two.TrustDomainId)).OrderIssuingCaId.ShouldBe(secondRoot.EntityId);

            // ---- Frameworks: adopted with a setting on Save, and a change made by someone else is not saved over ----
            var section = dialog.Locator("#trust-domain-frameworks");
            async Task<List<string>> FrameworksAsync()
            {
                await using var db = await factory.Services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
                return await db.TrustDomainFrameworks.Where(f => f.TrustDomainId == two.TrustDomainId)
                    .Select(f => f.FrameworkId + " " + f.Settings + " by " + f.AdoptedBy).ToListAsync();
            }
            await details.Locator("fluent-button", new() { HasText = "Edit" }).ClickAsync();
            await section.Locator("#framework-add").ClickAsync();
            var parameter = section.Locator("#tefca-query-parameter input");
            await parameter.FillAsync("not a name");
            await parameter.PressAsync("Tab");
            await section.GetByText("The query parameter name may hold only").WaitForAsync();
            await parameter.FillAsync("purpose");
            await parameter.PressAsync("Tab");
            await section.GetByText("?purpose=T-TRTMNT").WaitForAsync();
            (await FrameworksAsync()).ShouldBeEmpty();
            await dialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();
            await section.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
            (await FrameworksAsync()).ShouldBe([$"tefca {{\"exchangePurposeQueryParameter\": \"purpose\"}} by {AdminEmail}"]);

            await details.Locator("fluent-button", new() { HasText = "Edit" }).ClickAsync();
            await section.Locator("fluent-button", new() { HasText = "Stop using" }).ClickAsync();
            await section.Locator("#framework-stop-yes").ClickAsync();
            await section.Locator("#no-frameworks").WaitForAsync();
            await using (var db = await factory.Services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync())
                await db.TrustDomainFrameworks.Where(f => f.TrustDomainId == two.TrustDomainId).ExecuteUpdateAsync(set => set.SetProperty(f => f.Settings, "{}"));
            await dialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();
            await section.Locator("#framework-error").Filter(new() { HasText = "changed by someone else" }).WaitForAsync();
            (await FrameworksAsync()).ShouldBe([$"tefca {{}} by {AdminEmail}"]);
            await dialog.Locator("fluent-button", new() { HasText = "Cancel" }).ClickAsync();
            await section.WaitForAsync(new() { State = WaitForSelectorState.Hidden });

            await page.GotoAsync($"/trust-domains/{refuse.TrustDomainId}");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await details.Filter(new() { HasText = "PQC UI Refuse" }).WaitForAsync();

            // ---- Add Trust Domain, from the toolbar: the new one is selected ----
            await page.Locator("fluent-button", new() { HasText = "Add Trust Domain" }).ClickAsync();
            var addDialog = page.Locator("fluent-dialog", new() { HasText = "Add Trust Domain" }).Last;
            var name = addDialog.Locator("fluent-text-input").First.Locator("input");
            await name.FillAsync("PQC UI Added");
            await name.PressAsync("Tab");
            await page.WaitForTimeoutAsync(500);
            await Shot("5-add-trust-domain");
            await addDialog.Locator("fluent-button", new() { HasText = "Create" }).ClickAsync();
            await details.Filter(new() { HasText = "PQC UI Added" }).WaitForAsync();
            var addedId = await TrustDomainIdAsync(factory.Services, "PQC UI Added");
            addedId.ShouldNotBeNull();
            await page.WaitForURLAsync(url => new Uri(url).AbsolutePath == $"/trust-domains/{addedId}");
            (await details.InnerTextAsync()).ShouldContain("No certificates found in this trust domain.");
            // The trust domain picker follows.
            (await page.Locator("fluent-dropdown").First.EvaluateAsync<string>("el => el.displayValue")).ShouldBe("PQC UI Added");
            await Shot("6-added-trust-domain");

            // ---- Delete…, from its right-click menu: it holds no certificates, so only the confirmation dialog ----
            (await OpenTreeMenuAsync(page.Locator($"#tree-td-{addedId}"))).ShouldContain("Delete…");
            await menuItems.Filter(new() { HasText = "Delete…" }).ClickAsync();
            var deleteDialog = page.Locator("fluent-dialog", new() { HasText = "Delete trust domain 'PQC UI Added'?" });
            await deleteDialog.Locator("fluent-button", new() { HasText = "Delete Trust Domain" }).ClickAsync();
            await page.WaitForURLAsync(url => new Uri(url).AbsolutePath == "/trust-domains");
            await page.Locator(".sg-domains").WaitForAsync();   // back at the list of trust domains
            (await TrustDomainIdAsync(factory.Services, "PQC UI Added")).ShouldBeNull();
            await Shot("7-after-delete");

            // ---- Trust Domains page: the mixed chain is marked ----
            var leafThumbprint = await ThumbprintAsync(factory.Services, mixedLeaf.EntityId!.Value);

            // A row in the list of trust domains opens that trust domain, and the menu's link leads back to the list.
            var warnRow = page.Locator($".sg-domain[href='/trust-domains/{warn.TrustDomainId}']");
            await warnRow.ClickAsync();
            await page.Locator($"#tree-td-{warn.TrustDomainId}").WaitForAsync();
            await page.Locator("a[href='/trust-domains']").First.ClickAsync();
            await page.Locator(".sg-domains").WaitForAsync();
            await Microsoft.Playwright.Assertions.Expect(page.Locator($"#tree-td-{warn.TrustDomainId}")).ToHaveCountAsync(0);
            await warnRow.ClickAsync();
            await page.Locator($"#tree-td-{warn.TrustDomainId}").WaitForAsync();

            await page.GotoAsync($"/trust-domains/{warn.TrustDomainId}");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            var warnDomainNode = page.Locator($"#tree-td-{warn.TrustDomainId}");
            var warnRootNode = warnDomainNode.Locator(":scope > fluent-tree-item");
            // The tree is drawn twice, once before the page is live: wait for the one root, not a moment between.
            await Microsoft.Playwright.Assertions.Expect(warnRootNode).ToHaveCountAsync(1);
            // The tree holds CAs only: the leaf is a row in its CA's details, not a row of the tree.
            (await page.Locator($"#tree-{leafThumbprint}").CountAsync()).ShouldBe(0);
            var leafRow = page.Locator($"#row-{leafThumbprint}");
            (await warnRootNode.InnerTextAsync()).ShouldContain("PQC UI Warn RSA Root");
            (await warnRootNode.Locator(":scope > .pqc-mixed-chain").CountAsync()).ShouldBe(0);
            (await page.Locator("#trust-domain-details").InnerTextAsync()).ShouldContain("issued with a warning");
            await page.WaitForTimeoutAsync(1000);
            // The tree is prerendered; click until the live circuit shows the root's certificates.
            for (var attempt = 0; attempt < 10 && !await leafRow.IsVisibleAsync(); attempt++)
            {
                // Selecting the selected item again raises no change, so go through the trust domain node.
                // Each click lands on the row's name: one on its badge selects nothing.
                await warnDomainNode.ClickAsync(new() { Position = new Position { X = 120, Y = 10 } });
                await page.WaitForTimeoutAsync(500);
                await warnRootNode.ClickAsync(new() { Position = new Position { X = 200, Y = 10 } });
                try { await leafRow.WaitForAsync(new() { Timeout = 5000 }); }
                catch (TimeoutException) { }
            }
            await leafRow.WaitForAsync();

            // The leaf's row is flagged, with the reason in its tooltip; the RSA root itself is not.
            (await leafRow.Locator(".pqc-mixed-chain").GetAttributeAsync("title")).ShouldNotBeNull().ShouldContain("'PQC UI Warn RSA Root'");
            await leafRow.Locator(".sg-row-open").ClickAsync();
            var warning = page.Locator(".chain-warning");
            await warning.First.WaitForAsync();
            (await warning.First.InnerTextAsync()).ShouldContain("'PQC UI Warn RSA Root'");
            await page.GetByText("Mixed chain: classical CA").First.WaitForAsync();
            await page.GetByText("ML-DSA-65").First.WaitForAsync();
            await page.GetByText("RSA 2048-bit").First.WaitForAsync();
            await page.GetByText("Mixed chain: classical CA").First.ScrollIntoViewIfNeededAsync();
            await page.WaitForTimeoutAsync(1000);
            await Shot("8-explorer-mixed-chain");

            // ---- The certificate is reached from its CA, and the CA is one click back ----
            (await page.Locator(".sg-path").InnerTextAsync()).ShouldContain("PQC UI Warn RSA Root");
            await leafRow.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
            // The root is still the tree's current row, so the tree reports no change: the click itself goes back.
            await warnRootNode.ClickAsync(new() { Position = new Position { X = 200, Y = 10 } });
            await leafRow.WaitForAsync();
            // A row of the table has the menu a tree row had, and like it a right-click opens the certificate too.
            (await OpenTreeMenuAsync(leafRow)).ShouldContain(item => item.Contains("Issue Similar"));
            await page.Mouse.ClickAsync(900, 900);
            await menuItems.First.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
            // And the path above a certificate leads back up as well.
            await page.Locator(".sg-path-step", new() { HasText = "PQC UI Warn RSA Root" }).ClickAsync();
            await leafRow.WaitForAsync();
            await leafRow.Locator(".sg-row-open").ClickAsync();
            await warning.First.WaitForAsync();

            // ---- The tree's filter answers with the matches themselves, not the CAs that hold them ----
            await page.Locator("fluent-button[title='Filter certificates and CRLs']").ClickAsync();
            var filter = page.Locator("fluent-text-input[placeholder='Filter by CN, subject, thumbprint...'] input");
            await filter.FillAsync("mixed-leaf");
            var hit = page.Locator(".sg-hit");
            await hit.First.WaitForAsync();
            (await hit.CountAsync()).ShouldBe(1);
            (await hit.InnerTextAsync()).ShouldContain("under PQC UI Warn RSA Root");
            (await page.Locator("#explorer-tree-scroll fluent-tree-item").CountAsync()).ShouldBe(0);
            await page.Locator("fluent-button[title='Clear filter']").ClickAsync();
            await warnRootNode.First.WaitForAsync();
            (await hit.CountAsync()).ShouldBe(0);
            await hit.First.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
            await warning.First.WaitForAsync();

            // ---- A window made narrow puts the tree on top, and side by side again when widened ----
            var wide = page.ViewportSize!;
            await page.Locator(".explorer-split").WaitForAsync();
            await page.SetViewportSizeAsync(900, wide.Height);
            await page.Locator(".explorer-stack").WaitForAsync();
            (await page.Locator(".explorer-split").CountAsync()).ShouldBe(0);
            await warning.First.WaitForAsync();   // the certificate is still the one shown
            await Shot("9-explorer-narrow-window");
            await page.SetViewportSizeAsync(wide.Width, wide.Height);
            await page.Locator(".explorer-split").WaitForAsync();
            await warning.First.WaitForAsync();

            // ---- Downloading the leaf's .p12 asks the Admin to confirm it's them first ----
            // Straight to the prompt, with no "your role does not allow" on the way: watch for it.
            await page.EvaluateAsync("""
                () => new MutationObserver(() => {
                    if (document.body.innerText.includes('does not allow')) sessionStorage.setItem('sawRoleError', '1');
                }).observe(document.body, { childList: true, subtree: true, characterData: true })
                """);
            await page.Locator("fluent-button[title='Download certificate + private key (.p12)']").ClickAsync();
            // The prompt opens over the page, which stays where it is.
            var confirmCode = page.Locator("#dialog-confirm-its-you #confirm-its-you-code input");
            await confirmCode.WaitForAsync();
            (await page.EvaluateAsync<string?>("() => sessionStorage.getItem('sawRoleError')")).ShouldBeNull();
            await Shot("9-confirm");

            await confirmCode.FillAsync(Totp.Code(totpKey));
            await confirmCode.PressAsync("Enter");

            // Still on the Explorer, the same certificate selected and the .p12 dialog open.
            new Uri(page.Url).AbsolutePath.ShouldBe($"/trust-domains/{warn.TrustDomainId}");
            var downloadButton = page.Locator("fluent-dialog", new() { HasText = "Download .p12" })
                .Locator("fluent-button", new() { HasText = "Download" }).First;
            await downloadButton.WaitForAsync();
            await page.WaitForFunctionAsync("() => !location.search.includes('then=')");
            await Shot("10-p12-dialog-after-confirm");

            // And the file comes down.
            var download = await page.RunAndWaitForDownloadAsync(() => downloadButton.ClickAsync());
            download.SuggestedFilename.ShouldEndWith(".p12");

            // ---- Deleting a trust domain that holds certificates: back from confirming, the delete reopens ----
            // The Admin has just confirmed, so the address a confirmation returns to opens the dialog straight away.
            await page.GotoAsync($"/trust-domains/{refuse.TrustDomainId}?then=delete-trust-domain");
            var deleteRefuse = page.Locator("fluent-dialog", new() { HasText = "Delete trust domain 'PQC UI Refuse'?" });
            var confirmDelete = deleteRefuse.Locator("fluent-button", new() { HasText = "Delete Trust Domain" });
            await confirmDelete.WaitForAsync();
            await page.WaitForFunctionAsync("() => !location.search.includes('then=')");
            (await deleteRefuse.InnerTextAsync()).ShouldContain("CA certificate(s)");
            await page.WaitForTimeoutAsync(500);
            await Shot("11-delete-trust-domain");
            await confirmDelete.ClickAsync();
            await page.WaitForURLAsync(url => new Uri(url).AbsolutePath == "/trust-domains");
            (await TrustDomainIdAsync(factory.Services, "PQC UI Refuse")).ShouldBeNull();
            (await TrustDomainIdAsync(factory.Services, "PQC UI Warn")).ShouldNotBeNull();
        }
        catch
        {
            await Shot("failure");
            throw;
        }
        finally
        {
            await context.CloseAsync();
        }
    }

    private static async Task SignInAsync(IPage page, string totpKey)
    {
        await page.GotoAsync("/Account/Login");
        await page.Locator("input[name='Input.Email']").FillAsync(AdminEmail);
        await page.Locator("input[name='Input.Password']").FillAsync(Password);
        await ShowPasswordAsync(page);
        await page.Locator("input[name='Input.Password']").PressAsync("Enter");
        await page.Locator("input[name='Input.TwoFactorCode']").WaitForAsync();
        await page.Locator("input[name='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
        await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
        await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));
    }

    // "Show password" shows the typed password, hides it again, and hides it when the form is submitted.
    // Leaves it shown, so the sign-in that follows also proves a shown password still posts.
    private static async Task ShowPasswordAsync(IPage page)
    {
        var password = page.Locator("input[name='Input.Password']");
        var show = page.Locator("#show-password");

        (await password.GetAttributeAsync("type")).ShouldBe("password");
        await show.CheckAsync();
        (await password.GetAttributeAsync("type")).ShouldBe("text");
        (await password.InputValueAsync()).ShouldBe(Password);
        await show.UncheckAsync();
        (await password.GetAttributeAsync("type")).ShouldBe("password");

        // A submit, stopped at the form so the page stays: the password is hidden by then.
        await show.CheckAsync();
        var typeAtSubmit = await page.EvaluateAsync<string>("""
            () => new Promise(resolve => {
                const form = document.getElementById('Input.Password').form;
                form.addEventListener('submit', e => {
                    e.preventDefault();
                    resolve(document.getElementById('Input.Password').type
                        + (document.getElementById('show-password').checked ? ' checked' : ''));
                }, { once: true });
                form.requestSubmit();
            })
            """);
        typeAtSubmit.ShouldBe("password");

        await show.CheckAsync();
    }

    private sealed record Seeded(int TrustDomainId, int RsaRootId, int MlDsaLeafProfileId);

    private static async Task<Seeded> SeedTrustDomainAsync(IServiceProvider services, string name, PqcChainPolicy policy)
    {
        var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
        int domainId, rootProfileId, leafProfileId;
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var domain = new TrustDomain { Name = name, Enabled = true, PqcChainPolicy = policy };
            db.TrustDomains.Add(domain);
            var root = Profile($"{name} RSA Root", CertificateType.RootCa, "RSA", 2048,
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, ca: true);
            var leaf = Profile($"{name} ML-DSA Leaf", CertificateType.EndEntityClient, "ML-DSA-65", 65,
                X509KeyUsageFlags.DigitalSignature);
            db.CertificateProfiles.AddRange(root, leaf);
            await db.SaveChangesAsync();
            (domainId, rootProfileId, leafProfileId) = (domain.Id, root.Id, leaf.Id);
        }

        var rootResult = await RunAsOperatorAsync<CertificateIssuanceService, CertificateIssuanceResult>(services, issuance => issuance.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = rootProfileId,
            TrustDomainId = domainId,
            SubjectDn = $"CN={name} RSA Root",
            CertificateName = $"{name} RSA Root",
            PfxPassword = KeyPassword,
        }));
        rootResult.Success.ShouldBeTrue(rootResult.Error);
        return new Seeded(domainId, rootResult.EntityId!.Value, leafProfileId);
    }

    private static Task<CertificateIssuanceResult> IssueAsync(IServiceProvider services, Seeded seed, int profileId, int issuerId, string name) =>
        RunAsOperatorAsync<CertificateIssuanceService, CertificateIssuanceResult>(services, issuance => issuance.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = issuerId,
            ProfileId = profileId,
            TrustDomainId = seed.TrustDomainId,
            SubjectDn = $"CN={name}",
            CertificateName = name,
            PfxPassword = KeyPassword,
        }));

    private static async Task<TResult> RunAsOperatorAsync<TService, TResult>(IServiceProvider services, Func<TService, Task<TResult>> action)
        where TService : notnull
    {
        await using var scope = services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<OperatorContext>()
            .RunAs(OperatorIdentity.System("pqc-ui-test", Permission.View, Permission.Operate, Permission.Administer));
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private static async Task<PqcChainPolicy> PolicyOfAsync(IServiceProvider services, int trustDomainId)
    {
        await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        return (await db.TrustDomains.SingleAsync(t => t.Id == trustDomainId)).PqcChainPolicy;
    }

    private static async Task<int?> TrustDomainIdAsync(IServiceProvider services, string name)
    {
        await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        return (await db.TrustDomains.SingleOrDefaultAsync(t => t.Name == name))?.Id;
    }

    private static async Task<string> ThumbprintAsync(IServiceProvider services, int issuedCertificateId)
    {
        await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        return (await db.IssuedCertificates.SingleAsync(c => c.Id == issuedCertificateId)).Thumbprint;
    }

    private static CertificateProfile Profile(string name, CertificateType type, string algorithm, int size,
        X509KeyUsageFlags usage, bool ca = false) => new()
    {
        Name = name,
        CertificateType = type,
        KeyAlgorithm = algorithm,
        KeySize = size,
        ValidityDays = ca ? 3650 : 365,
        KeyUsageFlags = (int)usage,
        IsKeyUsageCritical = true,
        IsBasicConstraintsCa = ca,
        ExtendedKeyUsageOids = ca ? null : "1.3.6.1.5.5.7.3.2",
        HashAlgorithm = PqcAlgorithms.IsPqc(algorithm) ? "Pure" : "SHA256",
    };

    private static async Task<string> CreateAdminAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        var user = new SigyllUser { UserName = AdminEmail, Email = AdminEmail, EmailConfirmed = true };
        (await users.CreateAsync(user, Password)).Succeeded.ShouldBeTrue();
        (await users.AddToRoleAsync(user, SigyllRoles.Admin)).Succeeded.ShouldBeTrue();
        (await users.AddToRoleAsync(user, SigyllRoles.KeyCustodian)).Succeeded.ShouldBeTrue();
        await users.ResetAuthenticatorKeyAsync(user);
        await users.SetTwoFactorEnabledAsync(user, true);
        return (await users.GetAuthenticatorKeyAsync(user))!;
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}

/// <summary>
/// Browser tests start their own Sigyll, which can't be built at the same moment as the shared one
/// (<see cref="SigyllApp"/>), and they set process-wide environment variables. They run on their own, after the rest.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class UiTestCollection
{
    public const string Name = "Browser tests";
}
