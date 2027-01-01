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
using Sigyll.Common.Services.Transfer;
using Sigyll.Data;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>
/// Moving a CA between trust domains in a real browser: Export… on a CA saves a zip, dropping a zip on the
/// Trust Domains page's import area opens the import for the trust domain that is open, and the trust domain's
/// Edit dialog lists where this deployment may publish and tries a location out.
///
/// Runs its own Sigyll over its own PostgreSQL in Docker, like <see cref="PqcChainPolicyUiTests"/>.
/// </summary>
[Collection(UiTestCollection.Name)]
public class TreeTransferUiTests
{
    private const string AdminEmail = "transfer-ui-admin@sigyll.test";
    private const string Password = "Transfer-ui-horse-battery-1";
    private const string StoredPassword = "transfer-ui-key-pw";
    private const string ExportPassword = "transfer-ui-export-pw";

    [UiFact]
    public async Task AnAdmin_ExportsACa_DropsTheZipOnTheExplorer_AndTestsAPublishingLocation()
    {
        var screenshots = Environment.GetEnvironmentVariable("SIGYLL_UI_SCREENSHOTS");
        var publishRoot = Path.Combine(Path.GetTempPath(), $"sigyll-transfer-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(publishRoot);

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
        Environment.SetEnvironmentVariable("Publishing__AllowedRoots__0", publishRoot);
        Environment.SetEnvironmentVariable("Instance__Label", "Browser test");

        try
        {
            await using var host = new WebApplicationFactory<Program>();
            await using var factory = host.WithWebHostBuilder(builder => builder.UseStaticWebAssets());
            factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
            factory.StartServer();
            var totpKey = await CreateAdminAsync(factory.Services);
            var (sourceId, rootId, targetId) = await SeedAsync(factory.Services);

            // The same CA export, with its keys, as the Export dialog makes it.
            var keyed = await RunAsOperatorAsync<TreeExportService, TreeExportFile>(factory.Services,
                export => export.ExportAsync(new TreeExportScope(sourceId, rootId), includeKeys: true, ExportPassword));

            using var playwright = await Playwright.CreateAsync();
            await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });
            var context = await browser.NewContextAsync(new BrowserNewContextOptions
            {
                BaseURL = $"https://localhost:{port}",
                IgnoreHTTPSErrors = true,
                AcceptDownloads = true,
                ViewportSize = new ViewportSize { Width = 1440, Height = 1000 },
            });
            var page = await context.NewPageAsync();
            page.SetDefaultTimeout(60_000);
            // A script error in the page stops Blazor applying updates, which only shows as a timeout later.
            var pageErrors = new List<string>();
            page.PageError += (_, error) => pageErrors.Add(error);
            page.Console += (_, message) => { if (message.Type == "error") pageErrors.Add(message.Text); };

            async Task Shot(string name)
            {
                if (!string.IsNullOrEmpty(screenshots))
                    await page.ScreenshotAsync(new() { Path = Path.Combine(screenshots, $"transfer-{name}.png"), FullPage = true });
            }

            var menuItems = page.Locator("fluent-menu-item:visible");
            async Task OpenTreeMenuAsync(ILocator node)
            {
                // The tree is prerendered; right-click until the live circuit answers.
                for (var attempt = 0; attempt < 10 && await menuItems.CountAsync() == 0; attempt++)
                {
                    await node.ClickAsync(new() { Button = MouseButton.Right, Position = new Position { X = 120, Y = 10 } });
                    try { await menuItems.First.WaitForAsync(new() { Timeout = 3000 }); }
                    catch (TimeoutException) { }
                }
                (await menuItems.CountAsync()).ShouldBeGreaterThan(0);
            }

            try
            {
                await page.GotoAsync("/Account/Login");
                await page.Locator("input[name='Input.Email']").FillAsync(AdminEmail);
                await page.Locator("input[name='Input.Password']").FillAsync(Password);
                await page.Locator("input[name='Input.Password']").PressAsync("Enter");
                await page.Locator("input[name='Input.TwoFactorCode']").WaitForAsync();
                await page.Locator("input[name='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
                await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
                await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));

                // ---- Export… on a CA's right-click menu saves a zip (without keys here) ----
                await page.GotoAsync($"/trust-domains/{sourceId}");
                await page.WaitForFunctionAsync("() => window.Blazor !== undefined");

                // The header names this Sigyll, so a deployed one is not mistaken for a local one.
                (await page.Locator("#instance-label").InnerTextAsync()).ShouldBe("Browser test");
                (await page.Locator("img[src='/favicon.png']").IsVisibleAsync()).ShouldBeTrue();

                var rootNode = page.Locator("fluent-tree-item", new() { HasText = "Transfer Root" }).Last;
                await rootNode.WaitForAsync();
                await OpenTreeMenuAsync(rootNode);
                await menuItems.Filter(new() { HasText = "Export…" }).ClickAsync();

                var exportDialog = page.Locator("fluent-dialog", new() { HasText = "as one zip file that another Sigyll can import" }).Last;
                await exportDialog.GetByText("The file will hold").WaitForAsync();
                // The switch draws its label a moment after the rest of the dialog.
                await exportDialog.GetByText("Include private keys (2)").WaitForAsync();
                var exportText = await exportDialog.InnerTextAsync();
                exportText.ShouldContain("1 CA, 1 certificate and 1 CRL");
                exportText.ShouldContain("Include private keys (2)");
                await Shot("0-export-dialog");
                var download = await page.RunAndWaitForDownloadAsync(() =>
                    exportDialog.Locator("fluent-button", new() { HasText = "Export" }).Last.ClickAsync());
                download.SuggestedFilename.ShouldStartWith("transfer-root-sigyll-export-");
                var downloadedPath = Path.Combine(publishRoot, "downloaded.zip");
                await download.SaveAsAsync(downloadedPath);
                var (downloaded, downloadedFiles) = TreeArchive.Read(await File.ReadAllBytesAsync(downloadedPath));
                downloaded.Scope.ShouldBe(TreeArchive.CaScope);
                downloaded.Certificates.Count.ShouldBe(1);
                downloadedFiles.Keys.ShouldNotContain(k => k.StartsWith("keys/"));
                await exportDialog.GetByText("Saved as").WaitForAsync();

                // ---- With keys: asked to confirm it's them over the open dialog, which stays as it was ----
                var includeKeys = exportDialog.Locator("fluent-field", new() { HasText = "Include private keys" }).Locator("fluent-checkbox");
                await includeKeys.ClickAsync();
                var confirm = page.Locator("#dialog-confirm-its-you");
                await confirm.GetByText("needs a fresh check").WaitForAsync();
                var urlBefore = page.Url;
                await Shot("0a-confirm-in-place");
                var code = confirm.Locator("#confirm-its-you-code input");
                await code.FillAsync("000000");
                await confirm.Locator("#confirm-its-you-go").ClickAsync();
                await confirm.GetByText("Wrong code.").WaitForAsync();
                await code.FillAsync(Totp.Code(totpKey));
                await code.PressAsync("Enter");
                await page.WaitForFunctionAsync("() => !document.getElementById('dialog-confirm-its-you').shadowRoot.querySelector('dialog').open");
                await Shot("0b-confirmed-in-place");

                // The export dialog is still open, now asking for the password; nothing was loaded again.
                page.Url.ShouldBe(urlBefore);
                await exportDialog.GetByText("Password for the keys in this file").WaitForAsync();
                await exportDialog.GetByText("Saved as").WaitForAsync();
                var exportPasswords = exportDialog.Locator("fluent-text-input input");
                await exportPasswords.Nth(0).FillAsync(ExportPassword);
                await exportPasswords.Nth(1).FillAsync(ExportPassword);
                var withKeys = await page.RunAndWaitForDownloadAsync(() =>
                    exportDialog.Locator("fluent-button:not([disabled])", new() { HasText = "Export" }).Last.ClickAsync());
                var withKeysPath = Path.Combine(publishRoot, "downloaded-with-keys.zip");
                await withKeys.SaveAsAsync(withKeysPath);
                TreeArchive.Read(await File.ReadAllBytesAsync(withKeysPath)).Item2.Keys.ShouldContain(k => k.StartsWith("keys/"));
                // Two dialogs that both hold keyboard focus take it from each other without end.
                pageErrors.ShouldNotContain(e => e.Contains("Maximum call stack"));
                await exportDialog.Locator("fluent-button", new() { HasText = "Close" }).ClickAsync();

                // ---- An operator with a passkey is asked for it instead, in the same place ----
                await ConfirmsInPlaceWithAPasskeyAsync(playwright, port, totpKey, sourceId, screenshots);

                // ---- Dropped on the other trust domain while its certificates are still stored: refused, with the reason ----
                var zipPath = Path.Combine(publishRoot, keyed.FileName);
                await File.WriteAllBytesAsync(zipPath, keyed.Bytes);

                async Task<ILocator> DropOnTargetAsync()
                {
                    await page.GotoAsync($"/trust-domains/{targetId}");
                    await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
                    await page.Locator($"#tree-td-{targetId}").WaitForAsync();
                    var fileInput = page.Locator("input[type=file]:not(#folder-input)");
                    for (var attempt = 0; attempt < 10 && await fileInput.CountAsync() == 0; attempt++)
                    {
                        await page.Locator("fluent-button", new() { HasText = "Import Certificate" }).ClickAsync();
                        try { await fileInput.First.WaitForAsync(new() { State = WaitForSelectorState.Attached, Timeout = 3000 }); }
                        catch (TimeoutException) { }
                    }
                    await fileInput.First.SetInputFilesAsync(zipPath);
                    var dialog = page.Locator("fluent-dialog", new() { HasText = "Import a Sigyll export" }).Last;
                    await dialog.GetByText("It will be added to trust domain").WaitForAsync();
                    return dialog;
                }

                var importDialog = await DropOnTargetAsync();
                await importDialog.GetByText("already stored here").WaitForAsync();
                var refusedText = await importDialog.InnerTextAsync();
                refusedText.ShouldContain("Transfer Root");
                refusedText.ShouldContain("Transfer Target");
                refusedText.ShouldContain("already stored here");
                (await IsDisabledAsync(importDialog.Locator("fluent-button", new() { HasText = "Import" }).Last)).ShouldBeTrue();
                await Shot("1-import-refused");
                await importDialog.Locator("fluent-button", new() { HasText = "Cancel" }).ClickAsync();

                // ---- With the source gone, as on another Sigyll: password, Import, and the CA is in the tree ----
                await RemoveTrustDomainAsync(factory.Services, sourceId);
                importDialog = await DropOnTargetAsync();
                var readyText = await importDialog.InnerTextAsync();
                readyText.ShouldContain("1 CA, 1 certificate, 1 CRL, 2 private keys");
                var import = importDialog.Locator("fluent-button", new() { HasText = "Import" }).Last;
                (await IsDisabledAsync(import)).ShouldBeTrue();
                await Shot("2-import-ready");

                var passwordField = importDialog.Locator("fluent-text-input input");
                await passwordField.FillAsync("not the export password");
                await importDialog.Locator("fluent-button:not([disabled])", new() { HasText = "Import" }).Last.ClickAsync();
                await importDialog.GetByText("That is not the password the file was exported with.").WaitForAsync();
                await passwordField.FillAsync(ExportPassword);
                await importDialog.Locator("fluent-button:not([disabled])", new() { HasText = "Import" }).Last.ClickAsync();

                var importedRoot = page.Locator($"#tree-td-{targetId}").Locator("fluent-tree-item", new() { HasText = "Transfer Root" });
                await importedRoot.First.WaitForAsync();
                await Shot("3-imported");
                await using (var scope = factory.Services.CreateAsyncScope())
                {
                    await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
                    var root = await db.CaCertificates.SingleAsync(c => c.TrustDomainId == targetId);
                    root.EncryptedPfxBytes.ShouldNotBeNull();
                    root.PfxPassword.ShouldBe(StoredPassword);
                    (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificateId == root.Id && c.IsRevoked)).ShouldBe(1);
                    (await db.Crls.SingleAsync(c => c.CaCertificateId == root.Id)).CrlNumber.ShouldBe(23);
                    // Neither was to be renewed where it came from, and that came along.
                    root.AutoRenew.ShouldBeFalse();
                    (await db.IssuedCertificates.SingleAsync(c => c.IssuingCaCertificateId == root.Id)).AutoRenew.ShouldBeFalse();
                }

                // ---- Edit lists where this Sigyll may publish, tries a location out, and won't save one outside ----
                await page.Mouse.ClickAsync(900, 900);
                var domainNode = page.Locator($"#tree-td-{targetId}");
                await menuItems.First.WaitForAsync(new() { State = WaitForSelectorState.Hidden });
                await OpenTreeMenuAsync(domainNode);
                await menuItems.Filter(new() { HasText = "Edit…" }).ClickAsync();
                var editDialog = page.Locator("fluent-dialog", new() { HasText = "Edit Trust Domain" }).Last;
                await editDialog.GetByText("This Sigyll may publish in, or in a folder under").WaitForAsync();
                (await editDialog.InnerTextAsync()).ShouldContain(publishRoot);

                var publishingPath = editDialog.Locator(".publishing-path input");
                var test = editDialog.Locator("fluent-button", new() { HasText = "Test" });
                (await IsDisabledAsync(test)).ShouldBeTrue();
                await editDialog.Locator(".publishing-root").ClickAsync();
                await Assertions.Expect(publishingPath).ToHaveValueAsync(publishRoot);
                await editDialog.Locator("fluent-button:not([disabled])", new() { HasText = "Test" }).ClickAsync();
                await editDialog.GetByText("found it there and removed it").WaitForAsync();
                Directory.GetFiles(publishRoot, PublishedFiles_CheckFileName).ShouldBeEmpty();
                await Shot("4-publishing-tested");

                var outside = Path.Combine(Path.GetTempPath(), "sigyll-somewhere-else");
                await publishingPath.FillAsync(outside);
                await editDialog.GetByText("This deployment allows:").WaitForAsync();
                await editDialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();
                await editDialog.Locator("fluent-message-bar", new() { HasText = "This deployment allows:" }).WaitForAsync();
                await Shot("5-publishing-outside");
                await using (var scope = factory.Services.CreateAsyncScope())
                {
                    await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
                    (await db.TrustDomainBaseUrls.SingleAsync(u => u.TrustDomainId == targetId)).PublishingBasePath.ShouldBeNull();
                }

                await publishingPath.FillAsync(publishRoot);
                // The note under the field goes once the location is allowed; the refusal above Save stays until the next save.
                await Assertions.Expect(editDialog.GetByText("This deployment allows:")).ToHaveCountAsync(1);
                await editDialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();
                // Saved, and the details panel shows where the trust domain now publishes.
                await Assertions.Expect(page.Locator("#trust-domain-details")).ToContainTextAsync(publishRoot);
                await Shot("6-publishing-saved");
                await using (var scope = factory.Services.CreateAsyncScope())
                {
                    await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
                    (await db.TrustDomainBaseUrls.SingleAsync(u => u.TrustDomainId == targetId)).PublishingBasePath.ShouldBe(publishRoot);
                }
            }
            catch (Exception ex)
            {
                await Shot("failure");
                if (pageErrors.Count > 0)
                    throw new InvalidOperationException($"Errors in the page: {string.Join(" | ", pageErrors)}", ex);
                throw;
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("Publishing__AllowedRoots__0", null);
            Environment.SetEnvironmentVariable("Instance__Label", null);
            try { Directory.Delete(publishRoot, recursive: true); } catch (IOException) { }
        }
    }

    // A fluent-button is a custom element: its disabled state is the attribute, which Playwright's own check ignores.
    /// <summary>
    /// In a browser of its own, with a pretend authenticator: the admin signs in, adds a passkey, ticks
    /// "Include private keys" in the Export dialog, and confirms with the passkey without leaving the dialog.
    /// </summary>
    private static async Task ConfirmsInPlaceWithAPasskeyAsync(
        IPlaywright playwright, int port, string totpKey, int trustDomainId, string? screenshots)
    {
        // Chromium refuses passkeys on a page whose certificate it doesn't trust unless started this way.
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
        {
            Headless = true,
            Args = ["--ignore-certificate-errors"],
        });
        var context = await browser.NewContextAsync(new BrowserNewContextOptions
        {
            BaseURL = $"https://localhost:{port}",
            IgnoreHTTPSErrors = true,
            ViewportSize = new ViewportSize { Width = 1440, Height = 1000 },
        });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(60_000);
        var authenticator = await context.NewCDPSessionAsync(page);
        await authenticator.SendAsync("WebAuthn.enable");
        await authenticator.SendAsync("WebAuthn.addVirtualAuthenticator", new Dictionary<string, object>
        {
            ["options"] = new Dictionary<string, object>
            {
                ["protocol"] = "ctap2",
                ["transport"] = "internal",
                ["hasResidentKey"] = true,
                ["hasUserVerification"] = true,
                ["isUserVerified"] = true,
                ["automaticPresenceSimulation"] = true,
            },
        });

        try
        {
            await page.GotoAsync("/Account/Login");
            await page.Locator("input[name='Input.Email']").FillAsync(AdminEmail);
            await page.Locator("input[name='Input.Password']").FillAsync(Password);
            await page.Locator("input[name='Input.Password']").PressAsync("Enter");
            await page.Locator("input[name='Input.TwoFactorCode']").WaitForAsync();
            await page.Locator("input[name='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
            await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
            await page.WaitForURLAsync(url => !url.Contains("/Account/Login", StringComparison.OrdinalIgnoreCase));

            await page.GotoAsync("/Account/Manage/Passkeys");
            await page.GetByText("Add a new passkey").ClickAsync();
            // The account has the authenticator app, so it confirms with that before a passkey is added.
            await page.Locator("input[name='Input.Code']").FillAsync(Totp.Code(totpKey));
            await page.Locator("input[name='Input.Code']").PressAsync("Enter");
            await page.WaitForURLAsync(url => url.EndsWith("/Account/Manage/Passkeys", StringComparison.OrdinalIgnoreCase));
            await page.GetByText("Add a new passkey").ClickAsync();
            await page.WaitForURLAsync(url => url.Contains("/Account/Manage/RenamePasskey/", StringComparison.OrdinalIgnoreCase));

            // That confirmation would count for the key action too, so start a new session, which has none. The
            // virtual authenticator answers the sign-in page's passkey prompt by itself.
            await context.ClearCookiesAsync();
            await page.GotoAsync("/Account/Login");
            await page.WaitForURLAsync(url => !url.Contains("/Account/Login", StringComparison.OrdinalIgnoreCase));

            await page.GotoAsync($"/trust-domains/{trustDomainId}");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            var rootNode = page.Locator("fluent-tree-item", new() { HasText = "Transfer Root" }).Last;
            await rootNode.WaitForAsync();
            var menuItems = page.Locator("fluent-menu-item:visible");
            for (var attempt = 0; attempt < 10 && await menuItems.CountAsync() == 0; attempt++)
            {
                await rootNode.ClickAsync(new() { Button = MouseButton.Right, Position = new Position { X = 120, Y = 10 } });
                try { await menuItems.First.WaitForAsync(new() { Timeout = 3000 }); }
                catch (TimeoutException) { }
            }
            await menuItems.Filter(new() { HasText = "Export…" }).ClickAsync();
            var exportDialog = page.Locator("fluent-dialog", new() { HasText = "as one zip file that another Sigyll can import" }).Last;
            await exportDialog.GetByText("Include private keys (2)").WaitForAsync();
            var urlBefore = page.Url;
            await exportDialog.Locator("fluent-field", new() { HasText = "Include private keys" }).Locator("fluent-checkbox").ClickAsync();

            var confirm = page.Locator("#dialog-confirm-its-you");
            var go = confirm.Locator("#confirm-its-you-go");
            await go.GetByText("Confirm with your passkey").WaitForAsync();
            (await confirm.Locator("#confirm-its-you-code").CountAsync()).ShouldBe(0);
            if (!string.IsNullOrEmpty(screenshots))
                await page.ScreenshotAsync(new() { Path = Path.Combine(screenshots, "transfer-0c-confirm-with-passkey.png"), FullPage = true });

            // A password manager's extension offers the passkey in a box of its own in the page, outside every
            // dialog. While the browser waits for the passkey that box must take a click, with two dialogs open.
            // Here the request for the passkey waits until the test lets it through.
            await page.EvaluateAsync(
                """
                () => {
                    const ask = navigator.credentials.get.bind(navigator.credentials);
                    navigator.credentials.get = async options => {
                        await new Promise(through => { window.letThePasskeyThrough = through; });
                        return ask(options);
                    };
                    const box = document.createElement('button');
                    box.id = 'passkey-box';
                    box.textContent = 'Use this passkey';
                    box.style.position = 'fixed';
                    box.style.top = '8px';
                    box.style.right = '8px';
                    box.style.zIndex = '2147483647';
                    box.onclick = () => { window.passkeyBoxClicked = true; };
                    document.body.appendChild(box);
                }
                """);
            const string modalDialogs = "() => [...document.querySelectorAll('fluent-dialog')].filter(d => d.shadowRoot.querySelector('dialog').matches(':modal')).length";
            (await page.EvaluateAsync<int>(modalDialogs)).ShouldBe(2);
            await go.ClickAsync();
            await page.Locator("#confirm-its-you-shade").WaitForAsync(new() { State = WaitForSelectorState.Attached });
            await page.Locator("#passkey-box").ClickAsync(new() { Timeout = 10_000 });
            (await page.EvaluateAsync<bool>("() => window.passkeyBoxClicked === true")).ShouldBeTrue();
            // Both dialogs are still there to see, and the page behind them is still out of reach.
            (await page.EvaluateAsync<int>(modalDialogs)).ShouldBe(0);
            await Microsoft.Playwright.Assertions.Expect(confirm.GetByText("Confirm it's you")).ToBeVisibleAsync();
            await Microsoft.Playwright.Assertions.Expect(exportDialog.GetByText("Include private keys (2)")).ToBeVisibleAsync();
            (await page.EvaluateAsync<string>("() => document.elementFromPoint(20, 500).id")).ShouldBe("confirm-its-you-shade");
            if (!string.IsNullOrEmpty(screenshots))
                await page.ScreenshotAsync(new() { Path = Path.Combine(screenshots, "transfer-0d-passkey-asked.png"), FullPage = true });

            await page.EvaluateAsync("() => window.letThePasskeyThrough()");
            await page.WaitForFunctionAsync("() => !document.getElementById('dialog-confirm-its-you').shadowRoot.querySelector('dialog').open");

            // The dialog underneath is modal again, and the shade is gone.
            (await page.EvaluateAsync<int>(modalDialogs)).ShouldBe(1);
            (await page.Locator("#confirm-its-you-shade").CountAsync()).ShouldBe(0);
            page.Url.ShouldBe(urlBefore);
            await exportDialog.GetByText("Password for the keys in this file").WaitForAsync();
        }
        catch (Exception)
        {
            if (!string.IsNullOrEmpty(screenshots))
                await page.ScreenshotAsync(new() { Path = Path.Combine(screenshots, "transfer-failure-passkey.png"), FullPage = true });
            throw;
        }
    }

    private static async Task<bool> IsDisabledAsync(ILocator button) =>
        await button.EvaluateAsync<bool>("e => e.hasAttribute('disabled') || e.disabled === true");

    private const string PublishedFiles_CheckFileName = Sigyll.Common.Services.Publishing.PublishedFiles.CheckFileName;

    /// <summary>"Transfer Source" with a root that issued one revoked leaf and a CRL, keys held; and an empty "Transfer Target".</summary>
    private static async Task<(int SourceId, int RootId, int TargetId)> SeedAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();

        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Transfer Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var rootCert = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
        using var leafKey = RSA.Create(2048);
        using var leafPublic = new CertificateRequest("CN=Transfer Leaf", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Create(
            rootCert.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), RandomNumberGenerator.GetBytes(12));
        using var leafCert = leafPublic.CopyWithPrivateKey(leafKey);

        var source = new TrustDomain { Name = "Transfer Source" };
        var target = new TrustDomain
        {
            Name = "Transfer Target",
            BaseUrls = [new TrustDomainBaseUrl { Url = "http://crl.transfer.test", SortOrder = 0 }]
        };
        var root = new CaCertificate
        {
            TrustDomain = source,
            Name = "Transfer Root",
            AutoRenew = false,
            Subject = rootCert.Subject,
            X509CertificatePem = rootCert.ExportCertificatePem(),
            EncryptedPfxBytes = Pkcs12Writer.Write(rootCert, StoredPassword),
            PfxPassword = StoredPassword,
            Thumbprint = rootCert.Thumbprint,
            SerialNumber = rootCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = rootCert.NotBefore.ToUniversalTime(),
            NotAfter = rootCert.NotAfter.ToUniversalTime()
        };
        db.TrustDomains.Add(target);
        db.IssuedCertificates.Add(new IssuedCertificate
        {
            IssuingCaCertificate = root,
            Name = "Transfer Leaf",
            Subject = leafCert.Subject,
            X509CertificatePem = leafCert.ExportCertificatePem(),
            EncryptedPfxBytes = Pkcs12Writer.Write(leafCert, StoredPassword),
            PfxPassword = StoredPassword,
            Thumbprint = leafCert.Thumbprint,
            SerialNumber = leafCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = leafCert.NotBefore.ToUniversalTime(),
            NotAfter = leafCert.NotAfter.ToUniversalTime(),
            IsRevoked = true,
            RevokedAt = DateTime.UtcNow.AddHours(-2),
            RevocationReason = 4,
            AutoRenew = false
        });
        db.Crls.Add(new Crl
        {
            CaCertificate = root,
            CrlNumber = 23,
            ThisUpdate = DateTime.UtcNow.AddHours(-1),
            NextUpdate = DateTime.UtcNow.AddDays(7),
            SignatureAlgorithm = "SHA256withRSA",
            RawBytes = [4, 5, 6],
            SignatureValid = true
        });
        await db.SaveChangesAsync();
        return (source.Id, root.Id, target.Id);
    }

    private static async Task RemoveTrustDomainAsync(IServiceProvider services, int trustDomainId)
    {
        await using var scope = services.CreateAsyncScope();
        await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        db.Crls.RemoveRange(await db.Crls.Where(c => c.CaCertificate.TrustDomainId == trustDomainId).ToListAsync());
        db.IssuedCertificates.RemoveRange(await db.IssuedCertificates.Where(c => c.IssuingCaCertificate.TrustDomainId == trustDomainId).ToListAsync());
        await db.SaveChangesAsync();
        db.CaCertificates.RemoveRange(await db.CaCertificates.Where(c => c.TrustDomainId == trustDomainId).ToListAsync());
        db.TrustDomains.Remove(await db.TrustDomains.SingleAsync(t => t.Id == trustDomainId));
        await db.SaveChangesAsync();
    }

    private static async Task<TResult> RunAsOperatorAsync<TService, TResult>(IServiceProvider services, Func<TService, Task<TResult>> action)
        where TService : notnull
    {
        await using var scope = services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<OperatorContext>()
            .RunAs(OperatorIdentity.System("transfer-ui-test", Enum.GetValues<Permission>()));
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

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
