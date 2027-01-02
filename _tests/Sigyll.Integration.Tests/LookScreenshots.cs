#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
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
using Sigyll.Common.Services.Publishing;
using Sigyll.Data;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>Skipped unless <c>SIGYLL_LOOK_SHOTS</c> names a folder to write the pictures into.</summary>
public sealed class LookFactAttribute : FactAttribute
{
    public LookFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SIGYLL_LOOK_SHOTS")))
            Skip = "Takes pictures of every page; set SIGYLL_LOOK_SHOTS to a folder (needs Docker and Playwright Chromium).";
    }
}

/// <summary>
/// Takes a picture of every page of the admin site, at a desktop and a phone width, in the light and the dark
/// theme, so a change to how Sigyll looks can be seen before it ships. It asserts little: the pictures are the
/// result. Runs its own Sigyll over its own PostgreSQL in Docker with made-up certificates, like the browser tests.
/// </summary>
[Collection(UiTestCollection.Name)]
public class LookScreenshots
{
    private const string AdminEmail = "look-admin@sigyll.test";
    private const string Password = "Look-horse-battery-staple-1";
    private const string StoredPassword = "look-key-pw";

    private static readonly (string Name, string Path)[] Pages =
    [
        ("dashboard", "/"),
        ("trust-domains", "/trust-domains"),
        ("trust-domain", "/trust-domains/{id}"),
        ("certificates", "/certificates"),
        ("certificate-profiles", "/certificate-profiles"),
        ("recipes", "/recipes"),
        ("profile-check", "/profile-check"),
        ("san-lists", "/san-lists"),
        ("dids", "/dids"),
        ("jobs", "/jobs"),
        ("audit", "/audit"),
        ("import", "/import"),
        ("csr", "/csr"),
        ("external-requests", "/external-requests"),
        ("operators", "/admin/operators"),
        ("settings", "/admin/settings"),
        ("portal-keys", "/admin/portal-keys"),
        ("safe-downloads", "/admin/safe-downloads"),
        ("account", "/Account/Manage"),
        ("allow-app", "/connect/authorize?client_id=sigyll-status-app&response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A53124%2Fcallback&scope=status.read%20offline_access&code_challenge=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU&code_challenge_method=S256&state=look"),
    ];

    // A page, and the button on it that opens the dialog to picture.
    private static readonly (string Name, string Path, string Button)[] Dialogs =
    [
        ("dialog-new-root-ca", "/trust-domains/{id}", "New Root CA"),
        ("dialog-add-trust-domain", "/trust-domains/{id}", "Add Trust Domain"),
        ("dialog-edit-trust-domain", "/trust-domains/{id}", "Edit"),
        ("dialog-add-profile", "/certificate-profiles", "Add Profile"),
        ("dialog-new-recipe", "/recipes", "New recipe"),
        ("dialog-edit-recipe", "/recipes", "Edit"),
        ("dialog-new-operator", "/admin/operators", "New Operator"),
        ("dialog-new-san-list", "/san-lists", "New SAN List"),
    ];

    // Sizes of the open dialog: its panel, and inside it the header, the part that scrolls and the buttons.
    private const string OpenDialogSizes = """
        () => {
            const dialog = [...document.querySelectorAll('fluent-dialog')].find(d => d.shadowRoot?.querySelector('dialog')?.open);
            if (!dialog) return null;
            const panel = dialog.shadowRoot.querySelector('dialog');
            const body = dialog.querySelector('fluent-dialog-body');
            const part = name => body.shadowRoot.querySelector('.' + name);
            const box = panel.getBoundingClientRect();
            return JSON.stringify({
                width: box.width,
                sideways: panel.scrollWidth - panel.clientWidth,
                down: panel.scrollHeight - panel.clientHeight,
                headerAbove: box.top - part('title').getBoundingClientRect().top,
                buttonsBelow: part('actions').getBoundingClientRect().bottom - box.bottom,
                belowScreen: box.bottom - innerHeight,
            });
        }
        """;

    private sealed record DialogSizes(double Width, double Sideways, double Down, double HeaderAbove, double ButtonsBelow, double BelowScreen);

    private static async Task<DialogSizes?> DialogSizesAsync(IPage page) =>
        await page.EvaluateAsync<string?>(OpenDialogSizes) is { } json
            ? System.Text.Json.JsonSerializer.Deserialize<DialogSizes>(json, System.Text.Json.JsonSerializerOptions.Web)
            : null;

    private static async Task<double> DialogWidthAsync(IPage page) =>
        (await DialogSizesAsync(page))!.Width;

    /// <summary>
    /// The open dialog's panel has nothing to scroll to, sideways or down: what is too tall for it scrolls
    /// between the header and the buttons, which both stay inside the panel, and the panel is on the screen.
    /// </summary>
    private static async Task DialogFitsAsync(IPage page, string picture)
    {
        var sizes = await DialogSizesAsync(page);
        sizes.ShouldNotBeNull($"{picture}: no dialog is open");
        sizes.Sideways.ShouldBeLessThanOrEqualTo(0, $"{picture}: the panel scrolls sideways");
        sizes.Down.ShouldBeLessThanOrEqualTo(1, $"{picture}: the panel itself scrolls down");
        sizes.HeaderAbove.ShouldBeLessThanOrEqualTo(1, $"{picture}: the header is above the panel");
        sizes.ButtonsBelow.ShouldBeLessThanOrEqualTo(1, $"{picture}: the buttons are below the panel");
        sizes.BelowScreen.ShouldBeLessThanOrEqualTo(1, $"{picture}: the panel runs off the screen");
    }

    // A row of the Trust Domains tree to select, for a picture of its details on a tall screen.
    private static readonly (string Name, string Row)[] Details =
    [
        ("detail-root-ca", "Lakeside Health Root CA"),
        ("detail-issuing-ca", "Lakeside Health Issuing CA 1"),
        ("detail-certificate", "fhir.lakeside.test"),
        ("detail-revoked", "retired-gateway.lakeside.test"),
        ("detail-crl", "CRL #97"),
    ];

    // A row of the Trust Domains tree to select, and the button in its details that opens the dialog to picture.
    private static readonly (string Name, string Row, string Button)[] RowDialogs =
    [
        ("dialog-issue-certificate", "Lakeside Health Issuing CA 1", "Issue Certificate"),
        ("dialog-revoke", "fhir.lakeside.test", "Revoke"),
        ("dialog-move", "fhir.lakeside.test", "Move"),
        ("dialog-delete", "fhir.lakeside.test", "Delete"),
        ("dialog-rekey", "Lakeside Health Issuing CA 1", "Re-key"),
        ("dialog-p12", "Lakeside Health Issuing CA 1", ".p12"),
    ];

    // A CA is a row of the tree. A certificate or CRL is in the details of the CA that issued it.
    private const string IssuingCa = "Lakeside Health Issuing CA 1";

    private static async Task OpenRowAsync(IPage page, string row)
    {
        var inTree = page.Locator("fluent-tree-item").GetByText(row);
        if (await inTree.CountAsync() > 0)
        {
            await inTree.Last.ClickAsync(new() { Force = true });
            return;
        }
        await page.Locator("fluent-tree-item").GetByText(IssuingCa).Last.ClickAsync(new() { Force = true });
        var held = page.Locator(".sg-issued .sg-row-open, .sg-issued .sg-crl", new() { HasText = row });
        await held.First.WaitForAsync();
        await held.First.ClickAsync();
    }

    [LookFact]
    public async Task EveryPage_AtDesktopAndPhoneWidths_InBothThemes()
    {
        var folder = Environment.GetEnvironmentVariable("SIGYLL_LOOK_SHOTS")!;
        Directory.CreateDirectory(folder);
        // SIGYLL_LOOK_ONLY=dark-dialog,phone-light-jobs takes only the pictures whose names hold one of those.
        var only = (Environment.GetEnvironmentVariable("SIGYLL_LOOK_ONLY") ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        bool Wanted(string picture) => only.Length == 0 || only.Any(picture.Contains);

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
        Environment.SetEnvironmentVariable("Instance__Label", "Look test");

        await using var host = new WebApplicationFactory<Program>();
        await using var factory = host.WithWebHostBuilder(builder => builder.UseStaticWebAssets());
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();
        var totpKey = await CreateAdminAsync(factory.Services);
        var trustDomainId = await SeedAsync(factory.Services);
        await SeedPortalKeysAsync(factory.Services);

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });

        var signedIn = false;
        string? session = null;
        foreach (var (shape, width, height) in new[] { ("desktop", 1440, 900), ("phone", 390, 844) })
        {
            foreach (var theme in new[] { "light", "dark" })
            {
                var context = await browser.NewContextAsync(new BrowserNewContextOptions
                {
                    BaseURL = $"https://localhost:{port}",
                    IgnoreHTTPSErrors = true,
                    ViewportSize = new ViewportSize { Width = width, Height = height },
                    ColorScheme = theme == "dark" ? ColorScheme.Dark : ColorScheme.Light,
                    StorageState = session,
                });
                var page = await context.NewPageAsync();
                page.SetDefaultTimeout(60_000);

                if (!signedIn)
                {
                    await page.GotoAsync("/Account/Login");
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-sign-in.png"), FullPage = true });
                    await page.Locator("input[name='Input.Email']").FillAsync(AdminEmail);
                    await page.Locator("input[name='Input.Password']").FillAsync(Password);
                    await page.Locator("input[name='Input.Password']").PressAsync("Enter");
                    await page.Locator("input[name='Input.TwoFactorCode']").WaitForAsync();
                    await page.Locator("input[name='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
                    await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
                    await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));
                    session = await context.StorageStateAsync();
                    signedIn = true;
                }

                foreach (var (name, path) in Pages)
                {
                    if (!Wanted($"{shape}-{theme}-{name}")) continue;
                    await page.GotoAsync(path.Replace("{id}", trustDomainId.ToString()));
                    // The saved theme wins over the system one; set it, then load the page again in it.
                    await page.EvaluateAsync("mode => localStorage.setItem('fluentui-blazor:theme-settings', JSON.stringify({ mode }))", theme);
                    await page.ReloadAsync();
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}.png") });
                    if (name == "certificate-profiles" && shape == "desktop")
                    {
                        // In a narrower window the whole table is on the page, the last button of a row included.
                        await page.SetViewportSizeAsync(1280, 900);
                        await page.ReloadAsync();
                        try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                        catch (TimeoutException) { }
                        await page.WaitForTimeoutAsync(2500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-narrower.png") });
                        (await page.EvaluateAsync<bool>("() => document.documentElement.scrollWidth <= window.innerWidth"))
                            .ShouldBeTrue($"{shape}-{theme}-{name}: the page scrolls sideways at 1280");
                        var last = await page.Locator(".profile-delete").First.BoundingBoxAsync();
                        last.ShouldNotBeNull();
                        (last.X + last.Width).ShouldBeLessThanOrEqualTo(1280, $"{shape}-{theme}-{name}: Delete is cut off at 1280");
                        var card = await page.Locator(".fluent-card:has(.fluent-data-grid)").First.BoundingBoxAsync();
                        card.ShouldNotBeNull();
                        (last.X + last.Width).ShouldBeLessThanOrEqualTo(card.X + card.Width, $"{shape}-{theme}-{name}: Delete is outside its card at 1280");
                        await page.SetViewportSizeAsync(width, height);
                    }
                    if (name == "certificates")
                    {
                        async Task NothingSidewaysAsync(string at) =>
                            (await page.EvaluateAsync<bool>("() => document.documentElement.scrollWidth <= window.innerWidth"
                                + " && [...document.querySelectorAll('.sg-find-scroll, .sg-find-table td')].every(e => e.scrollWidth <= e.clientWidth + 1)"))
                                .ShouldBeTrue($"{shape}-{theme}-{name}: something is wider than its place {at}");
                        await NothingSidewaysAsync($"at {width}");
                        (await page.EvaluateAsync<bool>("() => [...document.querySelectorAll('.sg-find-table td')].every(e => e.getClientRects().length > 0)"))
                            .ShouldBeTrue($"{shape}-{theme}-{name}: a part of a certificate's row is hidden");
                        if (shape == "phone")
                        {
                            // The certificates are below the choices.
                            await page.EvaluateAsync("() => document.getElementById('certificate-search-count').scrollIntoView({ block: 'start' })");
                            await page.WaitForTimeoutAsync(300);
                            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-rows.png") });
                        }
                        else
                        {
                            // A narrow window beside the menu: each certificate is a block, as on a phone.
                            await page.SetViewportSizeAsync(800, height);
                            await page.WaitForTimeoutAsync(800);
                            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-narrower.png") });
                            await NothingSidewaysAsync("at 800");
                            // The narrowest window that still shows the six columns.
                            await page.SetViewportSizeAsync(1210, height);
                            await page.WaitForTimeoutAsync(800);
                            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-columns.png") });
                            await NothingSidewaysAsync("at 1210");
                            await page.SetViewportSizeAsync(width, height);
                        }
                        await page.GotoAsync("/certificates?person=user-dana&status=revoked");
                        await page.Locator("#certificate-search-none").WaitForAsync();
                        await page.WaitForTimeoutAsync(1500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-none.png") });
                    }
                    if (name == "allow-app" && shape == "desktop" && theme == "light")
                    {
                        // The browser follows the answer to the app's own address: the page's policy lets it.
                        using var receiver = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 53124);
                        receiver.Start();
                        var arrived = receiver.AcceptTcpClientAsync();
                        await page.GetByRole(AriaRole.Button, new() { Name = "Allow", Exact = true }).ClickAsync(new() { NoWaitAfter = true });
                        using var app = await arrived.WaitAsync(TimeSpan.FromSeconds(15));
                        using var reader = new StreamReader(app.GetStream());
                        (await reader.ReadLineAsync()).ShouldNotBeNull().ShouldStartWith("GET /callback?code=");
                        continue;
                    }
                    if (name == "profile-check")
                    {
                        // Below the profile check: certificates that name other addresses than their CA writes.
                        await page.Locator("#address-mismatches").First.WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('address-check-summary').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-addresses.png") });
                    }
                    if (name == "safe-downloads")
                    {
                        // Further down: the listed URL, and what trying an address says.
                        await page.Locator("#safe-download-try input").FillAsync("http://crl.lakeside.test/crls/Lakeside Health Root CA.crl");
                        await page.Locator("#safe-download-try-button").ClickAsync(new() { Force = true });
                        await page.Locator("#safe-download-try-answer").WaitForAsync();
                        await page.Locator("#safe-download-try-answer").ScrollIntoViewIfNeededAsync();
                        await page.WaitForTimeoutAsync(400);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-try.png") });
                    }
                    if (name == "portal-keys")
                    {
                        // The list of keys is below the form.
                        await page.Locator(".pk-key").Last.ScrollIntoViewIfNeededAsync();
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-list.png") });
                    }
                }

                foreach (var (name, path, button) in Dialogs)
                {
                    if (!Wanted($"{shape}-{theme}-{name}")) continue;
                    await page.GotoAsync(path.Replace("{id}", trustDomainId.ToString()));
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    await page.Locator("fluent-button", new() { HasText = button }).First.ClickAsync();
                    await page.WaitForTimeoutAsync(1500);
                    if (name == "dialog-new-san-list")
                    {
                        // One name's row: the kind of name stands beside the box for the name and covers none of it.
                        await page.Locator("fluent-dialog fluent-button", new() { HasText = "Add SAN" }).First.ClickAsync();
                        await page.WaitForTimeoutAsync(800);
                        var box = await page.Locator("fluent-dialog fluent-text-input").Last.BoundingBoxAsync();
                        box.ShouldNotBeNull();
                        (await page.EvaluateAsync<bool>(
                            "([x, y]) => !!document.elementFromPoint(x, y)?.closest('fluent-text-input')",
                            new[] { box.X + 6, box.Y + box.Height / 2 }))
                            .ShouldBeTrue($"{shape}-{theme}-{name}: the kind of name covers the start of the name");
                    }
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}.png") });
                    await DialogFitsAsync(page, $"{shape}-{theme}-{name}");
                    if (name == "dialog-edit-recipe" && shape == "desktop")
                    {
                        // Dragged wider by its handle, it is wider and still has nothing to scroll sideways to.
                        var before = await DialogWidthAsync(page);
                        var handle = await page.Locator("fluent-dialog .sigil-resize-handle").Last.BoundingBoxAsync();
                        handle.ShouldNotBeNull();
                        await page.Mouse.MoveAsync(handle.X + handle.Width / 2, handle.Y + handle.Height / 2);
                        await page.Mouse.DownAsync();
                        await page.Mouse.MoveAsync(handle.X + handle.Width / 2 + 120, handle.Y + handle.Height / 2, new() { Steps = 6 });
                        await page.Mouse.UpAsync();
                        (await DialogWidthAsync(page)).ShouldBeGreaterThan(before + 200);
                        await DialogFitsAsync(page, $"{shape}-{theme}-{name}, dragged wider");
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-wider.png") });
                    }
                    if (name == "dialog-add-profile")
                    {
                        // Further down: the keys the profile allows. The default is in its row, ticked and fixed.
                        (await page.Locator("#allow-key-RSA-2048").First.GetAttributeAsync("disabled")).ShouldNotBeNull();
                        (await page.Locator("#profile-other-keys").InnerTextAsync()).ShouldContain("RSA-2048 (default)");
                        foreach (var key in new[] { "ECDSA-P256", "ML-DSA-65" })
                            await page.Locator($"#allow-key-{key}").First.ClickAsync(new() { Force = true });
                        await page.EvaluateAsync("() => document.getElementById('profile-other-keys')?.scrollIntoView({ block: 'center' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-keys.png") });
                        // Further down: the note that says where the addresses come from.
                        await page.EvaluateAsync("() => document.getElementById('profile-address-note')?.scrollIntoView({ block: 'center' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-addresses.png") });
                    }
                    if (name == "dialog-edit-trust-domain")
                    {
                        // Further down the same dialog: the certificate profiles the trust domain offers.
                        await page.Locator("#trust-domain-profiles .offered-profile-group").First.WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('trust-domain-profiles').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-profiles.png") });
                        // Below those: the frameworks it adopted. The seeded trust domain follows TEFCA, with a query parameter named.
                        await page.Locator("#trust-domain-frameworks .adopted-framework").First.WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('trust-domain-frameworks').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-frameworks.png") });
                        // Asked to stop using it: the question comes up in the block, and nothing changes until Save.
                        await page.Locator("#trust-domain-frameworks fluent-button", new() { HasText = "Stop using" }).First.ClickAsync();
                        await page.Locator("#framework-stop-confirm").WaitForAsync();
                        await page.WaitForTimeoutAsync(300);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-frameworks-stop.png") });
                        // Stopped: the short empty state, and the control to add a framework.
                        await page.Locator("#framework-stop-yes").ClickAsync();
                        await page.Locator("#no-frameworks").WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('trust-domain-frameworks').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(300);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-frameworks-none.png") });
                        // And below those: the recipes it offers. The seeded one is ticked.
                        await page.Locator("#trust-domain-recipes").WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('trust-domain-recipes').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-recipes.png") });
                    }
                }

                if (Wanted($"{shape}-{theme}-profiles-filter"))
                {
                    // A link that carries a filter opens the list already narrowed, and says how many are left.
                    await page.GotoAsync("/certificate-profiles?q=udap&type=Client");
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    var count = page.Locator(".sg-list-filter-count");
                    await count.Filter(new() { HasTextRegex = new System.Text.RegularExpressions.Regex(@"^\s*\d+ of \d+ profiles\s*$") }).WaitForAsync(new() { Timeout = 15_000 });
                    await Assertions.Expect(page.Locator(".sg-list-filter-search input")).ToHaveValueAsync("udap", new() { Timeout = 15_000 });
                    await page.GetByText("UDAP Client", new() { Exact = true }).First.WaitForAsync(new() { Timeout = 15_000 });
                    (await page.GetByText("SSL Server", new() { Exact = true }).CountAsync()).ShouldBe(0);
                    await page.WaitForTimeoutAsync(500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-profiles-filter.png") });

                    // Typing narrows the list and the address follows, so a refresh shows the same rows.
                    var search = page.Locator(".sg-list-filter-search input");
                    await search.FillAsync("no such profile");
                    await page.Locator(".sg-list-filter-none").WaitForAsync(new() { Timeout = 15_000 });
                    await page.WaitForURLAsync(url => url.Contains("q=no") && url.Contains("type=Client"), new() { Timeout = 15_000 });
                    await page.WaitForTimeoutAsync(300);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-profiles-filter-none.png") });

                    // "Show all" puts every row back and takes the filter out of the address.
                    await page.Locator(".sg-list-filter-none fluent-button").ClickAsync(new() { Force = true });
                    await count.Filter(new() { HasTextRegex = new System.Text.RegularExpressions.Regex(@"^\s*\d+ profiles\s*$") }).WaitForAsync(new() { Timeout = 15_000 });
                    await page.WaitForURLAsync(url => !url.Contains("q=") && !url.Contains("type="), new() { Timeout = 15_000 });
                }

                if (Wanted($"{shape}-{theme}-dialog-merge-profile"))
                {
                    // Merging the post-quantum UDAP client preset into the general one: what would move, and the choices.
                    await page.GotoAsync("/certificate-profiles");
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    var mergeRow = page.Locator("tr", new() { Has = page.GetByText("UDAP Client (ML-DSA-87)", new() { Exact = true }) }).First;
                    // Delete says what goes with it, and offers the move to another profile.
                    await mergeRow.Locator(".profile-delete").ClickAsync(new() { Force = true });
                    await page.Locator("#delete-confirm").WaitForAsync();
                    await page.WaitForTimeoutAsync(500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-dialog-delete-profile.png") });
                    await page.Locator("#delete-move").ClickAsync(new() { Force = true });
                    await page.Locator("#merge-into").WaitForAsync();
                    await page.Locator("#merge-into").ClickAsync(new() { Force = true });
                    await page.WaitForTimeoutAsync(500);
                    await page.Locator("#profile-merge fluent-option").Filter(new() { HasTextRegex = new System.Text.RegularExpressions.Regex("^\\s*UDAP Client\\s*$") }).First.ClickAsync(new() { Force = true });
                    await page.Locator("#merge-counts").WaitForAsync(new() { Timeout = 15_000 });
                    await page.WaitForTimeoutAsync(500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-dialog-merge-profile.png") });
                    // Into a profile that makes other certificates: refused, with what differs.
                    await page.Locator("#merge-into").ClickAsync(new() { Force = true });
                    await page.WaitForTimeoutAsync(500);
                    await page.Locator("#profile-merge fluent-option").Filter(new() { HasTextRegex = new System.Text.RegularExpressions.Regex("^\\s*mTLS Client\\s*$") }).First.ClickAsync(new() { Force = true });
                    await page.Locator("#merge-differences").WaitForAsync(new() { Timeout = 15_000 });
                    await page.WaitForTimeoutAsync(500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-dialog-merge-profile-refused.png") });
                }

                foreach (var (name, row) in Details)
                {
                    if (!Wanted($"{shape}-{theme}-{name}")) continue;
                    await page.SetViewportSizeAsync(width, 2400);
                    await page.GotoAsync($"/trust-domains/{trustDomainId}");
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    await OpenRowAsync(page, row);
                    await page.WaitForTimeoutAsync(2000);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}.png") });
                    await page.SetViewportSizeAsync(width, height);
                    if (name == "detail-issuing-ca")
                    {
                        // The CA's published addresses, as shown and as an Admin edits them.
                        await page.Locator("#ca-addresses-edit").WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('ca-published-addresses').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-ca-addresses.png") });
                        // What a download of each address finds. The CRL folder is listed as safe and nothing answers
                        // there in a test; the rest is not listed.
                        await page.Locator("#ca-addresses-check").ClickAsync(new() { Force = true });
                        await page.Locator(".sg-address-check").First.WaitForAsync(new() { Timeout = 90_000 });
                        await page.EvaluateAsync("() => document.getElementById('ca-published-addresses').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-ca-addresses-check.png") });
                        await page.Locator("#ca-addresses-edit").ClickAsync(new() { Force = true });
                        await page.Locator("#ca-addresses-save").WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('ca-published-addresses').scrollIntoView({ block: 'start' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-ca-addresses-edit.png") });
                        // The hash the CA signs with, as shown and as an Admin changes it.
                        await page.Locator("#ca-signature-hash-edit").WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('ca-signature-hash').scrollIntoView({ block: 'center' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-ca-signature-hash.png") });
                        await page.Locator("#ca-signature-hash-edit").ClickAsync(new() { Force = true });
                        await page.Locator("#ca-signature-hash-save").WaitForAsync();
                        await page.EvaluateAsync("() => document.getElementById('ca-signature-hash').scrollIntoView({ block: 'center' })");
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-ca-signature-hash-edit.png") });
                    }
                }

                foreach (var (name, row, button) in RowDialogs)
                {
                    if (!Wanted($"{shape}-{theme}-{name}")) continue;
                    await page.GotoAsync($"/trust-domains/{trustDomainId}");
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    await OpenRowAsync(page, row);
                    await page.WaitForTimeoutAsync(1500);
                    var inRow = page.Locator(".sg-toolbar fluent-button", new() { HasText = button });
                    if (await inRow.CountAsync() > 0)
                        await inRow.First.ClickAsync(new() { Force = true });
                    else
                    {
                        // Not in the row: it is behind the "More" button. Take a picture of the open menu once.
                        await page.Locator(".sg-toolbar fluent-button.sg-more").First.ClickAsync(new() { Force = true });
                        await page.WaitForTimeoutAsync(600);
                        var menuPicture = Path.Combine(folder, $"{shape}-{theme}-more-{row.Replace(' ', '-').ToLowerInvariant()}.png");
                        if (!File.Exists(menuPicture)) await page.ScreenshotAsync(new() { Path = menuPicture });
                        await page.Locator(".sg-more-menu fluent-menu-item", new() { HasText = button }).First.ClickAsync(new() { Force = true });
                    }
                    await page.WaitForTimeoutAsync(1500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}.png") });
                    await DialogFitsAsync(page, $"{shape}-{theme}-{name}");
                    if (name == "dialog-issue-certificate")
                    {
                        // A profile that allows more than one key: which of them to make is a choice of its own.
                        await page.Locator("fluent-dialog fluent-dropdown:visible").First.ClickAsync(new() { Force = true });
                        await page.WaitForTimeoutAsync(500);
                        await page.Locator("fluent-dialog fluent-option:visible").Filter(new() { HasTextRegex = new System.Text.RegularExpressions.Regex("^\\s*UDAP Client(?! \\(ML)") }).First.ClickAsync(new() { Force = true });
                        await page.Locator("#issuance-key").WaitForAsync();
                        await page.WaitForTimeoutAsync(500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-key.png") });
                        // Under Extensions: the addresses the certificate will carry, which are the issuing CA's.
                        var extensions = page.Locator("fluent-dialog").GetByText("Extensions", new() { Exact = true }).First;
                        await extensions.ScrollIntoViewIfNeededAsync();
                        await extensions.ClickAsync(new() { Force = true });
                        await page.WaitForTimeoutAsync(800);
                        foreach (var part in new[] { "issue-addresses", "issue-new-ca-addresses" })
                        {
                            if (await page.Locator($"#{part}").CountAsync() == 0) continue;
                            await page.EvaluateAsync("id => document.getElementById(id).scrollIntoView({ block: 'center' })", part);
                            await page.WaitForTimeoutAsync(500);
                            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-{name}-{part}.png") });
                        }
                    }
                }

                if (shape == "phone" && Wanted($"{shape}-{theme}-menu"))
                {
                    // The menu, opened over the dashboard by the header's button.
                    await page.GotoAsync("/");
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    await page.Locator(".app-menu-button").ClickAsync();
                    await page.WaitForTimeoutAsync(800);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-menu.png") });
                }

                if (Wanted($"{shape}-{theme}-system-panel"))
                {
                    // The System panel under the header's button: what Sigyll runs on, and what its outbound TLS offers.
                    await page.GotoAsync("/");
                    try { await page.WaitForFunctionAsync("() => window.Blazor !== undefined", null, new() { Timeout = 15_000 }); }
                    catch (TimeoutException) { }
                    await page.WaitForTimeoutAsync(2500);
                    await page.Locator("#status-button").ClickAsync();
                    await page.Locator("#host-tls").WaitForAsync();
                    (await page.Locator("#host-tls").InnerTextAsync()).Trim().ShouldBe(Sigyll.Contracts.PostQuantumTls.Summary);
                    await page.WaitForTimeoutAsync(500);
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{shape}-{theme}-system-panel.png") });
                }

                await context.CloseAsync();
            }
        }

        if (only.Length == 0)
            Directory.GetFiles(folder, "*.png").Length.ShouldBeGreaterThanOrEqualTo(Pages.Length * 4);
    }

    // A trust domain with a root, an intermediate, a few certificates in different states, and CRLs; and a second
    // trust domain whose root came without its key, so its CRL has to be replaced by hand.
    /// <summary>Keys for the Portal keys page to list: one in use, one about to expire, one revoked.</summary>
    private static async Task SeedPortalKeysAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        var now = DateTime.UtcNow;
        foreach (var (name, expiresInDays, usedMinutesAgo, revoked) in new (string, int, int?, bool)[]
                 {
                     ("Portal at portal.lakeside.example", 340, 2, false),
                     ("Portal at portal.lakeside.example (before)", 12, 90, false),
                     ("Portal at staging.lakeside.example", 200, null, true),
                 })
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            db.RaCallerKeys.Add(new RaCallerKey
            {
                Name = name,
                KeyId = Sigyll.Contracts.RaCallKey.KeyIdOf(key),
                PublicKeyPem = key.ExportSubjectPublicKeyInfoPem(),
                CreatedBy = AdminEmail,
                CreatedAt = now.AddDays(expiresInDays - 365),
                ExpiresAt = now.AddDays(expiresInDays),
                LastUsedAt = usedMinutesAgo is { } minutes ? now.AddMinutes(-minutes) : null,
                RevokedAt = revoked ? now.AddDays(-3) : null,
                RevokedBy = revoked ? AdminEmail : null,
            });
        }
        await db.SaveChangesAsync();
    }

    private static async Task<int> SeedAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        var now = DateTimeOffset.UtcNow;

        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Lakeside Health Root CA, O=Lakeside Health, C=US", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var rootCert = rootRequest.CreateSelfSigned(now.AddDays(-400), now.AddYears(9));

        using var intKey = RSA.Create(2048);
        var intRequest = new CertificateRequest("CN=Lakeside Health Issuing CA 1, O=Lakeside Health, C=US", intKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        // Addresses from before the CAs had their own: rows for the address check.
        intRequest.CertificateExtensions.Add(CertificateExtensionHelpers.MakeCdp("http://crl.lakeside.test/CRL/LakesideRoot.crl"));
        intRequest.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            [], ["http://crl.lakeside.test/certs/roots/LakesideRoot.cer"]));
        using var intPublic = intRequest.Create(rootCert.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1),
            now.AddDays(-300), now.AddYears(4), RandomNumberGenerator.GetBytes(12));
        using var intCert = intPublic.CopyWithPrivateKey(intKey);

        var lakeside = new TrustDomain
        {
            Name = "Lakeside Health",
            BaseUrls = [new TrustDomainBaseUrl { Url = "http://crl.lakeside.test", SortOrder = 0 }],
            // It follows TEFCA, so the editor's Frameworks section has a block with a setting to show.
            Frameworks =
            [
                new TrustDomainFramework
                {
                    FrameworkId = "tefca", Settings = """{"exchangePurposeQueryParameter":"purpose"}""",
                    AdoptedAt = now.UtcDateTime.AddDays(-40), AdoptedBy = "admin@lakeside.test",
                },
            ],
        };
        var root = Ca(lakeside, null, "Lakeside Health Root CA", rootCert, withKey: true);
        var intermediate = Ca(lakeside, root, "Lakeside Health Issuing CA 1", intCert, withKey: true);
        db.CaCertificates.AddRange(root, intermediate);

        (string Name, int Days, bool Revoked)[] leaves =
        [
            ("fhir.lakeside.test", 300, false),
            ("portal.lakeside.test", 21, false),
            ("udap-client.lakeside.test", 180, false),
            ("retired-gateway.lakeside.test", 120, true),
            ("old-interface-engine.lakeside.test", -12, false),
        ];
        foreach (var (name, days, revoked) in leaves)
        {
            using var key = RSA.Create(2048);
            var leafRequest = new CertificateRequest($"CN={name}, O=Lakeside Health, C=US", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (name.StartsWith("fhir"))
            {
                leafRequest.CertificateExtensions.Add(CertificateExtensionHelpers.MakeCdp("http://crl.lakeside.test/CRL/issuing1.crl"));
                var names = new SubjectAlternativeNameBuilder();
                names.AddDnsName(name);
                names.AddUri(new Uri("https://fhir.lakeside.test/r4/tenants/0f8b2c1e-77d5-4a3e-9a46-5d2f6c1b8e90/scheduling-and-referrals"));
                leafRequest.CertificateExtensions.Add(names.Build());
            }
            using var cert = leafRequest
                .Create(intCert.SubjectName, X509SignatureGenerator.CreateForRSA(intKey, RSASignaturePadding.Pkcs1),
                    now.AddDays(Math.Min(days, 0) - 200), now.AddDays(days), RandomNumberGenerator.GetBytes(12));
            var issued = new IssuedCertificate
            {
                IssuingCaCertificate = intermediate,
                Name = name,
                Subject = cert.Subject,
                X509CertificatePem = cert.ExportCertificatePem(),
                Thumbprint = cert.Thumbprint,
                SerialNumber = cert.SerialNumber,
                KeyAlgorithm = "RSA",
                KeySize = 2048,
                NotBefore = cert.NotBefore.ToUniversalTime(),
                NotAfter = cert.NotAfter.ToUniversalTime(),
                IsRevoked = revoked,
                RevokedAt = revoked ? DateTime.UtcNow.AddDays(-3) : null,
                RevocationReason = revoked ? 4 : 0,
            };
            // Who asked: an app with all there is to say, a person, the portal before that was kept (with an app, and
            // with nothing), and an operator.
            (issued.IssuedThroughRa, issued.RaRequesterId, issued.ApiClientId, issued.RaOrganizationId, issued.RaRequestedFor) = name.Split('.')[0] switch
            {
                "fhir" => (true, "user-dana", "api-referrals", "org_lakeside", "Referral desk, tenant 0f8b2c1e, asked by j.rivera@lakeside-orthopedics.example"),
                "portal" => (true, "user-sam", null, "org_lakeside", null),
                "udap-client" => (true, null, "api-referrals", null, null),
                "old-interface-engine" => (true, null, null, null, null),
                _ => (false, null, null, null, (string?)null),
            };
            db.IssuedCertificates.Add(issued);
        }
        foreach (var (kind, id, partyName, owner) in new (RaPartyKind, string, string, string?)[]
                 {
                     (RaPartyKind.Person, "user-dana", "dana.whitfield-okonkwo@lakeside-health.example", null),
                     (RaPartyKind.Person, "user-sam", "sam@lakeside.example", null),
                     (RaPartyKind.ApiClient, "api-referrals", "Referrals and Scheduling Gateway", "user-dana"),
                     (RaPartyKind.Organization, "org_lakeside", "Lakeside Health Orthopedics and Sports Medicine", null),
                 })
            db.RaParties.Add(new RaParty { Kind = kind, PartyId = id, Name = partyName, OwnerPartyId = owner, UpdatedAt = DateTime.UtcNow });
        db.Crls.Add(Crl(root, 41, TimeSpan.FromDays(5)));
        db.Crls.Add(Crl(intermediate, 97, TimeSpan.FromHours(40)));

        using var partnerKey = RSA.Create(2048);
        var partnerRequest = new CertificateRequest("CN=Northfield Partner Root, O=Northfield Exchange, C=US", partnerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        partnerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var partnerCert = partnerRequest.CreateSelfSigned(now.AddDays(-700), now.AddYears(6));
        var partners = new TrustDomain { Name = "Partner anchors" };
        var partnerRoot = Ca(partners, null, "Northfield Partner Root", partnerCert, withKey: false);
        db.CaCertificates.Add(partnerRoot);
        db.Crls.Add(Crl(partnerRoot, 12, TimeSpan.FromDays(3)));

        await db.SaveChangesAsync();

        // A recipe over one of the profiles Sigyll starts with, offered in the first trust domain.
        var clientProfile = await db.CertificateProfiles.OrderBy(p => p.Id)
            .FirstAsync(p => p.CertificateType == CertificateType.EndEntityClient);
        // Two certificates on record as issued from that profile, which they do not match: rows for the profile check.
        foreach (var leaf in db.IssuedCertificates.Local.Where(c => c.Name.StartsWith("udap-client") || c.Name.StartsWith("retired-gateway")))
            leaf.ProfileId = clientProfile.Id;
        db.CertificateRecipes.Add(new CertificateRecipe
        {
            Name = "Client test set",
            Description = "Client certificates for trying an app against a server: two that should work, and some a server should refuse.",
            Entries =
            [
                new CertificateRecipeEntry { Position = 0, Label = "good-ec", Description = "Should be accepted.", CertificateProfileId = clientProfile.Id, KeyAlgorithm = "ECDSA-P256" },
                new CertificateRecipeEntry { Position = 1, Label = "good-rsa", Description = "Should be accepted.", CertificateProfileId = clientProfile.Id, KeyAlgorithm = "RSA-2048", ValidityDays = 30 },
                new CertificateRecipeEntry { Position = 2, Label = "expired", CertificateProfileId = clientProfile.Id, KeyAlgorithm = "ECDSA-P256", ValidityDays = 30, Fault = "expired" },
                new CertificateRecipeEntry { Position = 3, Label = "revoked", CertificateProfileId = clientProfile.Id, KeyAlgorithm = "ECDSA-P384", Fault = "revoked" },
                new CertificateRecipeEntry { Position = 4, Label = "other-name", Description = "Named for something the app is not.", CertificateProfileId = clientProfile.Id, KeyAlgorithm = "ECDSA-P256", Fault = "wrongName" },
                new CertificateRecipeEntry { Position = 5, Label = "untrusted", Description = "From a CA no one trusts.", CertificateProfileId = clientProfile.Id, KeyAlgorithm = "ECDSA-P256", Fault = "untrusted" },
            ],
            OfferedIn = [new TrustDomainCertificateRecipe { TrustDomainId = lakeside.Id }],
        });
        // One folder of the publishing site is listed as safe to download from; the site as a whole is still offered.
        db.SafeDownloadUrls.Add(new SafeDownloadUrl { Url = "https://crl.lakeside.test/crls/", CreatedBy = "ada@lakeside.test", CreatedAt = DateTime.UtcNow.AddDays(-3) });
        await db.SaveChangesAsync();
        // Sigyll gives CAs their first addresses when it starts; these were added after that.
        await CaAddresses.FillAllAsync(db);
        return lakeside.Id;
    }

    private static CaCertificate Ca(TrustDomain trustDomain, CaCertificate? parent, string name, X509Certificate2 cert, bool withKey) => new()
    {
        TrustDomain = trustDomain,
        Parent = parent,
        Name = name,
        Subject = cert.Subject,
        X509CertificatePem = cert.ExportCertificatePem(),
        EncryptedPfxBytes = withKey ? Pkcs12Writer.Write(cert, StoredPassword) : null,
        PfxPassword = withKey ? StoredPassword : null,
        Thumbprint = cert.Thumbprint,
        SerialNumber = cert.SerialNumber,
        KeyAlgorithm = "RSA",
        KeySize = 2048,
        NotBefore = cert.NotBefore.ToUniversalTime(),
        NotAfter = cert.NotAfter.ToUniversalTime(),
    };

    private static Crl Crl(CaCertificate ca, long number, TimeSpan validFor) => new()
    {
        CaCertificate = ca,
        CrlNumber = number,
        ThisUpdate = DateTime.UtcNow.AddDays(-2),
        NextUpdate = DateTime.UtcNow.Add(validFor),
        SignatureAlgorithm = "SHA256withRSA",
        RawBytes = [4, 5, 6],
        SignatureValid = true,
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
