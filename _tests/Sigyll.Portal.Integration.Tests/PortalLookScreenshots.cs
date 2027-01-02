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
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>Skipped unless <c>SIGYLL_LOOK_SHOTS</c> names a folder to write the pictures into.</summary>
public sealed class PortalLookFactAttribute : FactAttribute
{
    public PortalLookFactAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SIGYLL_LOOK_SHOTS")))
            Skip = "Takes pictures of the portal's pages; set SIGYLL_LOOK_SHOTS to a folder (needs Docker and Playwright Chromium).";
    }
}

/// <summary>
/// Pictures of the portal's pages, at a desktop and a phone width, in the light and the dark theme, for looking at
/// after a change to its styles. Not a check of behaviour: it passes when the pictures were taken.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class PortalLookScreenshots(PortalApp app)
{
    private static readonly (string Name, string Path)[] Anonymous =
    [
        ("landing", "/"),
        ("sign-in", "/Account/Login"),
        ("register", "/Account/Register"),
        ("session-expired-idle", "/Account/SessionExpired?reason=idle&returnUrl=%2Frequests"),
        ("session-expired-limit", "/Account/SessionExpired?reason=limit"),
        ("session-expired-other", "/Account/SessionExpired"),
    ];

    private static readonly (string Name, string Path)[] SignedIn =
    [
        ("home", "/"),
        ("certificates", "/certificates"),
        ("about", "/about"),
        ("new-request", "/requests/new"),
        ("new-request-chosen", "/requests/new?profile=prof_tls-server"),
        ("my-requests", "/requests"),
        ("ra-queue", "/ra/queue"),
        ("organizations", "/ra/organizations"),
        ("exchange-purposes", "/ra/exchange-purposes"),
        ("api-access", "/api-access"),
        ("api-clients", "/ra/api-clients"),
        ("staff", "/ra/staff"),
        ("system-status", "/ra/system-status"),
        ("sign-in-provider", "/ra/sign-in-provider"),
        ("ca-connection", "/ra/ca-connection"),
        ("api-certificates", "/ra/api-certificates"),
        ("all-certificates", "/ra/certificates"),
        ("account", "/Account/Manage"),
    ];

    /// <summary>
    /// Types into a FluentUI text area and makes sure the component took the text. On a slow machine the box
    /// inside can hold the text while the component still reports its old value, and a Save clicked then sends
    /// the old one; typing again once the component has settled gets through.
    /// </summary>
    private static async Task TypeIntoAsync(ILocator textArea, string text)
    {
        var inner = textArea.Locator("textarea");
        for (var attempt = 0; ; attempt++)
        {
            await inner.FillAsync(text);
            await inner.BlurAsync();
            if (await textArea.EvaluateAsync<string>("box => box.value ?? ''") == text) return;
            if (attempt == 9) throw new InvalidOperationException($"The text area never took '{text}'.");
            await inner.FillAsync("");
            await textArea.Page.WaitForTimeoutAsync(300);
        }
    }

    /// <summary>The same for a one-line FluentUI text input.</summary>
    private static async Task TypeIntoInputAsync(ILocator textInput, string text)
    {
        var inner = textInput.Locator("input");
        for (var attempt = 0; ; attempt++)
        {
            await inner.FillAsync(text);
            await inner.BlurAsync();
            if (await textInput.EvaluateAsync<string>("box => box.value ?? ''") == text) return;
            if (attempt == 9) throw new InvalidOperationException($"The input never took '{text}'.");
            await inner.FillAsync("");
            await textInput.Page.WaitForTimeoutAsync(300);
        }
    }

    [PortalLookFact]
    public async Task EveryPage_AtDesktopAndPhoneWidths_InBothThemes()
    {
        var limitRound = 0;
        var folder = Environment.GetEnvironmentVariable("SIGYLL_LOOK_SHOTS")!;
        Directory.CreateDirectory(folder);
        var only = (Environment.GetEnvironmentVariable("SIGYLL_LOOK_ONLY") ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        bool Wanted(string picture) => only.Length == 0 || only.Any(picture.Contains);

        var email = $"look-{Guid.NewGuid():N}@example.test";
        var totpKey = (await app.CreateUserAsync(email, authenticator: true, passkeys: 0, "RA", "PortalAdmin"))!;

        await SeedOwnAsync(email);
        // Someone who has asked for nothing yet: their home says how to start.
        var newcomer = $"new-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(newcomer);
        var clinicId = await SeedOrganizationsAsync(email, newcomer);
        await RegisterAppsAsync(email, clinicId);
        await SeedAllWaysAsync(email, clinicId);
        await MakeSignInKeyAsync(email);
        await MakeCaCallKeyAsync(email);

        var port = FreePort();
        var catalog = CatalogWithARecipe();
        await using var factory = app.Factory.WithWebHostBuilder(builder =>
        {
            builder.UseStaticWebAssets();
            // A CA with a catalog, so the request page has kinds of certificate to offer.
            builder.ConfigureTestServices(Requests.CatalogueCa.Using(catalog));
        });
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });

        string? session = null;
        foreach (var (shape, width, height) in new[] { ("desktop", 1440, 900), ("phone", 390, 844) })
        {
            foreach (var theme in new[] { "light", "dark" })
            {
                async Task<IPage> OpenAsync(string? state)
                {
                    var context = await browser.NewContextAsync(new BrowserNewContextOptions
                    {
                        BaseURL = $"https://localhost:{port}",
                        IgnoreHTTPSErrors = true,
                        ViewportSize = new ViewportSize { Width = width, Height = height },
                        ColorScheme = theme == "dark" ? ColorScheme.Dark : ColorScheme.Light,
                        StorageState = state,
                    });
                    var page = await context.NewPageAsync();
                    page.SetDefaultTimeout(60_000);
                    return page;
                }

                async Task ShootAsync(IPage page, string name, string path)
                {
                    if (!Wanted($"{shape}-{theme}-{name}")) return;
                    await page.GotoAsync(path);
                    // The saved theme wins over the system one; set it, then load the page again in it.
                    await page.EvaluateAsync("mode => localStorage.setItem('fluentui-blazor:theme-settings', JSON.stringify({ mode }))", theme);
                    await page.ReloadAsync();
                    await page.WaitForTimeoutAsync(2500);
                    // A status page still showing its spinner is a failure, not a picture.
                    if (name == "system-status")
                        await page.GetByTestId("status-tls").WaitForAsync();
                    await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-{name}.png") });
                    if (name == "all-certificates")
                    {
                        async Task NothingSidewaysAsync(string at) =>
                            (await page.EvaluateAsync<string[]>(
                                """
                                () => [...document.querySelectorAll('main *')]
                                    .filter(e => !e.closest('thead'))   // kept for a screen reader where each certificate is a block
                                    .filter(e => e.getBoundingClientRect().right > window.innerWidth + 1
                                        || (e.matches('.pc-table td') || e.querySelector(':scope > .pc-table')) && e.scrollWidth > e.clientWidth + 1)
                                    .map(e => `${e.tagName} ${e.textContent.trim().slice(0, 40)}`)
                                """)).ShouldBeEmpty($"{shape}-{theme}-{name}: wider than its place {at}");
                        async Task RowsAsync(string picture)
                        {
                            // The certificates are below the choices.
                            await page.GetByTestId("certificates-count").EvaluateAsync("e => e.scrollIntoView({ block: 'start' })");
                            await page.WaitForTimeoutAsync(300);
                            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-{name}-{picture}.png") });
                        }
                        await NothingSidewaysAsync($"at {width}");
                        await RowsAsync("rows");
                        if (shape == "desktop")
                        {
                            // The narrowest window that still shows the five columns, and one where each certificate is a block.
                            foreach (var (narrower, picture) in new[] { (1110, "columns"), (800, "narrower") })
                            {
                                await page.SetViewportSizeAsync(narrower, height);
                                await page.WaitForTimeoutAsync(800);
                                await NothingSidewaysAsync($"at {narrower}");
                                await RowsAsync(picture);
                            }
                            await page.SetViewportSizeAsync(width, height);
                        }
                    }
                    if (name == "ca-connection")
                    {
                        // The later steps are below the first screen.
                        foreach (var step in new[] { "register", "use" })
                        {
                            await page.Locator($"#{step}").ScrollIntoViewIfNeededAsync();
                            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-{name}-{step}.png") });
                        }
                    }
                }

                var visitor = await OpenAsync(null);
                foreach (var (name, path) in Anonymous)
                    await ShootAsync(visitor, name, path);
                await visitor.Context.CloseAsync();

                if (session is null)
                {
                    var signIn = await OpenAsync(null);
                    await signIn.GotoAsync("/Account/Login");
                    await signIn.Locator("[id='Input.Email']").FillAsync(email);
                    await signIn.Locator("[id='Input.Password']").FillAsync(PortalApp.Password);
                    await signIn.Locator("[id='Input.Password']").PressAsync("Enter");
                    await signIn.Locator("[id='Input.TwoFactorCode']").WaitForAsync();
                    await signIn.Locator("[id='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
                    await signIn.Locator("[id='Input.TwoFactorCode']").PressAsync("Enter");
                    await signIn.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));
                    session = await signIn.Context.StorageStateAsync();
                    await signIn.Context.CloseAsync();
                }

                if (Wanted($"{shape}-{theme}-home-first"))
                {
                    var first = await OpenAsync(null);
                    await first.GotoAsync("/Account/Login");
                    await first.Locator("[id='Input.Email']").FillAsync(newcomer);
                    await first.Locator("[id='Input.Password']").FillAsync(PortalApp.Password);
                    await first.Locator("[id='Input.Password']").PressAsync("Enter");
                    await first.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));
                    await ShootAsync(first, "home-first", "/");
                    await first.Context.CloseAsync();
                }

                var member = await OpenAsync(session);
                foreach (var (name, path) in SignedIn)
                    await ShootAsync(member, name, path);
                if (Wanted($"{shape}-{theme}-exchange-purposes-no-tefca"))
                {
                    // The same page, and the menu, where no trust domain follows TEFCA.
                    void CaChanges(Action<Sigyll.Contracts.CatalogTrustDomain> change)
                    {
                        change(catalog.TrustDomains[0]);
                        using var scope = factory.Services.CreateScope();
                        scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Services.CatalogService>().Invalidate();
                    }
                    CaChanges(Acme.FakePurposeRule.StopUsingTefca);
                    await ShootAsync(member, "exchange-purposes-no-tefca", "/ra/exchange-purposes");
                    CaChanges(trustDomain => Acme.FakePurposeRule.AdoptTefca(trustDomain));
                }
                if (Wanted($"{shape}-{theme}-account-menu"))
                {
                    // The account menu, opened from the header.
                    await member.GotoAsync("/");
                    await member.WaitForTimeoutAsync(2000);
                    await member.GetByTestId("portal-account-menu").ClickAsync();
                    await Assertions.Expect(member.GetByTestId("portal-sign-out")).ToBeVisibleAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-account-menu.png") });
                    // A press outside closes it again.
                    await member.Locator("main").ClickAsync(new() { Position = new Position { X = 5, Y = 5 } });
                    await Assertions.Expect(member.GetByTestId("portal-sign-out")).ToBeHiddenAsync();
                }
                if (shape == "desktop" && theme == "light" && Wanted($"{shape}-{theme}-sign-in-provider"))
                {
                    // While a browser is on the page: its Copy buttons put their value on the clipboard and say so.
                    await member.Context.GrantPermissionsAsync(["clipboard-read", "clipboard-write"]);
                    await member.GotoAsync("/ra/sign-in-provider");
                    var buttons = member.Locator("[data-copy]");
                    await buttons.First.WaitForAsync();
                    (await buttons.CountAsync()).ShouldBeGreaterThanOrEqualTo(8);
                    foreach (var button in new[] { buttons.First, buttons.Last })
                    {
                        await button.ClickAsync();
                        await Assertions.Expect(button).ToContainTextAsync("Copied");
                        (await member.EvaluateAsync<string>("navigator.clipboard.readText()")).ShouldBe(await button.GetAttributeAsync("data-copy"));
                    }
                }
                if (Wanted($"{shape}-{theme}-organization-added"))
                {
                    // Staff add an organization, choose a trust domain for it by the name it has, and add a person.
                    await member.GotoAsync("/ra/organizations");
                    // The page is drawn again when its circuit starts; wait for that before typing.
                    await member.WaitForTimeoutAsync(2000);
                    var name = $"Added {shape} {theme} {Guid.NewGuid():N}";
                    await TypeIntoInputAsync(member.Locator("#organization-name"), name);
                    await member.Locator("#organization-add").ClickAsync();
                    await Assertions.Expect(member.GetByTestId("organization-message")).ToContainTextAsync($"'{name}' is added.");
                    var added = member.Locator($"section[aria-label='{name}']");

                    await added.GetByTestId("organization-trust-domain-choice").SelectOptionAsync(new SelectOptionValue { Label = "Test Trust" });
                    (await added.GetByTestId("organization-trust-domain-choice").InputValueAsync()).ShouldBe(TestTrustId);
                    await added.Locator("fluent-button", new() { HasText = "Authorize" }).ClickAsync();
                    await Assertions.Expect(added.GetByTestId("organization-trust-domain")).ToContainTextAsync("Test Trust");
                    await Assertions.Expect(added.GetByTestId("organization-trust-domains")).ToContainTextAsync("It has every trust domain the CA offers.");

                    // A domain is kept as DNS has it, whatever way it was typed.
                    var domains = added.GetByTestId("organization-domains");
                    await Assertions.Expect(domains).ToContainTextAsync("None listed");
                    await TypeIntoInputAsync(domains.Locator("fluent-text-input"), "*.Clinic.Example.ORG");
                    await domains.Locator("fluent-button", new() { HasText = "Add the domain" }).ClickAsync();
                    await Assertions.Expect(added.GetByTestId("organization-domain")).ToContainTextAsync("clinic.example.org");
                    await TypeIntoInputAsync(domains.Locator("fluent-text-input"), "https://clinic.example.org");
                    await domains.Locator("fluent-button", new() { HasText = "Add the domain" }).ClickAsync();
                    await Assertions.Expect(member.GetByTestId("organization-error")).ToContainTextAsync("is not a domain name");

                    var people = added.GetByTestId("organization-members");
                    await TypeIntoInputAsync(people.Locator("fluent-text-input"), newcomer);
                    await added.Locator("fluent-button", new() { HasText = "Add the person" }).ClickAsync();
                    await Assertions.Expect(added.GetByTestId("organization-member")).ToContainTextAsync(newcomer);
                    // Adding the same person again is refused, and the page says why.
                    await TypeIntoInputAsync(people.Locator("fluent-text-input"), newcomer);
                    await added.Locator("fluent-button", new() { HasText = "Add the person" }).ClickAsync();
                    await Assertions.Expect(member.GetByTestId("organization-error")).ToContainTextAsync("is already in");

                    // Nothing on the page is wider than the screen.
                    (await member.EvaluateAsync<string[]>(
                        """
                        () => [...document.querySelectorAll('main section, main section *')]
                            .filter(e => e.getBoundingClientRect().right > window.innerWidth + 1)
                            .map(e => `${e.tagName} ${e.textContent.trim().slice(0, 40)}`)
                        """)).ShouldBeEmpty();
                    await added.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-organization-added.png") });
                    var seeded = member.Locator("section[aria-label='Example Clinic']").First;
                    await Assertions.Expect(seeded.GetByTestId("organization-trust-domain")).ToHaveCountAsync(2);
                    await Assertions.Expect(seeded.GetByTestId("organization-member")).ToHaveCountAsync(2);
                    await seeded.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-organization-seeded.png") });
                }
                if (Wanted($"{shape}-{theme}-api-client-grants"))
                {
                    // What an app may issue from, by trust domain, with the form that adds a profile to one open.
                    await member.GotoAsync("/ra/api-clients");
                    // Other tests leave apps of their own on the page; this run's is the one named Test tool.
                    var domains = member.Locator("section[aria-label='Test tool']").First.GetByTestId("grant-domain");
                    // The page is drawn once by the server and again when it comes alive, so the count is waited for.
                    await Assertions.Expect(domains).ToHaveCountAsync(2);
                    await member.WaitForTimeoutAsync(1500);
                    await domains.Last.Locator("fluent-button", new() { HasText = "Add a certificate profile" }).ClickAsync();
                    await member.GetByTestId("grant-profile").WaitForAsync();
                    // The trust domain is the one the button sat under, so only the profile is asked for.
                    (await member.GetByTestId("grant-trust-domain").CountAsync()).ShouldBe(0);
                    await domains.First.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-grants.png") });

                    // A profile is chosen by the name it has and given by its id; it is then listed, and no longer
                    // there to choose. Taking it away again is the other half of the page.
                    var testTrust = domains.Filter(new() { HasText = "Test Trust" });
                    var profiles = testTrust.Locator(".grant-profiles li");
                    await Assertions.Expect(profiles).ToHaveCountAsync(2);
                    var profile = member.GetByTestId("grant-profile");
                    (await profile.Locator("option").AllInnerTextsAsync()).ShouldBe(["Choose", "Internal Server", "mTLS Client"]);
                    await profile.SelectOptionAsync(new SelectOptionValue { Label = "Internal Server" });
                    (await profile.InputValueAsync()).ShouldBe("prof_internal-server");
                    await testTrust.Locator("fluent-button", new() { HasTextRegex = new System.Text.RegularExpressions.Regex(@"^\s*Grant\s*$") }).ClickAsync();
                    await Assertions.Expect(profiles).ToHaveCountAsync(3);
                    await Assertions.Expect(member.GetByText("may now issue from 'Internal Server' in 'Test Trust'.")).ToBeVisibleAsync();
                    await Assertions.Expect(profile.Locator("option")).ToHaveCountAsync(2);
                    var added = profiles.Filter(new() { HasText = "Internal Server" });
                    await added.Locator("fluent-button").ClickAsync();
                    await Assertions.Expect(profiles).ToHaveCountAsync(2);
                    await Assertions.Expect(added).ToHaveCountAsync(0);

                    // An app's client ID has a Copy button that puts it on the clipboard and says so.
                    await member.Context.GrantPermissionsAsync(["clipboard-read", "clipboard-write"]);
                    var copy = member.Locator("[data-testid='api-client-row'] [data-copy]").First;
                    await copy.ClickAsync();
                    await Assertions.Expect(copy).ToContainTextAsync("Copied");
                    var copied = await member.EvaluateAsync<string>("navigator.clipboard.readText()");
                    copied.ShouldStartWith("api-");
                    copied.ShouldBe(await copy.GetAttributeAsync("data-copy"));

                    // Staff limit the names the app may ask for: a prefix without its slash is refused beside the
                    // button, and a good one is saved and listed.
                    var rule = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-client-name-rule");
                    await rule.GetByTestId("name-rule-edit").ClickAsync();
                    var prefixes = rule.GetByTestId("name-rule-text").Locator("textarea");
                    // FluentUI sets a new box to its bound value a moment after drawing it, which would wipe text
                    // typed before then: wait until it has.
                    await rule.GetByTestId("name-rule-text").EvaluateAsync(
                        "box => new Promise(done => { const wait = () => box.__fuib && box.__fuib['attr-value'] ? done() : setTimeout(wait, 50); wait(); })");
                    await TypeIntoAsync(rule.GetByTestId("name-rule-text"), "https://app.example.test/client");
                    await rule.GetByTestId("name-rule-save").ClickAsync();
                    try
                    {
                        await Assertions.Expect(rule.GetByTestId("name-rule-error")).ToContainTextAsync("must end with a slash");
                    }
                    catch (PlaywrightException ex)
                    {
                        // Seen once on the build machine and not explained: say what the box held, for the next time.
                        var held = await rule.GetByTestId("name-rule-text").EvaluateAsync<string>(
                            "box => JSON.stringify({ value: box.value, attribute: box.getAttribute('value'), typed: box.shadowRoot.querySelector('textarea').value })");
                        throw new InvalidOperationException($"The name rule box held {held}. {ex.Message}", ex);
                    }
                    await rule.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-name-rule.png") });
                    var prefix = $"https://app.example.test/{shape}-{theme}/";
                    await TypeIntoAsync(rule.GetByTestId("name-rule-text"), prefix);
                    await rule.GetByTestId("name-rule-save").ClickAsync();
                    rule = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-client-name-rule");
                    await Assertions.Expect(rule.Locator("code")).ToHaveTextAsync(prefix);
                    await rule.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-name-rule-set.png") });

                    // Staff let the app run a recipe: the one the CA offers is there to choose, and is listed once given.
                    var recipes = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-client-recipes");
                    // An earlier pass of this loop gave it; take it away first, which is the other half of the page.
                    if (await recipes.GetByTestId("recipe-grant-domain").CountAsync() > 0)
                    {
                        await recipes.Locator("fluent-button", new() { HasText = "Remove" }).ClickAsync();
                        await Assertions.Expect(recipes.GetByTestId("no-recipe-grants")).ToBeVisibleAsync();
                    }
                    await recipes.GetByTestId("recipe-grant-open").ClickAsync();
                    var choice = recipes.GetByTestId("recipe-grant-choice");
                    await Assertions.Expect(choice.Locator("option")).ToHaveCountAsync(2);
                    // The only one there is already chosen.
                    (await choice.InputValueAsync()).ShouldBe("0");
                    await recipes.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-recipe-add.png") });
                    await recipes.GetByTestId("recipe-grant-add").ClickAsync();
                    recipes = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-client-recipes");
                    await Assertions.Expect(recipes.GetByTestId("recipe-grant-domain")).ToContainTextAsync("Client test set");
                    await Assertions.Expect(recipes.GetByTestId("recipe-grant-domain")).ToContainTextAsync("3 certificates");
                    await recipes.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-recipes.png") });

                    // The app's owner sees what staff gave it.
                    await member.GotoAsync("/api-access");
                    await member.GetByTestId("api-client").Filter(new() { HasText = "Test tool" })
                        .GetByRole(AriaRole.Link, new() { Name = "Test tool" }).ClickAsync();
                    var mine = member.GetByTestId("api-client-recipes");
                    await Assertions.Expect(mine.GetByTestId("recipe-grant-domain")).ToContainTextAsync("Client test set");
                    // The page is drawn once by the server and again when it comes alive; wait for the second.
                    await member.WaitForTimeoutAsync(1500);
                    await member.GetByTestId("api-client-recipes").ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-access-recipes.png") });
                }
                if (Wanted($"{shape}-{theme}-api-client-organization"))
                {
                    // The organization an app was registered for, as staff see it: nothing to change, and what stops
                    // the app said where it does.
                    ILocator Section(string name) => member.Locator($"section[aria-label='{name}']").First.GetByTestId("api-client-organization");
                    async Task ShootAtAsync(ILocator what, string name)
                    {
                        // The page is drawn again when its circuit starts; wait for that before the picture.
                        await member.WaitForTimeoutAsync(1500);
                        await what.ScrollIntoViewIfNeededAsync();
                        await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-{name}.png") });
                    }
                    await member.GotoAsync("/ra/api-clients");
                    await Assertions.Expect(Section("Test tool").GetByTestId("api-client-organization-name")).ToHaveTextAsync("Example Clinic");
                    await Assertions.Expect(Section("Test tool").GetByTestId("api-client-organization-purposes")).ToHaveTextAsync("Authorized for T-PYMNT, T-TRTMNT.");
                    await Assertions.Expect(Section("Test tool").GetByTestId("api-client-organization-closed")).ToHaveCountAsync(0);
                    await Assertions.Expect(Section("Test tool").Locator("select, fluent-button, input")).ToHaveCountAsync(0);
                    await ShootAtAsync(Section("Test tool"), "api-client-organization");
                    await Assertions.Expect(Section("Nightly renewals").GetByTestId("api-client-organization-none")).ToBeVisibleAsync();
                    await ShootAtAsync(Section("Nightly renewals"), "api-client-organization-none");

                    // Disabled, it gives nothing.
                    await ChangeClinicAsync(clinicId, clinic => clinic.Enabled = false);
                    try
                    {
                        await member.ReloadAsync();
                        await Assertions.Expect(Section("Test tool").GetByTestId("api-client-organization-standing"))
                            .ToHaveTextAsync("While it is disabled the app is given no certificate.");
                        await ShootAtAsync(Section("Test tool"), "api-client-organization-disabled");
                    }
                    finally
                    {
                        await ChangeClinicAsync(clinicId, clinic => clinic.Enabled = true);
                    }

                    // Without its owner among the people, and without the trust domain the app was granted.
                    var ownerId = (await app.FindUserAsync(email))!.Id;
                    await ChangeClinicAsync(clinicId, clinic =>
                    {
                        clinic.Memberships.Remove(clinic.Memberships.Single(m => m.UserId == ownerId));
                        clinic.TrustDomains.Remove(clinic.TrustDomains.Single(t => t.TrustDomainId == TestTrustId));
                    });
                    try
                    {
                        await member.ReloadAsync();
                        await Assertions.Expect(Section("Test tool").GetByTestId("api-client-organization-owner-gone")).ToBeVisibleAsync();
                        await Assertions.Expect(Section("Test tool").GetByTestId("api-client-organization-closed")).ToContainTextAsync("Test Trust");
                        await ShootAtAsync(Section("Test tool"), "api-client-organization-closed");
                        await member.GotoAsync("/ra/organizations");
                        var gone = member.Locator("section[aria-label='Example Clinic']").First.GetByTestId("organization-apps");
                        await Assertions.Expect(gone.GetByTestId("organization-app-owner-gone")).ToBeVisibleAsync();
                        await ShootAtAsync(gone, "api-client-organization-listed-owner-gone");
                    }
                    finally
                    {
                        await ChangeClinicAsync(clinicId, clinic =>
                        {
                            clinic.Memberships.Add(new Sigyll.Portal.Data.Entities.OrganizationMembership { UserId = ownerId });
                            clinic.TrustDomains.Add(new Sigyll.Portal.Data.Entities.OrganizationTrustDomain { TrustDomainId = TestTrustId, TrustDomainName = "Test Trust" });
                        });
                    }

                    // The organization lists the apps registered for it.
                    await member.GotoAsync("/ra/organizations");
                    var apps = member.Locator("section[aria-label='Example Clinic']").First.GetByTestId("organization-apps");
                    await Assertions.Expect(apps.GetByTestId("organization-app")).ToContainTextAsync("Test tool");
                    await ShootAtAsync(apps, "api-client-organization-listed");

                    // The owner chooses it while registering an app: the only one there is is chosen already.
                    await member.GotoAsync("/api-access/new");
                    var choice = member.GetByTestId("api-client-organization-choice");
                    await Assertions.Expect(choice.Locator("option")).ToHaveTextAsync(["No organization", "Example Clinic"]);
                    await Assertions.Expect(choice.Locator("option:checked")).ToHaveTextAsync("Example Clinic");
                    await Assertions.Expect(member.GetByTestId("api-client-organization-note")).ToContainTextAsync("This cannot be changed once the app is registered");
                    await ShootAtAsync(choice, "api-client-organization-choice");
                    (await choice.EvaluateAsync<bool>("e => e.getBoundingClientRect().right <= window.innerWidth + 1")).ShouldBeTrue();

                    // And sees it on the app's page.
                    await member.GotoAsync("/api-access");
                    await member.GetByTestId("api-client").Filter(new() { HasText = "Test tool" })
                        .GetByRole(AriaRole.Link, new() { Name = "Test tool" }).ClickAsync();
                    await Assertions.Expect(member.GetByTestId("api-client-organization")).ToContainTextAsync("Example Clinic");
                    await ShootAtAsync(member.GetByTestId("api-client-organization"), "api-client-organization-owner");

                    await member.GotoAsync("/ra/api-clients");
                    // Nothing in the section is wider than the screen.
                    (await Section("Test tool").EvaluateAsync<bool>("e => [e, ...e.querySelectorAll('*')].every(x => x.getBoundingClientRect().right <= window.innerWidth + 1)"))
                        .ShouldBeTrue();
                }
                if (Wanted($"{shape}-{theme}-api-client-limits"))
                {
                    // A portal admin gives one app its own limits, with the default beside each; the owner then
                    // sees the numbers that hold on the app's page.
                    limitRound++;
                    await member.GotoAsync("/ra/api-clients");
                    var limits = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-client-limits");
                    await limits.GetByTestId("limits-edit").WaitForAsync();
                    await member.WaitForTimeoutAsync(1500);
                    await limits.GetByTestId("limits-edit").ClickAsync();
                    await limits.GetByTestId("limits-hour").Locator("input").WaitForAsync();
                    await member.WaitForTimeoutAsync(500);
                    await TypeIntoInputAsync(limits.GetByTestId("limits-hour"), "lots");
                    await limits.GetByTestId("limits-save").ClickAsync();
                    await Assertions.Expect(limits.GetByTestId("limits-error")).ToContainTextAsync("whole number from 0");
                    await limits.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-limits-edit.png") });
                    await TypeIntoInputAsync(limits.GetByTestId("limits-hour"), $"{500 + limitRound}");
                    await TypeIntoInputAsync(limits.GetByTestId("limits-day"), "");
                    await limits.GetByTestId("limits-save").ClickAsync();
                    limits = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-client-limits");
                    await Assertions.Expect(limits.GetByTestId("limit-hour")).ToContainTextAsync($"{500 + limitRound}");
                    await Assertions.Expect(limits.GetByTestId("limit-hour")).ToContainTextAsync("the default is 20");
                    await Assertions.Expect(limits.GetByTestId("limit-day")).ToContainTextAsync("100");
                    await limits.ScrollIntoViewIfNeededAsync();
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-client-limits.png") });

                    await member.GotoAsync("/api-access");
                    await member.GetByTestId("api-client").Filter(new() { HasText = "Test tool" })
                        .GetByRole(AriaRole.Link, new() { Name = "Test tool" }).ClickAsync();
                    var mine = member.GetByTestId("api-client-limits");
                    await Assertions.Expect(mine).ToContainTextAsync($"{500 + limitRound} an hour, 100 in 24 hours");
                    await Assertions.Expect(mine).ToContainTextAsync("A portal admin set these for this app.");
                    await member.WaitForTimeoutAsync(1500);
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-access-limits.png") });
                }
                if (Wanted($"{shape}-{theme}-api-key-steps"))
                {
                    // The owner's list names each app and says when a key is close to its expiry; the app's name
                    // leads to its own page, where the key is called out.
                    await member.GotoAsync("/api-access");
                    var row = member.GetByTestId("api-client").Filter(new() { HasText = "Test tool" });
                    await Assertions.Expect(row.GetByTestId("api-key-state")).ToContainTextAsync("expires in");
                    await row.GetByRole(AriaRole.Link, new() { Name = "Test tool" }).ClickAsync();
                    await member.WaitForURLAsync(new System.Text.RegularExpressions.Regex(@"/api-access/\d+$"));
                    var warning = member.Locator("section[aria-label='Test tool']").First.GetByTestId("api-key-warning");
                    await warning.WaitForAsync();
                    (await warning.InnerTextAsync()).ShouldContain("A key expires on");
                    await member.WaitForTimeoutAsync(1500);
                    await member.Context.GrantPermissionsAsync(["clipboard-read", "clipboard-write"]);
                    // What Add key did is said inside the app's own panel, beside the button.
                    var tool = member.Locator("section[aria-label='Test tool']").First;
                    await tool.Locator("fluent-button", new() { HasText = "Add key" }).ClickAsync();
                    await Assertions.Expect(tool.GetByTestId("api-access-error")).ToContainTextAsync("Paste a public key");
                    // Under a key: the certificate that was uploaded for it, with its fingerprint.
                    var upload = tool.GetByTestId("api-key-upload").First;
                    await upload.Locator("summary").ClickAsync();
                    (await upload.GetByTestId("api-key-uploaded").InnerTextAsync()).ShouldStartWith("-----BEGIN CERTIFICATE-----");
                    (await upload.GetByTestId("api-key-fingerprint").InnerTextAsync()).ShouldMatch("^([0-9A-F]{2}:){31}[0-9A-F]{2}$");
                    if (Wanted($"{shape}-{theme}-api-key-upload"))
                    {
                        await upload.ScrollIntoViewIfNeededAsync();
                        await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-key-upload.png") });
                    }
                    // The box a key is pasted into can be dragged taller, and it grows when it is.
                    var box = member.GetByTestId("api-client-key");
                    (await box.EvaluateAsync<string>("e => getComputedStyle(e).resize")).ShouldBe("vertical");
                    await box.ScrollIntoViewIfNeededAsync();
                    var before = (await box.BoundingBoxAsync())!;
                    await member.Mouse.MoveAsync(before.X + before.Width - 4, before.Y + before.Height - 4);
                    await member.Mouse.DownAsync();
                    await member.Mouse.MoveAsync(before.X + before.Width - 4, before.Y + before.Height + 116, new() { Steps = 6 });
                    await member.Mouse.UpAsync();
                    (await box.BoundingBoxAsync())!.Height.ShouldBeGreaterThan(before.Height + 80);
                    if (Wanted($"{shape}-{theme}-api-app"))
                    {
                        await member.GotoAsync(member.Url);
                        await warning.WaitForAsync();
                        await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-app.png"), FullPage = true });
                    }
                    // Registering has a page of its own; the command that makes a key has a Copy button that works.
                    await member.GotoAsync("/api-access");
                    await member.WaitForTimeoutAsync(1500);
                    await member.GetByTestId("api-client-new").ClickAsync();
                    await member.WaitForURLAsync("**/api-access/new");
                    // The page is drawn again when its circuit starts; wait for that before touching it.
                    await member.WaitForTimeoutAsync(1500);
                    var command = member.Locator("#register .command [data-copy]");
                    await command.ScrollIntoViewIfNeededAsync();
                    await command.ClickAsync();
                    await Assertions.Expect(command).ToContainTextAsync("Copied");
                    (await member.EvaluateAsync<string>("navigator.clipboard.readText()")).ShouldStartWith("openssl req -x509 ");
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-api-key-steps.png") });
                }
                if (theme == "light" && Wanted($"{shape}-{theme}-selects"))
                    await EverySelectOpensInFullAsync(member);
                if (shape == "desktop" && theme == "light" && Wanted($"{shape}-{theme}-request-csr"))
                    await AChangedCsr_IsReadAgainBeforeItIsSentAsync(member, Path.Combine(folder, $"portal-{shape}-{theme}-request-csr.png"));
                if (shape == "desktop" && Wanted($"{shape}-{theme}-menu"))
                {
                    // On a wide screen the header's button folds the menu down to its icons and back; the menu
                    // has no button of its own.
                    await member.GotoAsync("/requests");
                    await member.WaitForTimeoutAsync(2000);
                    var nav = member.Locator(".app-nav");
                    (await member.Locator(".app-nav .expander").IsVisibleAsync()).ShouldBeFalse();
                    (await nav.BoundingBoxAsync())!.Width.ShouldBeGreaterThan(200);
                    await member.GetByTestId("portal-menu-button").ClickAsync();
                    await member.WaitForTimeoutAsync(600);
                    (await nav.BoundingBoxAsync())!.Width.ShouldBeLessThan(80);
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-menu-folded.png") });
                    await member.GetByTestId("portal-menu-button").ClickAsync();
                    await member.WaitForTimeoutAsync(600);
                    (await nav.BoundingBoxAsync())!.Width.ShouldBeGreaterThan(200);
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-menu.png") });
                    // The page that says what Sigyll is can be reached from the menu.
                    await member.Locator(".app-nav a", new() { HasText = "About Sigyll" }).ClickAsync();
                    await member.WaitForURLAsync("**/about");
                }
                if (shape == "phone" && Wanted($"{shape}-{theme}-menu"))
                {
                    // The menu, opened over a page by the header's button.
                    await member.GotoAsync("/requests");
                    await member.WaitForTimeoutAsync(2000);
                    await member.Locator(".app-menu-button").ClickAsync();
                    await member.WaitForTimeoutAsync(500);
                    await member.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{shape}-{theme}-menu.png") });
                }
                await member.Context.CloseAsync();
            }
        }

        if (only.Length == 0)
            Directory.GetFiles(folder, "portal-*.png").Length.ShouldBeGreaterThanOrEqualTo((Anonymous.Length + SignedIn.Length) * 4);
    }

    /// <summary>The pages a visitor sees when a sign-in provider is the way in: alone, and with the administrators' emergency sign-in open.</summary>
    [PortalLookFact]
    public async Task TheSignInPages_WithAProvider_AtDesktopAndPhoneWidths_InBothThemes()
    {
        var folder = Environment.GetEnvironmentVariable("SIGYLL_LOOK_SHOTS")!;
        Directory.CreateDirectory(folder);
        var only = (Environment.GetEnvironmentVariable("SIGYLL_LOOK_ONLY") ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });

        foreach (var (mode, emergency) in new[] { ("provider", "false"), ("emergency", "true") })
        {
            var port = FreePort();
            await using var factory = app.Factory.WithWebHostBuilder(builder =>
            {
                builder.UseStaticWebAssets();
                // Nothing here reaches the provider: the pages only name it.
                builder.UseSetting("Auth:Provider:Issuer", "https://accounts.example.test/");
                builder.UseSetting("Auth:Provider:ClientId", "portal");
                builder.UseSetting("Auth:Provider:ClientSecret", Guid.NewGuid().ToString("N"));
                builder.UseSetting("Auth:Provider:DisplayName", "Example accounts");
                builder.UseSetting("Auth:Provider:EmergencyAdminSignIn", emergency);
            });
            factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
            factory.StartServer();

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
                    });
                    var page = await context.NewPageAsync();
                    page.SetDefaultTimeout(60_000);
                    foreach (var (name, path) in new[] { ("landing", "/"), ("sign-in", emergency == "true" ? ProviderOptions.EmergencyLoginPath : "/Account/Login") })
                    {
                        var picture = $"{shape}-{theme}-{mode}-{name}";
                        if (only.Length > 0 && !only.Any(picture.Contains)) continue;
                        await page.GotoAsync(path);
                        await page.EvaluateAsync("mode => localStorage.setItem('fluentui-blazor:theme-settings', JSON.stringify({ mode }))", theme);
                        await page.ReloadAsync();
                        await page.WaitForTimeoutAsync(2500);
                        await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"portal-{picture}.png") });
                    }
                    await context.CloseAsync();
                }
            }
        }

        if (only.Length == 0)
            Directory.GetFiles(folder, "portal-*-provider-*.png").Length.ShouldBe(8);
    }

    /// <summary>
    /// A drop-down inside a card is cut off at the card's edge unless the card lets it out. Opens each one on the
    /// pages that have them and checks its last choice can be reached with the pointer.
    /// </summary>
    private static async Task EverySelectOpensInFullAsync(IPage page)
    {
        foreach (var (path, first) in new (string, string?)[] { ("/ra/staff", null), ("/requests/new?profile=prof_tls-server", "Add a name") })
        {
            await page.GotoAsync(path);
            await page.WaitForTimeoutAsync(2500);
            // A row of the request form's names, each with a drop-down, is there once one is added.
            if (first is not null)
                await page.Locator("fluent-button", new() { HasText = first }).ClickAsync();
            var selects = page.Locator("fluent-dropdown");
            await selects.First.WaitForAsync();
            for (var i = 0; i < await selects.CountAsync(); i++)
            {
                var select = selects.Nth(i);
                await select.ClickAsync();
                await page.WaitForTimeoutAsync(400);
                var problem = await select.EvaluateAsync<string>(
                    """
                    select => {
                        const last = select.querySelector('fluent-option:last-of-type');
                        const box = last.getBoundingClientRect();
                        const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
                        return hit && select.contains(hit) ? '' : `"${last.textContent.trim()}" is cut off or covered`;
                    }
                    """);
                problem.ShouldBe("", $"the drop-down {i + 1} on {path}");
                await page.Keyboard.PressAsync("Escape");
            }
        }
    }

    /// <summary>
    /// The request form does not send names read from one CSR with another: a change clears the subject, says to read
    /// the CSR again, and holds the request back until that is done.
    /// </summary>
    private static async Task AChangedCsr_IsReadAgainBeforeItIsSentAsync(IPage page, string picture)
    {
        static string Csr(string name) => PemEncoding.WriteString("CERTIFICATE REQUEST", Acme.TestAcmeClient.Csr([name], $"CN={name}"));

        await page.GotoAsync("/requests/new?profile=prof_tls-server");
        await page.WaitForTimeoutAsync(2500);
        var box = page.Locator("fluent-textarea textarea");
        var read = page.Locator("fluent-button", new() { HasText = "Read the names from the CSR" });
        var send = page.Locator("fluent-button", new() { HasText = "Send the request" });
        var again = page.GetByTestId("read-again");

        await Assertions.Expect(page.GetByTestId("subject-note")).ToBeVisibleAsync();
        await box.FillAsync(Csr("first.example.test"));
        await box.BlurAsync();
        await read.ClickAsync();
        await Assertions.Expect(page.Locator("fluent-text-input input").First).ToHaveValueAsync("CN=first.example.test");
        await Assertions.Expect(again).ToHaveCountAsync(0);

        // Straight from the box to the button: nothing is sent, and the page says why.
        await box.FillAsync(Csr("second.example.test"));
        await send.ClickAsync(new() { Force = true });
        await Assertions.Expect(again).ToBeVisibleAsync();
        await Assertions.Expect(send).ToHaveAttributeAsync("disabled", "");
        await Assertions.Expect(page.Locator("input[value='CN=first.example.test']")).ToHaveCountAsync(0);
        page.Url.ShouldContain("/requests/new");
        await again.ScrollIntoViewIfNeededAsync();
        await page.ScreenshotAsync(new() { Path = picture });

        await read.ClickAsync();
        await Assertions.Expect(page.Locator("fluent-text-input input").First).ToHaveValueAsync("CN=second.example.test");
        await Assertions.Expect(again).ToHaveCountAsync(0);
        await Assertions.Expect(send).Not.ToHaveAttributeAsync("disabled", "");
    }

    /// <summary>
    /// Two organizations for the Organizations page: one with these people and two trust domains, one of which the
    /// CA no longer has, and one with nothing yet. The first is authorized for two exchange purposes; its id is the answer.
    /// </summary>
    private async Task<int> SeedOrganizationsAsync(params string[] people)
    {
        var clinic = new Sigyll.Portal.Data.Entities.Organization { Name = "Example Clinic" };
        foreach (var person in people)
            clinic.Memberships.Add(new Sigyll.Portal.Data.Entities.OrganizationMembership { UserId = (await app.FindUserAsync(person))!.Id });
        foreach (var (id, name) in new[] { (TestTrustId, "Test Trust"), ("td_partner-sandbox", "Partner Sandbox") })
            clinic.TrustDomains.Add(new Sigyll.Portal.Data.Entities.OrganizationTrustDomain { TrustDomainId = id, TrustDomainName = name });
        foreach (var code in new[] { "T-TRTMNT", "T-PYMNT" })
            clinic.ExchangePurposes.Add(new Sigyll.Portal.Data.Entities.OrganizationExchangePurpose { Code = code, ApprovedBy = "look" });
        using var scope = app.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Data.PortalDbContext>();
        db.Organizations.AddRange(clinic, new Sigyll.Portal.Data.Entities.Organization { Name = "Example Laboratory" });
        await db.SaveChangesAsync();
        return clinic.Id;
    }

    /// <summary>Changes Example Clinic, with its people and trust domains at hand, as staff could on its page.</summary>
    private async Task ChangeClinicAsync(int clinicId, Action<Sigyll.Portal.Data.Entities.Organization> change)
    {
        using var scope = app.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Data.PortalDbContext>();
        change(await db.Organizations.Include(o => o.Memberships).Include(o => o.TrustDomains).SingleAsync(o => o.Id == clinicId));
        await db.SaveChangesAsync();
    }

    /// <summary>Certificates and requests of the account's own, for its home and Certificates pages to show.</summary>
    private async Task SeedOwnAsync(string email)
    {
        var user = (await app.FindUserAsync(email))!;
        using var scope = app.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Data.PortalDbContext>();

        Sigyll.Portal.Data.Entities.CertificateRequest Asked(string subject, string profile, Sigyll.Portal.Data.Entities.RequestStatus status) => new()
        {
            RequesterId = user.Id, TrustDomainName = "Test Trust", ProfileName = profile, SubjectDn = subject,
            CsrPem = "-----BEGIN CERTIFICATE REQUEST-----", Status = status, CreatedAt = DateTime.UtcNow.AddDays(-2),
        };
        Sigyll.Portal.Data.Entities.CertificateRequest Issued(string subject, string profile, int daysLeft, bool revoked = false)
        {
            using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            var csr = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                subject, key, System.Security.Cryptography.HashAlgorithmName.SHA256);
            var end = DateTime.UtcNow.AddDays(daysLeft);
            using var certificate = csr.CreateSelfSigned(end.AddDays(-365), end);
            var request = Asked(subject, profile,
                revoked ? Sigyll.Portal.Data.Entities.RequestStatus.Revoked : Sigyll.Portal.Data.Entities.RequestStatus.Issued);
            request.IssuedAt = end.AddDays(-365);
            request.SerialNumber = certificate.SerialNumber;
            request.Thumbprint = certificate.Thumbprint;
            request.CertificatePem = request.ChainPem = certificate.ExportCertificatePem();
            return request;
        }

        db.CertificateRequests.AddRange(
            Issued("CN=fhir.example.test", "TLS Server", 12),
            Issued("CN=https://fhir.example.test/r4, O=Example Clinic", "UDAP Client", 240),
            Issued("CN=api.example.test", "TLS Server", 331),
            Issued("CN=old.example.test", "TLS Server", -20),
            Issued("CN=retired.example.test", "mTLS Client", 150, revoked: true),
            Asked("CN=portal.example.test", "TLS Server", Sigyll.Portal.Data.Entities.RequestStatus.PendingValidation),
            Asked("CN=https://app.example.test/udap, O=Example Clinic", "UDAP Client", Sigyll.Portal.Data.Entities.RequestStatus.PendingRaApproval));
        await db.SaveChangesAsync();
    }

    /// <summary>
    /// Certificates asked for in each of the three ways, for the staff's Certificates page: with long names, revoked,
    /// expired, for no organization, and one whose ACME account is bound to no one.
    /// </summary>
    private async Task SeedAllWaysAsync(string email, int clinicId)
    {
        var longNamed = $"dana.whitfield-okonkwo.{Guid.NewGuid():N}@lakeside-health.example";
        await app.CreateUserAsync(longNamed);
        var (mine, dana) = ((await app.FindUserAsync(email))!.Id, (await app.FindUserAsync(longNamed))!.Id);
        using var scope = app.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Data.PortalDbContext>();
        static string Serial() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var lakeside = new Sigyll.Portal.Data.Entities.Organization { Name = "Lakeside Health Orthopedics and Sports Medicine" };
        db.Organizations.Add(lakeside);
        await db.SaveChangesAsync();

        var client = new Sigyll.Portal.Data.Entities.ApiClient
        {
            ClientId = $"api-{Guid.NewGuid():N}", Name = "Referrals and Scheduling Gateway", OwnerUserId = dana, OrganizationId = lakeside.Id,
            Status = Sigyll.Portal.Data.Entities.ApiClientStatus.Approved,
        };
        var minutes = 0;
        Sigyll.Portal.Data.Entities.ApiCertificate Ordered(int? organizationId, int daysLeft, bool revoked = false) => new()
        {
            ApiClient = client, OrganizationId = organizationId, TrustDomainName = "Test Trust", ProfileName = "UDAP Client",
            Requester = "Referral desk, tenant 0f8b2c1e, asked by j.rivera@lakeside-orthopedics.example",
            Subject = "CN=https://fhir.lakeside-orthopedics.example/r4/tenants/0f8b2c1e, O=Lakeside Health, C=US",
            SubjectAltNames = """[{"type":"uri","value":"https://fhir.lakeside-orthopedics.example/r4/tenants/0f8b2c1e"}]""",
            Status = revoked ? Sigyll.Portal.Data.Entities.ApiCertificateStatus.Revoked : Sigyll.Portal.Data.Entities.ApiCertificateStatus.Issued,
            SerialNumber = Serial(), NotAfter = DateTime.UtcNow.AddDays(daysLeft), CreatedAt = DateTime.UtcNow.AddMinutes(10 - minutes++),
        };
        Sigyll.Portal.Data.Entities.CertificateRequest Asked(int? organizationId, string subject, int daysLeft) => new()
        {
            RequesterId = mine, OrganizationId = organizationId, TrustDomainName = "Test Trust", ProfileName = "TLS Server", SubjectDn = subject, CsrPem = "csr",
            RequestedSansJson = """[{"type":"Dns","value":"fhir.example.test"},{"type":"Dns","value":"www.fhir.example.test"}]""",
            Status = Sigyll.Portal.Data.Entities.RequestStatus.Issued, SerialNumber = Serial(), IssuedAt = DateTime.UtcNow.AddMinutes(10 - minutes++),
            CertificatePem = Staff.CertificateSearchRecords.Pem(DateTimeOffset.UtcNow.AddDays(daysLeft)),
        };
        Sigyll.Portal.Data.Entities.AcmeOrder Acme(string? userId, int? organizationId, string name) => new()
        {
            Id = Guid.NewGuid(), TrustDomainName = "Test Trust", ProfileName = "TLS Server", IdentifiersJson = $"[\"{name}\"]",
            Account = new() { Id = Guid.NewGuid(), KeyThumbprint = Guid.NewGuid().ToString("N"), KeyJson = "{}", UserId = userId, OrganizationId = organizationId },
            Status = Sigyll.Portal.Data.Entities.AcmeOrderStatus.Valid, SerialNumber = Serial(), IssuedAt = DateTime.UtcNow.AddMinutes(10 - minutes++),
            ExpiresAt = DateTime.UtcNow.AddDays(7), CertificatePem = Staff.CertificateSearchRecords.Pem(DateTimeOffset.UtcNow.AddDays(60)),
        };
        db.AddRange(
            Ordered(lakeside.Id, 300), Asked(clinicId, "CN=fhir.example.test", 90), Acme(dana, lakeside.Id, "gateway.lakeside-orthopedics.example"),
            Ordered(null, 200, revoked: true), Asked(null, "CN=old.example.test", -3), Acme(null, null, "nobody.example.test"));
        await db.SaveChangesAsync();
    }

    /// <summary>A key for the portal's calls to the CA, waiting, so the CA Connection page is drawn with its public half to copy.</summary>
    private async Task MakeCaCallKeyAsync(string email)
    {
        var user = (await app.FindUserAsync(email))!;
        var me = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [
                new(System.Security.Claims.ClaimTypes.NameIdentifier, user.Id),
                new(System.Security.Claims.ClaimTypes.Name, email),
                new(System.Security.Claims.ClaimTypes.Role, "PortalAdmin"),
            ],
            "look", System.Security.Claims.ClaimTypes.Name, System.Security.Claims.ClaimTypes.Role));
        using var scope = app.Factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Services.CaCall.CaCallKeyService>().MakeKeyAsync(me);
    }

    /// <summary>A sign-in key, waiting, so the Sign-in Provider page is drawn with its public half to copy.</summary>
    private async Task MakeSignInKeyAsync(string email)
    {
        var user = (await app.FindUserAsync(email))!;
        var me = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [
                new(System.Security.Claims.ClaimTypes.NameIdentifier, user.Id),
                new(System.Security.Claims.ClaimTypes.Name, email),
                new(System.Security.Claims.ClaimTypes.Role, "PortalAdmin"),
            ],
            "look", System.Security.Claims.ClaimTypes.Name, System.Security.Claims.ClaimTypes.Role));
        using var scope = app.Factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Services.SignIn.SignInProviderService>().MakeKeyAsync(me);
    }

    /// <summary>
    /// Two apps for the API access pages to show: one approved, which acts for the organization with this id, and one
    /// waiting, which acts for none.
    /// </summary>
    private async Task RegisterAppsAsync(string email, int organizationId)
    {
        var user = (await app.FindUserAsync(email))!;
        var me = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [
                new(System.Security.Claims.ClaimTypes.NameIdentifier, user.Id),
                new(System.Security.Claims.ClaimTypes.Name, email),
                new(System.Security.Claims.ClaimTypes.Role, "RA"),
            ],
            "look", System.Security.Claims.ClaimTypes.Name, System.Security.Claims.ClaimTypes.Role));
        using var scope = app.Factory.Services.CreateScope();
        var clients = scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Services.ApiAccess.ApiClientService>();
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var approved = await clients.RegisterAsync(me, "Test tool", Sigyll.Portal.Integration.Tests.ApiAccess.TestKeys.Certificate(ec), organizationId);
        await clients.AddKeysAsync(me, approved.Id, Sigyll.Portal.Integration.Tests.ApiAccess.TestKeys.Certificate(rsa, DateTimeOffset.UtcNow.AddDays(12)));
        await clients.ApproveAsync(me, approved.Id);
        await clients.RegisterAsync(me, "Nightly renewals", Sigyll.Portal.Integration.Tests.ApiAccess.TestKeys.Certificate(rsa));

        // What the app may issue from, and two certificates it asked for: one in use, one revoked.
        var db = scope.ServiceProvider.GetRequiredService<Sigyll.Portal.Data.PortalDbContext>();
        // Partner Sandbox is not in the CA's catalog: its grant is shown under the name it was made with, as no longer offered.
        foreach (var (trustDomainId, trustDomain, profileId, profile) in new[]
        {
            (TestTrustId, "Test Trust", UdapClientId, "UDAP Client"),
            (TestTrustId, "Test Trust", ServerId, "TLS Server"),
            ("td_partner-sandbox", "Partner Sandbox", UdapClientId, "UDAP Client"),
        })
            db.ApiClientGrants.Add(new Sigyll.Portal.Data.Entities.ApiClientGrant
            {
                ApiClientId = approved.Id, TrustDomainId = trustDomainId, ProfileId = profileId,
                TrustDomainName = trustDomain, ProfileName = profile,
                GrantedBy = email, GrantedAt = DateTime.UtcNow,
            });
        Sigyll.Portal.Data.Entities.ApiCertificate Asked(string serial, bool serverMadeKey) => new()
        {
            ApiClientId = approved.Id, TrustDomainId = TestTrustId, ProfileId = UdapClientId,
            TrustDomainName = "Test Trust", ProfileName = "UDAP Client",
            Requester = "someone@example.test", ServerMadeKey = serverMadeKey, KeyAlgorithm = serverMadeKey ? "ECDSA-P256" : "RSA-2048",
            Subject = "CN=https://fhir.example.test/r4", SubjectAltNames = """[{"type":"uri","value":"https://fhir.example.test/r4"}]""",
            Status = Sigyll.Portal.Data.Entities.ApiCertificateStatus.Issued, SerialNumber = serial,
            NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(365), CreatedAt = DateTime.UtcNow,
        };
        var revoked = Asked(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12)), serverMadeKey: false);
        revoked.Status = Sigyll.Portal.Data.Entities.ApiCertificateStatus.Revoked;
        revoked.RevokedAt = DateTime.UtcNow;
        revoked.RevokedBy = email;
        revoked.RevocationReason = 4;
        // One from a recipe's throwaway CA: staff are told it cannot be revoked, where the others have a button.
        var untrusted = Asked(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12)), serverMadeKey: true);
        untrusted.Subject = "CN=https://fhir.example.test/r4/untrusted";
        untrusted.RecipeLabel = "untrusted";
        untrusted.RecipeFault = Sigyll.Contracts.RecipeFaultCodes.Untrusted;
        untrusted.RecipeRun = new Sigyll.Portal.Data.Entities.ApiRecipeRun
        {
            ApiClientId = approved.Id, TrustDomainId = TestTrustId, RecipeId = TestSetId,
            TrustDomainName = "Test Trust", RecipeName = "Client test set",
            Status = Sigyll.Portal.Data.Entities.ApiRecipeRunStatus.Completed, Asked = 1, Made = 1, CreatedAt = DateTime.UtcNow,
        };
        db.ApiCertificates.AddRange(
            revoked, Asked(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12)), serverMadeKey: true), untrusted);
        await db.SaveChangesAsync();
    }

    private const string TestTrustId = "td_test-trust";
    private const string UdapClientId = "prof_udap-client";
    private const string ServerId = "prof_tls-server";
    private const string TestSetId = "rcp_client-test-set";

    /// <summary>The usual catalog, with ids, and a recipe offered in its trust domain, which makes keys for API clients.</summary>
    private static Sigyll.Contracts.CatalogResponse CatalogWithARecipe()
    {
        var catalog = Requests.CatalogueCa.Catalog;
        foreach (var profile in catalog.Profiles)
            profile.Id = "prof_" + profile.Name.ToLowerInvariant().Replace(' ', '-');
        catalog.TrustDomains[0].Id = TestTrustId;
        catalog.TrustDomains[0].ProfileIds = [.. catalog.Profiles.Select(p => p.Id!)];
        catalog.TrustDomains[0].RecipeIds = [TestSetId];
        catalog.TrustDomains[0].ApiSoftwareP12 = true;
        // Staff see the exchange purpose pages only while a trust domain follows TEFCA.
        Acme.FakePurposeRule.AdoptTefca(catalog.TrustDomains[0]);
        catalog.Recipes =
        [
            new Sigyll.Contracts.CatalogRecipe
            {
                Id = TestSetId, Name = "Client test set",
                Entries =
                [
                    new() { Label = "good-ec", ProfileId = UdapClientId, ProfileName = Requests.CatalogueCa.UdapClient, KeyAlgorithm = "ECDSA-P256", ValidityDays = 365 },
                    new() { Label = "expired", ProfileId = UdapClientId, ProfileName = Requests.CatalogueCa.UdapClient, KeyAlgorithm = "ECDSA-P256", ValidityDays = 30, Fault = "expired" },
                    new() { Label = "revoked", ProfileId = UdapClientId, ProfileName = Requests.CatalogueCa.UdapClient, KeyAlgorithm = "RSA-2048", ValidityDays = 365, Fault = "revoked" },
                ],
            },
        ];
        return catalog;
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
