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
using System.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The Certificates page in a real browser: each control narrows the list and is kept in the address, Back returns
/// to the search before, and a row opens the certificate on the Trust Domains page, where its details and the Revoke
/// dialog say who asked for it. <c>SIGYLL_UI_SCREENSHOTS</c> names a folder to save screenshots into.
/// </summary>
[Collection(UiTestCollection.Name)]
public class CertificateSearchUiTests
{
    private const string AdminEmail = "search-ui-admin@sigyll.test";
    private const string Password = "Search-ui-horse-1";

    [UiFact]
    public async Task AnAdmin_FindsACertificateByWhoAskedForIt_AndSeesThatAgainBeforeRevokingIt()
    {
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
        var (clinicTrust, labTrust) = await SeedAsync(factory.Services);

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });
        await using var context = await browser.NewContextAsync(new BrowserNewContextOptions
        {
            BaseURL = $"https://localhost:{port}", IgnoreHTTPSErrors = true, ViewportSize = new ViewportSize { Width = 1440, Height = 1000 },
        });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(30_000);

        var rows = page.GetByTestId("certificate-search-row");
        async Task ShouldListAsync(params string[] names)
        {
            // The rows follow a change a moment later.
            if (names.Length == 0) await page.Locator("#certificate-search-none").WaitForAsync();
            else await Assertions.Expect(rows.Locator(".sg-row-open")).ToHaveTextAsync(names);
        }
        string? Asked(string name) => HttpUtility.ParseQueryString(new Uri(page.Url).Query)[name];
        // The circuit is live once a control does something; the page is prerendered before that.
        async Task OpenAsync(string address)
        {
            await page.GotoAsync(address);
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await page.Locator("#certificate-search-text").WaitForAsync();
            await page.WaitForTimeoutAsync(2500);
        }
        // One control at a time, from the whole list and back to it.
        async Task NarrowAsync(string control, string label, string parameter, string value, params string[] names)
        {
            var choice = page.Locator($"#certificate-search-{control}");
            await choice.SelectOptionAsync(new SelectOptionValue { Label = label });
            await page.WaitForURLAsync(_ => Asked(parameter) == value);
            await ShouldListAsync(names);
            await page.Locator("#certificate-search-clear").ClickAsync();
            await page.WaitForURLAsync(url => new Uri(url).PathAndQuery == "/certificates");
            await ShouldListAsync(Everything);
            (await choice.InputValueAsync()).ShouldBeOneOf("", "Any");
        }

        try
        {
            await page.GotoAsync("/Account/Login");
            await page.Locator("input[name='Input.Email']").FillAsync(AdminEmail);
            await page.Locator("input[name='Input.Password']").FillAsync(Password);
            await page.Locator("input[name='Input.Password']").PressAsync("Enter");
            await page.Locator("input[name='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
            await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
            await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));

            // ---- The menu leads to the page ----
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await page.Locator("a[href='/certificates']").First.ClickAsync();
            await page.WaitForURLAsync(url => new Uri(url).PathAndQuery == "/certificates");
            await OpenAsync("/certificates");
            await ShouldListAsync(Everything);
            (await page.Locator("#certificate-search-count").InnerTextAsync()).ShouldContain("5 certificates, newest first.");
            (await page.Locator("#certificate-search-clear").CountAsync()).ShouldBe(0);

            // ---- Each control by itself ----
            await NarrowAsync("trust-domain", "Lab Trust", "td", labTrust.ToString(), "revoked.lab.test");
            await NarrowAsync("source", "An operator, here", "by", "operator", "revoked.lab.test", "operator.clinic.test");
            await NarrowAsync("source", "The portal", "by", "portal", "before.clinic.test", "ben.clinic.test", "ada.clinic.test");
            await NarrowAsync("status", "Revoked", "status", "revoked", "revoked.lab.test");
            await NarrowAsync("status", "Expired", "status", "expired");
            await NarrowAsync("organization", "Lakeside Clinic", "org", "org_lakeside", "ada.clinic.test");
            await NarrowAsync("app", "Scheduling App", "app", "api-scheduling", "ada.clinic.test");
            await NarrowAsync("person", "ben@example.test", "person", "user-ben", "ben.clinic.test");

            // ---- Typed text, by Enter and by the button ----
            var text = page.Locator("#certificate-search-text input");
            await text.FillAsync("ADA@example");
            await text.PressAsync("Enter");
            await page.WaitForURLAsync(_ => Asked("q") == "ADA@example");
            await ShouldListAsync("ada.clinic.test");
            await text.FillAsync("clinic.test");
            await page.Locator("#certificate-search-go").ClickAsync();
            await page.WaitForURLAsync(_ => Asked("q") == "clinic.test");
            await ShouldListAsync("before.clinic.test", "operator.clinic.test", "ben.clinic.test", "ada.clinic.test");

            // ---- Together, in the address: a reload shows the same, and Back returns to the search before ----
            await page.Locator("#certificate-search-source").SelectOptionAsync("Portal");
            await page.WaitForURLAsync(_ => Asked("q") == "clinic.test" && Asked("by") == "portal");
            await ShouldListAsync("before.clinic.test", "ben.clinic.test", "ada.clinic.test");
            await OpenAsync(page.Url);
            await ShouldListAsync("before.clinic.test", "ben.clinic.test", "ada.clinic.test");
            (await text.InputValueAsync()).ShouldBe("clinic.test");
            (await page.Locator("#certificate-search-source").InputValueAsync()).ShouldBe("Portal");
            await page.Locator("#certificate-search-person").SelectOptionAsync("user-ben");
            await ShouldListAsync("ben.clinic.test");
            await ShotAsync(page, "certificate-search-1-narrowed");
            await page.GoBackAsync();
            await page.WaitForURLAsync(_ => Asked("person") is null && Asked("by") == "portal");
            await ShouldListAsync("before.clinic.test", "ben.clinic.test", "ada.clinic.test");
            await Assertions.Expect(page.Locator("#certificate-search-person")).ToHaveValueAsync("");

            // ---- A name leads to everything of theirs, and the row to the certificate ----
            foreach (var (part, label, search) in new[]
                     {
                         ("organization", "Lakeside Clinic", "org=org_lakeside"), ("app", "Scheduling App", "app=api-scheduling"), ("person", "ada@example.test", "person=user-ada"),
                     })
            {
                await OpenAsync("/certificates");
                var link = rows.Filter(new() { HasText = "ada.clinic.test" }).GetByTestId($"certificate-search-row-{part}");
                (await link.InnerTextAsync()).ShouldBe(label);
                await link.ClickAsync();
                await page.WaitForURLAsync(url => new Uri(url).PathAndQuery == $"/certificates?{search}");
                await ShouldListAsync("ada.clinic.test");
            }
            await rows.Locator(".sg-row-open").ClickAsync();
            await page.WaitForURLAsync(url => url.Contains($"/trust-domains/{clinicTrust}?thumbprint="));

            // ---- Its details say who asked, and so does the Revoke dialog ----
            var details = page.Locator("#cert-detail-panel").GetByTestId("certificate-origin");
            await details.WaitForAsync();
            (await details.GetByTestId("certificate-origin-person").InnerTextAsync()).ShouldBe("ada@example.test");
            (await details.GetByTestId("certificate-origin-app").InnerTextAsync()).ShouldBe("Scheduling App");
            (await details.GetByTestId("certificate-origin-organization").InnerTextAsync()).ShouldBe("Lakeside Clinic");
            (await details.GetByTestId("certificate-origin-requested-for").InnerTextAsync()).ShouldBe("front desk");
            await ShotAsync(page, "certificate-search-2-details");

            var names = page.GetByTestId("revoke-names");
            for (var attempt = 0; attempt < 10 && !await names.IsVisibleAsync(); attempt++)
            {
                var button = page.Locator(".sg-toolbar fluent-button", new() { HasText = "Revoke" });
                if (await button.CountAsync() > 0) await button.First.ClickAsync(new() { Force = true });
                else
                {
                    await page.Locator(".sg-toolbar fluent-button.sg-more").First.ClickAsync(new() { Force = true });
                    await page.Locator(".sg-more-menu fluent-menu-item", new() { HasText = "Revoke" }).First.ClickAsync(new() { Force = true });
                }
                try { await names.WaitForAsync(new() { Timeout = 3000 }); }
                catch (TimeoutException) { }
            }
            (await names.InnerTextAsync()).ShouldContain("ada.clinic.test");
            var origin = page.GetByTestId("revoke-origin");
            (await origin.InnerTextAsync()).ShouldContain("ada@example.test");
            (await origin.InnerTextAsync()).ShouldContain("Lakeside Clinic");
            await ShotAsync(page, "certificate-search-3-revoke");

            // ---- One an operator issued says so, one from before says that, and a CA says nothing ----
            async Task SelectAsync(string certificate)
            {
                await OpenAsync($"/certificates?q={certificate}");
                await rows.Locator(".sg-row-open").ClickAsync();
                await page.WaitForURLAsync(url => url.Contains("?thumbprint="));
            }
            await SelectAsync("operator.clinic.test");
            await page.Locator("#cert-detail-panel").GetByTestId("certificate-origin-operator").WaitForAsync();
            await SelectAsync("before.clinic.test");
            await page.Locator("#cert-detail-panel").GetByTestId("certificate-origin-unknown").WaitForAsync();
            await page.Locator("#explorer-tree-scroll").GetByText("Clinic Trust CA").Last.ClickAsync(new() { Force = true });
            await page.Locator("#cert-detail-panel").GetByTestId("certificate-origin-unknown").WaitForAsync(new() { State = WaitForSelectorState.Detached });
            (await page.Locator("#cert-detail-panel").GetByText("Asked for by").CountAsync()).ShouldBe(0);
        }
        catch
        {
            await ShotAsync(page, "certificate-search-failure");
            throw;
        }
    }

    private static readonly string[] Everything =
        ["revoked.lab.test", "before.clinic.test", "operator.clinic.test", "ben.clinic.test", "ada.clinic.test"];

    /// <summary>Two trust domains with a CA each, and certificates that say different things of who asked for them.</summary>
    private static async Task<(int ClinicTrust, int LabTrust)> SeedAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        var now = DateTimeOffset.UtcNow;
        var minute = 0;

        void Add(TrustDomain trustDomain, params (string Name, Action<IssuedCertificate>? Change)[] certificates)
        {
            using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var caRequest = new CertificateRequest($"CN={trustDomain.Name} CA", caKey, HashAlgorithmName.SHA256);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var caCertificate = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddYears(5));
            var ca = new CaCertificate
            {
                TrustDomain = trustDomain, Name = $"{trustDomain.Name} CA", Subject = caCertificate.Subject, X509CertificatePem = caCertificate.ExportCertificatePem(),
                Thumbprint = caCertificate.Thumbprint, SerialNumber = caCertificate.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
                NotBefore = caCertificate.NotBefore.ToUniversalTime(), NotAfter = caCertificate.NotAfter.ToUniversalTime(),
            };
            foreach (var (name, change) in certificates)
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(name);
                request.CertificateExtensions.Add(san.Build());
                using var certificate = request.Create(caCertificate, now.AddHours(-1), now.AddDays(200), RandomNumberGenerator.GetBytes(12));
                var issued = new IssuedCertificate
                {
                    IssuingCaCertificate = ca, Name = name, Subject = certificate.Subject, SubjectAltNames = $"DNS:{name}", X509CertificatePem = certificate.ExportCertificatePem(),
                    Thumbprint = certificate.Thumbprint, SerialNumber = certificate.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
                    NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(), CreatedAt = now.UtcDateTime.AddMinutes(minute++ - 30),
                };
                change?.Invoke(issued);
                db.IssuedCertificates.Add(issued);
            }
        }

        var (clinic, lab) = (new TrustDomain { Name = "Clinic Trust" }, new TrustDomain { Name = "Lab Trust" });
        Add(clinic,
            ("ada.clinic.test", c => (c.IssuedThroughRa, c.RaRequesterId, c.ApiClientId, c.RaOrganizationId, c.RaRequestedFor) =
                (true, "user-ada", "api-scheduling", "org_lakeside", "front desk")),
            ("ben.clinic.test", c => (c.IssuedThroughRa, c.RaRequesterId) = (true, "user-ben")),
            ("operator.clinic.test", null),
            ("before.clinic.test", c => c.IssuedThroughRa = true));
        Add(lab, ("revoked.lab.test", c => (c.IsRevoked, c.RevokedAt, c.RevocationReason) = (true, DateTime.UtcNow, 4)));
        foreach (var (kind, id, name, owner) in new (RaPartyKind, string, string, string?)[]
                 {
                     (RaPartyKind.Person, "user-ada", "ada@example.test", null), (RaPartyKind.Person, "user-ben", "ben@example.test", null),
                     (RaPartyKind.ApiClient, "api-scheduling", "Scheduling App", "user-ada"), (RaPartyKind.Organization, "org_lakeside", "Lakeside Clinic", null),
                 })
            db.RaParties.Add(new RaParty { Kind = kind, PartyId = id, Name = name, OwnerPartyId = owner, UpdatedAt = DateTime.UtcNow });
        await db.SaveChangesAsync();
        return (clinic.Id, lab.Id);
    }

    private static async Task ShotAsync(IPage page, string name)
    {
        if (Environment.GetEnvironmentVariable("SIGYLL_UI_SCREENSHOTS") is { Length: > 0 } folder)
            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{name}.png"), FullPage = true });
    }

    private static async Task<string> CreateAdminAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        var user = new SigyllUser { UserName = AdminEmail, Email = AdminEmail, EmailConfirmed = true };
        (await users.CreateAsync(user, Password)).Succeeded.ShouldBeTrue();
        (await users.AddToRoleAsync(user, SigyllRoles.Admin)).Succeeded.ShouldBeTrue();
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
