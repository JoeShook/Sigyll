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
/// The post-quantum chain policy in a real browser: an Admin sets it on the Trust Domains page, the page refuses it
/// together with "Require CA keys held in an HSM", issuance then follows it, and the Certificate Explorer marks a
/// post-quantum certificate under a classical CA.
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
        await FlywaySchema.ApplyAsync(postgres.GetConnectionString(), "sigil");

        var port = FreePort();
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
        Environment.SetEnvironmentVariable("ConnectionStrings__SigyllDb", postgres.GetConnectionString());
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

            // ---- Trust Domains: set Refuse ----
            await page.GotoAsync("/trust-domains");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            var refuseRow = page.Locator("tr", new() { HasText = "PQC UI Refuse" });
            await refuseRow.WaitForAsync();
            await page.WaitForTimeoutAsync(1000);
            (await refuseRow.InnerTextAsync()).ShouldContain("Off");
            (await page.Locator("tr", new() { HasText = "PQC UI Warn" }).InnerTextAsync()).ShouldContain("Warn");

            await refuseRow.Locator("fluent-button", new() { HasText = "Edit" }).ClickAsync();
            var dialog = page.Locator("fluent-dialog", new() { HasText = "Edit Trust Domain" });
            var policy = dialog.Locator("fluent-select");
            await policy.WaitForAsync();
            await policy.ClickAsync();
            await dialog.Locator("fluent-option", new() { HasText = "Refuse:" }).ClickAsync();
            await page.WaitForTimeoutAsync(500);
            await Shot("1-edit-refuse");
            await dialog.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();

            await refuseRow.Filter(new() { HasText = "Required" }).WaitForAsync();
            await Shot("2-grid-required");
            (await PolicyOfAsync(factory.Services, refuse.TrustDomainId)).ShouldBe(PqcChainPolicy.Require);

            // Issuance now follows the policy the Admin set in the browser.
            var refused = await IssueAsync(factory.Services, refuse, refuse.MlDsaLeafProfileId, refuse.RsaRootId, "refused.example.com");
            refused.Success.ShouldBeFalse();
            refused.Error!.ShouldContain("'PQC UI Refuse RSA Root'");
            refused.Error!.ShouldContain("requires post-quantum chains");

            // ---- Refuse together with "Require CA keys held in an HSM" is blocked in the dialog ----
            await refuseRow.Locator("fluent-button", new() { HasText = "Edit" }).ClickAsync();
            await dialog.Locator("fluent-switch", new() { HasText = "Require CA keys held in an HSM" }).ClickAsync();
            var conflict = page.Locator("#pqc-hardware-conflict");
            await conflict.WaitForAsync();
            (await conflict.InnerTextAsync()).ShouldContain(PqcChainRule.HardwareConflict[..40]);
            (await dialog.Locator("fluent-button", new() { HasText = "Save" }).GetAttributeAsync("disabled")).ShouldNotBeNull();
            await page.WaitForTimeoutAsync(1000);
            await Shot("3-hsm-conflict");
            await dialog.Locator("fluent-button", new() { HasText = "Cancel" }).ClickAsync();

            // ---- Certificate Explorer: the mixed chain is marked ----
            var leafThumbprint = await ThumbprintAsync(factory.Services, mixedLeaf.EntityId!.Value);
            await page.GotoAsync($"/explorer/{warn.TrustDomainId}");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            var leafNode = page.Locator($"#tree-{leafThumbprint}");
            await leafNode.WaitForAsync();

            // The tree row is flagged too, with the reason in its tooltip; the RSA root itself is not.
            (await leafNode.Locator(".pqc-mixed-chain").GetAttributeAsync("title")).ShouldNotBeNull().ShouldContain("'PQC UI Warn RSA Root'");
            (await page.Locator("fluent-tree-item", new() { HasText = "PQC UI Warn RSA Root" }).First
                .Locator(":scope > .pqc-mixed-chain").CountAsync()).ShouldBe(0);
            await page.WaitForTimeoutAsync(1000);
            // The tree is prerendered; click until the live circuit selects the certificate.
            var warning = page.Locator(".chain-warning");
            for (var attempt = 0; attempt < 10 && !await warning.First.IsVisibleAsync(); attempt++)
            {
                // Selecting the selected item again raises no change, so go through the root.
                await page.Locator("fluent-tree-item", new() { HasText = "PQC UI Warn RSA Root" }).First
                    .ClickAsync(new() { Position = new Position { X = 120, Y = 10 } });
                await page.WaitForTimeoutAsync(500);
                await leafNode.ClickAsync(new() { Position = new Position { X = 120, Y = 10 } });
                try { await warning.First.WaitForAsync(new() { Timeout = 5000 }); }
                catch (TimeoutException) { }
            }
            await warning.First.WaitForAsync();
            (await warning.First.InnerTextAsync()).ShouldContain("'PQC UI Warn RSA Root'");
            await page.GetByText("Mixed chain: classical CA").First.WaitForAsync();
            await page.GetByText("ML-DSA-65").First.WaitForAsync();
            await page.GetByText("RSA 2048-bit").First.WaitForAsync();
            await page.GetByText("Mixed chain: classical CA").First.ScrollIntoViewIfNeededAsync();
            await page.WaitForTimeoutAsync(1000);
            await Shot("4-explorer-mixed-chain");

            // ---- Downloading the leaf's .p12 asks the Admin to confirm it's them first ----
            // Straight to the confirm page, with no "your role does not allow" on the way: watch for it across the navigation.
            await page.EvaluateAsync("""
                () => new MutationObserver(() => {
                    if (document.body.innerText.includes('does not allow')) sessionStorage.setItem('sawRoleError', '1');
                }).observe(document.body, { childList: true, subtree: true, characterData: true })
                """);
            await page.Locator("fluent-button[title='Download certificate + private key (.p12)']").ClickAsync();
            await page.WaitForURLAsync(url => url.Contains("/Account/Confirm", StringComparison.Ordinal));
            (await page.EvaluateAsync<string?>("() => sessionStorage.getItem('sawRoleError')")).ShouldBeNull();
            await page.Locator("input[name='Input.Code']").WaitForAsync();
            await Shot("5-confirm");

            await page.Locator("input[name='Input.Code']").FillAsync(Totp.Code(totpKey));
            await page.Locator("input[name='Input.Code']").PressAsync("Enter");

            // Back on the Explorer, the same certificate selected and the .p12 dialog open again.
            await page.WaitForURLAsync(url => url.Contains($"/explorer/{warn.TrustDomainId}", StringComparison.Ordinal));
            new Uri(page.Url).Query.ShouldContain(leafThumbprint);
            var downloadButton = page.Locator("fluent-dialog", new() { HasText = "Download .p12" })
                .Locator("fluent-button", new() { HasText = "Download" }).First;
            await downloadButton.WaitForAsync();
            await page.WaitForFunctionAsync("() => !location.search.includes('then=')");
            await Shot("6-p12-dialog-after-confirm");

            // And the file comes down.
            var download = await page.RunAndWaitForDownloadAsync(() => downloadButton.ClickAsync());
            download.SuggestedFilename.ShouldEndWith(".p12");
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
