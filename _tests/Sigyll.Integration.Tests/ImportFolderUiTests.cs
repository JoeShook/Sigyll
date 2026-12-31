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
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The Import page in a real browser with an import folder set: a path outside it is refused, what is in it is
/// listed and imported, and the audit trail has all of it. <c>SIGYLL_UI_SCREENSHOTS</c> names a folder to save
/// screenshots into.
/// </summary>
[Collection(UiTestCollection.Name)]
public class ImportFolderUiTests
{
    private const string AdminEmail = "import-ui-admin@sigyll.test";
    private const string Password = "Import-ui-horse-1";

    [UiFact]
    public async Task AnAdmin_ImportsFromTheImportFolder_AndNowhereElse()
    {
        await using var postgres = new PostgreSqlBuilder("postgres:18.7").WithDatabase("sigil").Build();
        await postgres.StartAsync();
        await FlywaySchema.ApplyAsync(postgres.GetConnectionString(), "sigil");

        var port = FreePort();
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
        Environment.SetEnvironmentVariable("ConnectionStrings__SigyllDb", postgres.GetConnectionString());
        Environment.SetEnvironmentVariable("KeyProtection__MasterKey", Convert.ToBase64String(new byte[32]));
        Environment.SetEnvironmentVariable("Auth__BootstrapAdmin__Email", "bootstrap@sigyll.test");
        Environment.SetEnvironmentVariable("Auth__BootstrapAdmin__Password", Password);
        var top = Directory.CreateTempSubdirectory("sigyll-import-ui-");
        var import = top.CreateSubdirectory("import");
        MakeRoot(import.CreateSubdirectory("Lab One").FullName, "Lab One Root");
        Environment.SetEnvironmentVariable("Import__Folder", import.FullName);

        await using var host = new WebApplicationFactory<Program>();
        await using var factory = host.WithWebHostBuilder(builder => builder.UseStaticWebAssets());
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();
        var totpKey = await CreateAsync(factory.Services, AdminEmail, SigyllRoles.Admin);

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });
        await using var context = await browser.NewContextAsync(new BrowserNewContextOptions
        {
            BaseURL = $"https://localhost:{port}",
            IgnoreHTTPSErrors = true,
            ViewportSize = new ViewportSize { Width = 1440, Height = 1000 },
        });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(30_000);
        try
        {
            await page.GotoAsync("/Account/Login");
            await page.Locator("input[name='Input.Email']").FillAsync(AdminEmail);
            await page.Locator("input[name='Input.Password']").FillAsync(Password);
            await page.Locator("input[name='Input.Password']").PressAsync("Enter");
            await page.Locator("input[name='Input.TwoFactorCode']").FillAsync(Totp.Code(totpKey));
            await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
            await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));

            await page.GotoAsync("/import");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await page.WaitForTimeoutAsync(2500);
            (await page.Locator("#import-folder").InnerTextAsync()).ShouldBe(import.FullName);

            await page.Locator("#import-path input").FillAsync(top.FullName);
            await page.Locator("#import-path input").PressAsync("Tab");
            await page.Locator("#import-scan").ClickAsync();
            await page.GetByText("That is not in the import folder").WaitForAsync();
            await ShotAsync(page, "import-folder-1-refused");

            await page.Locator("#import-path input").FillAsync("");
            await page.Locator("#import-path input").PressAsync("Tab");
            await page.Locator("input[type='password']").First.FillAsync(Password);
            await page.Locator("input[type='password']").First.PressAsync("Tab");
            await page.Locator("#import-scan").ClickAsync();
            await page.GetByText("Ready").WaitForAsync();
            await ShotAsync(page, "import-folder-2-scanned");
            await page.Locator("fluent-button", new() { HasText = "Import All" }).ClickAsync();
            await page.GetByText("1 item(s) imported").WaitForAsync();
            await ShotAsync(page, "import-folder-3-imported");

            await page.GotoAsync("/audit");
            await page.GetByText("0 items found, 0 imported").First.WaitForAsync();
            await page.GetByText("1 items found, 1 imported").First.WaitForAsync();
            await ShotAsync(page, "import-folder-4-audit");
        }
        catch
        {
            await ShotAsync(page, "import-folder-failure");
            throw;
        }
        finally
        {
            Environment.SetEnvironmentVariable("Import__Folder", null);
            top.Delete(recursive: true);
        }
    }

    private static async Task ShotAsync(IPage page, string name)
    {
        if (Environment.GetEnvironmentVariable("SIGYLL_UI_SCREENSHOTS") is { Length: > 0 } folder)
            await page.ScreenshotAsync(new() { Path = Path.Combine(folder, $"{name}.png"), FullPage = true });
    }

    private static async Task<string> CreateAsync(IServiceProvider services, string email, params string[] roles)
    {
        using var scope = services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        var user = new SigyllUser { UserName = email, Email = email, EmailConfirmed = true };
        (await users.CreateAsync(user, Password)).Succeeded.ShouldBeTrue();
        (await users.AddToRolesAsync(user, roles)).Succeeded.ShouldBeTrue();
        await users.ResetAuthenticatorKeyAsync(user);
        await users.SetTwoFactorEnabledAsync(user, true);
        return (await users.GetAuthenticatorKeyAsync(user))!;
    }

    private static void MakeRoot(string folder, string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllBytes(Path.Combine(folder, "root.p12"), root.Export(X509ContentType.Pkcs12, Password));
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
