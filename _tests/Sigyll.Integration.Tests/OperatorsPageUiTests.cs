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
/// The Operators page in a real browser: an Admin creates an operator, is refused when granting it KeyCustodian, and
/// is told before resetting a custodian's sign-in that the custodian loses the role.
/// <c>SIGYLL_UI_SCREENSHOTS</c> names a folder to save screenshots into.
/// </summary>
[Collection(UiTestCollection.Name)]
public class OperatorsPageUiTests
{
    private const string AdminEmail = "operators-ui-admin@sigyll.test";
    private const string Custodian = "operators-ui-custodian@sigyll.test";
    private const string Created = "operators-ui-created@sigyll.test";
    private const string Password = "Operators-ui-horse-1";

    [UiFact]
    public async Task KeyCustodian_IsRefusedToTheAdminWhoSetTheSignIn_AndLostOnAReset()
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
        var totpKey = await CreateAsync(factory.Services, AdminEmail, SigyllRoles.Admin);
        await CreateAsync(factory.Services, Custodian, SigyllRoles.KeyCustodian, SigyllRoles.Auditor);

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

            await page.GotoAsync("/admin/operators");
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await page.WaitForTimeoutAsync(2500);

            // Creating an operator: KeyCustodian is not among the roles.
            await page.Locator("fluent-button", new() { HasText = "New Operator" }).ClickAsync();
            var dialog = page.Locator("fluent-dialog", new() { HasText = "Initial password" });
            await dialog.Locator("fluent-text-input input").Nth(0).FillAsync(Created);
            await dialog.Locator("fluent-text-input input").Nth(2).FillAsync(Password);
            (await dialog.Locator("fluent-checkbox").CountAsync()).ShouldBe(SigyllRoles.All.Length - 1);
            await dialog.GetByText("another Admin grants it").WaitForAsync();
            await ShotAsync(page, "operators-1-new");
            // The password reaches the page when its box loses focus; Create is off until then.
            await dialog.Locator("fluent-text-input input").Nth(2).PressAsync("Tab");
            await dialog.Locator("fluent-button:not([disabled])", new() { HasText = "Create" }).ClickAsync();
            var row = page.Locator(".operators-table tr", new() { HasText = Created });
            await row.WaitForAsync();

            // Granting it to an account this Admin created is refused, with the reason.
            await row.Locator("fluent-button", new() { HasText = "Roles" }).ClickAsync();
            var roles = page.Locator("fluent-dialog", new() { HasText = $"Roles for {Created}" });
            await roles.Locator("fluent-checkbox").Last.ClickAsync();
            await roles.Locator("fluent-button", new() { HasText = "Save" }).ClickAsync();
            await page.GetByText("so another Admin must grant it KeyCustodian").First.WaitForAsync();
            await ShotAsync(page, "operators-2-refused");
            await roles.Locator("fluent-button", new() { HasText = "Cancel" }).ClickAsync();
            (await RolesAsync(factory.Services, Created)).ShouldBe([SigyllRoles.CaOperator]);

            // Both resets say beforehand that the custodian loses the role; then it happens.
            var custodian = page.Locator(".operators-table tr", new() { HasText = Custodian });
            await custodian.Locator("fluent-button", new() { HasText = "Set Password" }).ClickAsync();
            await page.Locator("#set-password-key-custodian").GetByText("will lose it now").WaitForAsync();
            await ShotAsync(page, "operators-3-set-password");
            await page.Locator("fluent-dialog", new() { HasText = "Set a new password for" })
                .Locator("fluent-button", new() { HasText = "Cancel" }).ClickAsync();

            await custodian.Locator("fluent-button", new() { HasText = "Reset 2nd factor" }).ClickAsync();
            var confirm = page.Locator("fluent-dialog", new() { HasText = "will lose it now" });
            await confirm.Locator("fluent-button", new() { HasText = "Reset" }).ClickAsync();
            await page.GetByText($"Second factor reset for '{Custodian}'").First.WaitForAsync();
            (await RolesAsync(factory.Services, Custodian)).ShouldBe([SigyllRoles.Auditor]);
            await ShotAsync(page, "operators-4-reset");
        }
        catch
        {
            await ShotAsync(page, "operators-failure");
            throw;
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

    private static async Task<IList<string>> RolesAsync(IServiceProvider services, string email)
    {
        using var scope = services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        return await users.GetRolesAsync((await users.FindByEmailAsync(email))!);
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
