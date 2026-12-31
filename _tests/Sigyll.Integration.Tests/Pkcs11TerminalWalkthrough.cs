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
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

/// <summary>
/// Skipped unless asked for: <c>SIGYLL_WALKTHROUGH=1</c>, and <c>SIGYLL_TEST_PKCS11_LIB</c> naming SoftHSM or the relay
/// client in front of it. <c>tools/walkthroughs/run-pkcs11-terminal.ps1</c> sets everything up.
/// </summary>
public sealed class WalkthroughFactAttribute : FactAttribute
{
    public WalkthroughFactAttribute()
    {
        var library = Environment.GetEnvironmentVariable("SIGYLL_TEST_PKCS11_LIB");
        if (Environment.GetEnvironmentVariable("SIGYLL_WALKTHROUGH") != "1")
            Skip = "A browser walkthrough; set SIGYLL_WALKTHROUGH=1 (tools/walkthroughs/run-pkcs11-terminal.ps1 does).";
        else if (string.IsNullOrEmpty(library) || !File.Exists(library))
            Skip = "Set SIGYLL_TEST_PKCS11_LIB to SoftHSM or the relay client in front of it.";
    }
}

/// <summary>
/// Drives the PKCS #11 terminal in a real browser, the way an Admin uses it: sign in, open the terminal, load the
/// library, look at the token, log in with the PIN, list objects, run the self-test, log out. A regression test of
/// the page end to end, and, run headed and slowed down with a video, a demonstration of it.
///
/// It runs its own Sigyll (over its own PostgreSQL in Docker, on a free local HTTPS port), its own throwaway SoftHSM
/// token with made-up PINs, and its own Admin, so it never touches a running Sigyll or a real token.
///
/// <list type="bullet">
/// <item><c>SIGYLL_WALKTHROUGH_HEADLESS=1</c>: no visible browser (default: visible)</item>
/// <item><c>SIGYLL_WALKTHROUGH_SLOWMO</c>: milliseconds added to every browser action (default 250)</item>
/// <item><c>SIGYLL_WALKTHROUGH_PAUSE</c>: milliseconds to wait after each command's output appears (default 2500)</item>
/// <item><c>SIGYLL_WALKTHROUGH_TYPING</c>: milliseconds between typed keys (default 90)</item>
/// <item><c>SIGYLL_WALKTHROUGH_VIDEO</c>: folder to record a video into (default: no video)</item>
/// </list>
/// </summary>
public class Pkcs11TerminalWalkthrough
{
    private const string AdminEmail = "walkthrough-admin@sigyll.test";
    private const string Password = "Walkthrough-horse-battery-1";

    private static int Setting(string name, int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable(name), out var value) ? value : fallback;

    [WalkthroughFact]
    public async Task AnAdmin_InspectsATokenAndRunsTheSelfTest()
    {
        var library = Environment.GetEnvironmentVariable("SIGYLL_TEST_PKCS11_LIB")!;
        var headless = Environment.GetEnvironmentVariable("SIGYLL_WALKTHROUGH_HEADLESS") == "1";
        var slowMo = Setting("SIGYLL_WALKTHROUGH_SLOWMO", 250);
        var pause = Setting("SIGYLL_WALKTHROUGH_PAUSE", 2500);
        var typing = Setting("SIGYLL_WALKTHROUGH_TYPING", 90);
        var videoDir = Environment.GetEnvironmentVariable("SIGYLL_WALKTHROUGH_VIDEO");

        using var token = DemoToken.Create(library);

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
        Environment.SetEnvironmentVariable("Pkcs11__TerminalLibraries__0__Name", "softhsm");
        Environment.SetEnvironmentVariable("Pkcs11__TerminalLibraries__0__Path", library);

        // Production settings, but with the static web assets (blazor.web.js, scoped CSS) served from the build
        // output, as a published app would serve them from wwwroot.
        await using var host = new WebApplicationFactory<Program>();
        await using var factory = host.WithWebHostBuilder(builder => builder.UseStaticWebAssets());
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();
        var baseUrl = $"https://localhost:{port}";
        var totpKey = await CreateAdminAsync(factory.Services);

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
        {
            Headless = headless,
            SlowMo = slowMo,
        });
        var context = await browser.NewContextAsync(new BrowserNewContextOptions
        {
            BaseURL = baseUrl,
            IgnoreHTTPSErrors = true,
            ViewportSize = new ViewportSize { Width = 1440, Height = 900 },
            RecordVideoDir = string.IsNullOrEmpty(videoDir) ? null : videoDir,
            RecordVideoSize = string.IsNullOrEmpty(videoDir) ? null : new RecordVideoSize { Width = 1440, Height = 900 },
            // Captions are added from the test through the DevTools protocol; Sigyll's CSP rightly forbids inline script.
            BypassCSP = true,
        });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(60_000);
        var walk = new Walk(page, pause, typing);

        try
        {
            // Sign in
            await page.GotoAsync("/Account/Login");
            await walk.CaptionAsync("Sign in to the Sigyll admin as an operator with the Admin role.");
            await page.Locator("input[name='Input.Email']").PressSequentiallyAsync(AdminEmail, new() { Delay = typing });
            await page.Locator("input[name='Input.Password']").PressSequentiallyAsync(Password, new() { Delay = typing / 2 });
            await page.Locator("input[name='Input.Password']").PressAsync("Enter");
            await page.Locator("input[name='Input.TwoFactorCode']").WaitForAsync();
            await walk.CaptionAsync("Enter the code from the authenticator app.");
            await page.Locator("input[name='Input.TwoFactorCode']").PressSequentiallyAsync(Totp.Code(totpKey), new() { Delay = typing });
            await page.Locator("input[name='Input.TwoFactorCode']").PressAsync("Enter");
            await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));

            // Open the terminal from the menu
            await walk.CaptionAsync("PKCS #11 Terminal is in the Admin part of the menu.");
            var navLink = page.GetByRole(AriaRole.Link, new() { Name = "PKCS #11 Terminal" });
            await navLink.HoverAsync();
            await page.WaitForTimeoutAsync(pause / 2);
            await navLink.ClickAsync();
            await page.WaitForURLAsync("**/admin/pkcs11");
            await walk.WaitForTerminalAsync();
            await walk.CaptionAsync("A command line onto the PKCS #11 libraries in configuration. It only looks: it never initializes a token or sets a PIN.");

            await walk.RunAsync("help", "Commands:", "help lists the commands.");
            await walk.RunAsync("libraries", "softhsm", "libraries: only these can be loaded. Loading a library runs its code inside Sigyll, so a typed path is refused.");
            await walk.RunAsync("use softhsm", "Cryptoki version", "use loads a library and shows what it reports.");
            await walk.RunAsync("slots", $"'{token.Label}'", "slots lists the slots and the tokens in them, numbered from 0.");
            await walk.RunAsync($"token {token.Label}", "user PIN initialized", "token shows a token's details, its flags and any PIN warnings. A slot is its number or its token label.");
            await walk.RunAsync($"mechanisms {token.Label}", "CKM_ECDSA", "mechanisms lists what the token can do, with key sizes.");
            await walk.RunAsync($"objects {token.Label}", "Public objects", "objects before logging in shows only public objects. This token is empty.");

            // Log in: the PIN goes into a masked field and is cleared once submitted.
            await walk.TypeCommandAsync($"login {token.Label}", "login asks for the user PIN in a masked field. It is never stored, logged, echoed or audited.");
            var pin = page.Locator("input[type='password']");
            await pin.WaitForAsync();
            await page.WaitForTimeoutAsync(pause / 2);
            await pin.PressSequentiallyAsync(token.UserPin, new() { Delay = typing });
            await page.WaitForTimeoutAsync(pause / 2);
            await pin.PressAsync("Enter");
            await walk.WaitForOutputAsync("as the user.");
            await page.WaitForTimeoutAsync(pause);

            await walk.RunAsync("selftest all", "Self-test RSA 2048", "selftest makes a temporary key, checks it can never leave the token, signs, verifies the signature in Sigyll, and destroys the key.",
                waitFor: "destroyed the temporary key", count: 3, extraPause: pause);
            await walk.RunAsync("objects", "Objects on", "objects again: the self-test left nothing behind.");
            await walk.RunAsync("status", "Logged in:", "status shows the library and login in use.");
            await walk.RunAsync("logout", "Closed the session", "logout closes the terminal's session.");
            await walk.CaptionAsync("Every login and self-test is in the Audit Trail. Done.");
            await page.WaitForTimeoutAsync(pause);

            var output = await page.Locator(".pk-terminal").InnerTextAsync();
            output.ShouldNotContain(token.UserPin);
            (await page.Locator(".pk-error").CountAsync()).ShouldBe(0, output);
            output.Split("signature verified").Length.ShouldBe(4);
        }
        finally
        {
            await context.CloseAsync();
            if (!string.IsNullOrEmpty(videoDir) && page.Video != null)
            {
                var target = Path.Combine(videoDir, $"pkcs11-terminal-{DateTime.Now:yyyyMMdd-HHmmss}.webm");
                await page.Video.SaveAsAsync(target);
                await page.Video.DeleteAsync();
                Console.WriteLine($"Video: {target}");
            }
        }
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

    /// <summary>Types into the terminal like a person, with a caption over the page saying what is happening.</summary>
    private sealed class Walk(IPage page, int pause, int typing)
    {
        private ILocator Input => page.Locator("input[aria-label='PKCS #11 command']");

        public async Task WaitForTerminalAsync()
        {
            await Input.WaitForAsync();
            // The page is prerendered; wait until the circuit is live and the input takes commands.
            await page.WaitForFunctionAsync("() => window.Blazor !== undefined");
            await page.WaitForTimeoutAsync(1000);
        }

        public async Task CaptionAsync(string text)
        {
            await page.EvaluateAsync(@"text => {
                let c = document.getElementById('walkthrough-caption');
                if (!c) {
                    c = document.createElement('div');
                    c.id = 'walkthrough-caption';
                    c.style.cssText = 'position:fixed;left:50%;top:58px;transform:translateX(-50%);max-width:60%;z-index:99999;'
                        + 'background:rgba(0,90,158,0.95);color:#fff;font:600 18px Segoe UI,sans-serif;padding:12px 20px;'
                        + 'border-radius:8px;box-shadow:0 4px 16px rgba(0,0,0,0.4);pointer-events:none;text-align:center';
                    document.body.appendChild(c);
                }
                c.textContent = text;
            }", text);
            await page.WaitForTimeoutAsync(pause);
        }

        public async Task TypeCommandAsync(string command, string caption)
        {
            await CaptionAsync(caption);
            await Input.ClickAsync();
            await Input.PressSequentiallyAsync(command, new() { Delay = typing });
            await page.WaitForTimeoutAsync(pause / 4);
            await Input.PressAsync("Enter");
        }

        public async Task RunAsync(string command, string expect, string caption, string? waitFor = null, int count = 1, int extraPause = 0)
        {
            var before = await page.Locator(".pk-line").CountAsync();
            await TypeCommandAsync(command, caption);
            await WaitForOutputAsync(waitFor ?? expect, count, before);
            (await page.Locator(".pk-terminal").InnerTextAsync()).ShouldContain(expect);
            await page.WaitForTimeoutAsync(pause + extraPause);
        }

        public async Task WaitForOutputAsync(string text, int count = 1, int fromLine = 0) =>
            await page.WaitForFunctionAsync(
                @"([text, count, from]) => {
                    const lines = [...document.querySelectorAll('.pk-line')].slice(from);
                    return lines.filter(l => l.textContent.includes(text)).length >= count
                        && !document.querySelector('.pk-input[disabled]');
                }",
                new object[] { text, count, fromLine });
    }

    /// <summary>
    /// A throwaway SoftHSM token with made-up PINs. Only an uninitialized SoftHSM slot is ever initialized: a hardware
    /// token reached through the same library is left alone.
    /// </summary>
    private sealed class DemoToken : IDisposable
    {
        // Held for the life of the run: if the wrapper were collected it would finalise the library under the terminal.
        private static IPkcs11Library? Kept;

        public string Label { get; } = "walkthrough-" + Guid.NewGuid().ToString("N")[..6];
        public string UserPin { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(4));

        public static DemoToken Create(string libraryPath)
        {
            var token = new DemoToken();
            Sigyll.Pkcs11.NativeLibraryNames.Register();
            var soPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
            var factories = new Pkcs11InteropFactories();
            var library = Kept = factories.Pkcs11LibraryFactory.LoadPkcs11Library(factories, libraryPath, AppType.MultiThreaded);
            var free = library.GetSlotList(SlotsType.WithTokenPresent).FirstOrDefault(slot =>
            {
                var info = slot.GetTokenInfo();
                return !info.TokenFlags.TokenInitialized
                    && (info.ManufacturerId.Contains("SoftHSM", StringComparison.OrdinalIgnoreCase)
                        || info.Model.Contains("SoftHSM", StringComparison.OrdinalIgnoreCase));
            }) ?? throw new InvalidOperationException("No uninitialized SoftHSM slot. The walkthrough only initializes SoftHSM.");
            free.InitToken(soPin, token.Label);
            var slot = library.GetSlotList(SlotsType.WithTokenPresent).First(s => s.GetTokenInfo().Label.Trim() == token.Label);
            using (var session = slot.OpenSession(SessionType.ReadWrite))
            {
                session.Login(CKU.CKU_SO, soPin);
                session.InitPin(token.UserPin);
                session.Logout();
            }
            // The library stays initialised: the terminal shares this process's copy (finalising it would end the
            // terminal's sessions too).
            return token;
        }

        public void Dispose() { }
    }
}
