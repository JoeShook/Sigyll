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
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Sigyll.Portal.Components.Account;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>
/// The session limits as a browser meets them: the page's script and its live connection to the portal. The test moves
/// the portal's clock and the browser's together. Runs with the pictures (<c>SIGYLL_LOOK_SHOTS</c>), which need the
/// same browser.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class SessionInABrowserTests(PortalApp app)
{
    [PortalLookFact]
    public async Task AnOpenPage_StaysWhileInUse_AndLeavesWhenNot()
    {
        var clock = new TestClock();
        var port = FreePort();
        await using var factory = app.Factory.WithWebHostBuilder(host =>
        {
            host.UseStaticWebAssets();
            host.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock));
        });
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();

        using var playwright = await Playwright.CreateAsync();
        await using var chromium = await playwright.Chromium.LaunchAsync(new() { Headless = true });

        // Idle in every window: each leaves by itself, with no hand on it.
        var idle = await SignInAsync(chromium, port, clock);
        var first = await OpenAsync(idle, "/requests");
        var second = await OpenAsync(idle, "/requests/new");
        await AdvanceAsync(idle, clock, 20);
        var kept = second.WaitForRequestFinishedAsync(new() { Predicate = r => r.Url.EndsWith(PortalSession.KeepAlivePath) });
        await second.Mouse.MoveAsync(200, 300);
        (await (await kept).ResponseAsync())!.Status.ShouldBe((int)HttpStatusCode.NoContent);
        await AdvanceAsync(idle, clock, 20);
        await first.WaitForTimeoutAsync(20_000);   // the script looks every 15 seconds
        new Uri(first.Url).AbsolutePath.ShouldBe("/requests");   // the other window's activity counts for this one
        await AdvanceAsync(idle, clock, 11);
        await Task.WhenAll(LeavesAsync(first), LeavesAsync(second));
        await Assertions.Expect(first.GetByTestId("session-ended")).ToContainTextAsync("There was no activity for 30 minutes");
        (await first.GetByTestId("session-sign-in").GetAttributeAsync("href")).ShouldBe("Account/Login?ReturnUrl=%2Frequests");
        await first.GetByTestId("session-sign-in").ClickAsync();
        await first.Locator("[id='Input.Password']").WaitForAsync();
        await idle.CloseAsync();

        // The first movement after a computer wakes does not bring an idle session back.
        var woken = await SignInAsync(chromium, port, clock);
        var page = await OpenAsync(woken, "/requests");
        await AdvanceAsync(woken, clock, 31);
        await page.Mouse.MoveAsync(200, 300);
        await LeavesAsync(page, 5_000);
        await woken.CloseAsync();

        // Without the script's help, a click on a page whose session is over is not carried out.
        var scriptless = await SignInAsync(chromium, port, clock);
        page = await OpenAsync(scriptless, "/requests");
        await page.EvaluateAsync("() => document.querySelector('meta[name=\"sigyll-idle-minutes\"]').remove()");
        clock.Advance(TimeSpan.FromMinutes(31));
        await page.Locator(".app-header fluent-button").First.ClickAsync();   // the theme button, on every page
        await LeavesAsync(page, 5_000);
        await Assertions.Expect(page.GetByTestId("session-ended")).ToContainTextAsync("There was no activity for 30 minutes");
        await scriptless.CloseAsync();

        // Nor does such a page need a click: the portal's own look at it, once a real minute, sends it away.
        var untouched = await SignInAsync(chromium, port, clock);
        page = await OpenAsync(untouched, "/requests");
        await page.EvaluateAsync("() => document.querySelector('meta[name=\"sigyll-idle-minutes\"]').remove()");
        clock.Advance(TimeSpan.FromMinutes(31));
        await LeavesAsync(page, 75_000);
        await untouched.CloseAsync();
    }

    private static async Task<IPage> OpenAsync(IBrowserContext context, string path)
    {
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(60_000);
        await page.GotoAsync(path);
        await page.WaitForTimeoutAsync(2000);   // its live connection starts
        return page;
    }

    private static Task LeavesAsync(IPage page, float within = 25_000) =>
        page.WaitForURLAsync(url => new Uri(url).AbsolutePath == PortalSession.ExpiredPath, new() { Timeout = within });

    /// <summary>Moves both clocks. The browser's timers go on in real time; only what it reads as the time changes.</summary>
    private static async Task AdvanceAsync(IBrowserContext context, TestClock clock, int minutes)
    {
        clock.Advance(TimeSpan.FromMinutes(minutes));
        await context.Clock.SetFixedTimeAsync(clock.GetUtcNow().UtcDateTime);
    }

    private async Task<IBrowserContext> SignInAsync(IBrowser chromium, int port, TestClock clock)
    {
        var email = $"browser-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var context = await chromium.NewContextAsync(new() { BaseURL = $"https://localhost:{port}", IgnoreHTTPSErrors = true });
        await context.Clock.SetFixedTimeAsync(clock.GetUtcNow().UtcDateTime);
        var page = await context.NewPageAsync();
        await page.GotoAsync("/Account/Login");
        await page.Locator("[id='Input.Email']").FillAsync(email);
        await page.Locator("[id='Input.Password']").FillAsync(PortalApp.Password);
        await page.Locator("[id='Input.Password']").PressAsync("Enter");
        await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));
        await page.CloseAsync();
        return context;
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
