#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Playwright;

namespace Sigyll.Portal.E2E;

/// <summary>One Chromium for the tests in a class. Each test gets a context of its own, so no session carries over.</summary>
public sealed class BrowserFixture : IAsyncLifetime
{
    private IPlaywright? _playwright;
    private IBrowser? _browser;

    public async Task InitializeAsync()
    {
        if (E2ESettings.PortalUrl is null)
            return;

        _playwright = await Playwright.CreateAsync();
        _browser = await _playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = !E2ESettings.Headed });
    }

    /// <summary>A new context and page for one test, traced; <see cref="SaveTraceAsync"/> keeps the trace of a failure.</summary>
    public async Task<IPage> NewPageAsync()
    {
        var context = await _browser!.NewContextAsync(new BrowserNewContextOptions
        {
            BaseURL = E2ESettings.PortalUrl,
            // A portal and accounts server on a developer's machine serve the ASP.NET development certificate.
            IgnoreHTTPSErrors = true,
            ViewportSize = new ViewportSize { Width = 1440, Height = 900 },
        });
        await context.Tracing.StartAsync(new TracingStartOptions { Screenshots = true, Snapshots = true });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(30_000);
        return page;
    }

    /// <summary>Keeps what the browser did, to open with <c>playwright show-trace</c>. It can hold what was typed: passwords and codes.</summary>
    public static async Task<string> SaveTraceAsync(IPage page, string test)
    {
        Directory.CreateDirectory(E2ESettings.TraceFolder);
        var path = Path.Combine(E2ESettings.TraceFolder, $"{test}-{DateTime.UtcNow:yyyyMMdd-HHmmss}.zip");
        await page.Context.Tracing.StopAsync(new TracingStopOptions { Path = path });
        return path;
    }

    public async Task DisposeAsync()
    {
        if (_browser is not null)
            await _browser.DisposeAsync();
        _playwright?.Dispose();
    }
}
