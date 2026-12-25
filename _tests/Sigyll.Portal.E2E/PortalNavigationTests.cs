#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Playwright;
using Xunit.Abstractions;

namespace Sigyll.Portal.E2E;

/// <summary>What a person sees between pressing a link in the portal and the page arriving.</summary>
public class PortalNavigationTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    private const string Bar = ".nav-progress";

    [PortalFact]
    public async Task APageThatTakesAWhile_ShowsItIsOnItsWay_UntilItArrives()
    {
        var page = await browser.NewPageAsync();
        try
        {
            await page.GotoAsync("/");
            await Assertions.Expect(page.Locator(Bar)).ToBeHiddenAsync();

            // The next page is held back, as a slow server would hold it.
            var arrive = new TaskCompletionSource();
            await page.RouteAsync("**/Account/Login*", async route =>
            {
                await arrive.Task;
                await route.ContinueAsync();
            });

            await page.GetByTestId("portal-sign-in").First.ClickAsync();
            await Assertions.Expect(page.Locator(Bar)).ToBeVisibleAsync();

            arrive.SetResult();
            // The login address, or with a sign-in provider the provider's own page, which the address leads straight to.
            await page.WaitForURLAsync(url => !new Uri(url).AbsolutePath.Equals("/", StringComparison.Ordinal));
            await page.WaitForLoadStateAsync();
            await Assertions.Expect(page.Locator(Bar)).ToBeHiddenAsync();
        }
        catch
        {
            output.WriteLine($"Trace: {await BrowserFixture.SaveTraceAsync(page, nameof(APageThatTakesAWhile_ShowsItIsOnItsWay_UntilItArrives))}");
            throw;
        }
        finally
        {
            await page.Context.DisposeAsync();
        }
    }
}
