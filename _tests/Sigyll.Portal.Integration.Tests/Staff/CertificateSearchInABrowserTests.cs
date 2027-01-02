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
using System.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Playwright;
using Sigyll.Portal.Data.Entities;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// The staff's Certificates page in a real browser: each control narrows the list and is kept in the address, Back
/// returns to the search before, and a row leads to everything of its organization and person and to API Certificates.
/// Runs with the pictures (<c>SIGYLL_LOOK_SHOTS</c>), which need the same browser.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class CertificateSearchInABrowserTests(PortalApp app)
{
    [PortalLookFact]
    public async Task Staff_NarrowTheListByEachControl_AndFollowARowsLinks()
    {
        await using var records = new CertificateSearchRecords(app);
        var t = records.Tag;
        var (ada, ben) = (await records.PersonAsync($"ada.{t}@example.test"), await records.PersonAsync($"ben.{t}@example.test"));
        var clinic = await records.OrganizationAsync($"Clinic {t}");
        var client = await records.AppAsync(ada, $"Scheduler {t}", clinic);
        var api = await records.ApiAsync(client, 4, clinic);
        var request = await records.RequestAsync(ben, 3, clinic);
        var revoked = await records.RequestAsync(ada, 2, null, r => r.Status = RequestStatus.Revoked);
        var acme = await records.AcmeAsync(null, 1);
        string[] everything = [acme, revoked, request, api];

        var port = FreePort();
        await using var factory = app.Factory.WithWebHostBuilder(builder => builder.UseStaticWebAssets());
        factory.UseKestrel(options => options.ListenLocalhost(port, listen => listen.UseHttps()));
        factory.StartServer();
        var email = $"search-{Guid.NewGuid():N}@example.test";
        var totp = (await app.CreateUserAsync(email, authenticator: true, roles: "RA"))!;

        using var playwright = await Playwright.CreateAsync();
        await using var chromium = await playwright.Chromium.LaunchAsync(new() { Headless = true });
        await using var context = await chromium.NewContextAsync(new()
        {
            BaseURL = $"https://localhost:{port}", IgnoreHTTPSErrors = true, ViewportSize = new ViewportSize { Width = 1440, Height = 1000 },
        });
        var page = await context.NewPageAsync();
        page.SetDefaultTimeout(30_000);
        await page.GotoAsync("/Account/Login");
        await page.Locator("[id='Input.Email']").FillAsync(email);
        await page.Locator("[id='Input.Password']").FillAsync(PortalApp.Password);
        await page.Locator("[id='Input.Password']").PressAsync("Enter");
        await page.Locator("[id='Input.TwoFactorCode']").FillAsync(Totp.Code(totp));
        await page.Locator("[id='Input.TwoFactorCode']").PressAsync("Enter");
        await page.WaitForURLAsync(url => !url.Contains("/Account/", StringComparison.OrdinalIgnoreCase));

        var rows = page.GetByTestId("certificates-row");
        var text = page.GetByTestId("certificates-search").Locator("input");
        string? Asked(string name) => HttpUtility.ParseQueryString(new Uri(page.Url).Query)[name];
        Task ShouldListAsync(params string[] serials) => Assertions.Expect(rows.Locator("code")).ToHaveTextAsync(serials);
        Task AtAsync(string pathAndQuery) => page.WaitForURLAsync(url => new Uri(url).PathAndQuery == pathAndQuery);
        async Task OpenAsync(string address)
        {
            await page.GotoAsync(address);
            await page.WaitForTimeoutAsync(2500);   // the page is drawn again when its circuit starts
        }
        // One control at a time from this test's own certificates, and back to them.
        async Task NarrowAsync(string control, string label, string parameter, string value, params string[] serials)
        {
            var choice = page.GetByTestId($"certificates-{control}");
            await choice.SelectOptionAsync(new SelectOptionValue { Label = label });
            await page.WaitForURLAsync(_ => Asked(parameter) == value && Asked("q") == t);
            await ShouldListAsync(serials);
            await page.GoBackAsync();
            await AtAsync($"/ra/certificates?q={t}");
            await ShouldListAsync(everything);
            (await choice.InputValueAsync()).ShouldBeOneOf("", "Any");
        }

        // The menu leads there; text is searched for by Enter and by the button.
        await page.WaitForTimeoutAsync(2000);
        await page.Locator("a[href='ra/certificates']").First.ClickAsync();
        await AtAsync("/ra/certificates");
        await OpenAsync("/ra/certificates");
        (await page.GetByTestId("certificates-search-clear").CountAsync()).ShouldBe(0);
        await text.FillAsync(t);
        await text.PressAsync("Enter");
        await AtAsync($"/ra/certificates?q={t}");
        await ShouldListAsync(everything);
        await Assertions.Expect(page.GetByTestId("certificates-count")).ToContainTextAsync("4 certificates, newest first.");

        await NarrowAsync("organization", $"Clinic {t}", "org", $"{clinic}", request, api);
        await NarrowAsync("person", $"ada.{t}@example.test", "person", ada, revoked, api);
        await NarrowAsync("source", "By an app (API)", "how", "api", api);
        await NarrowAsync("source", "On these pages", "how", "request", revoked, request);
        await NarrowAsync("source", "By ACME", "how", "acme", acme);
        await NarrowAsync("state", "Revoked", "revoked", "revoked", revoked);
        await NarrowAsync("state", "Not revoked", "revoked", "notrevoked", acme, request, api);

        // Together; a reload shows the same search, in the controls too.
        await page.GetByTestId("certificates-person").SelectOptionAsync(ada);
        await ShouldListAsync(revoked, api);
        await page.GetByTestId("certificates-source").SelectOptionAsync("Request");
        await ShouldListAsync(revoked);
        (Asked("q"), Asked("person"), Asked("how")).ShouldBe((t, ada, "request"));
        await OpenAsync(page.Url);
        await ShouldListAsync(revoked);
        (await text.InputValueAsync()).ShouldBe(t);
        (await page.GetByTestId("certificates-person").InputValueAsync()).ShouldBe(ada);
        (await page.GetByTestId("certificates-source").InputValueAsync()).ShouldBe("Request");

        // None, by the button; then Clear takes everything off.
        await text.FillAsync($"none-{t}");
        await page.GetByTestId("certificates-search-go").ClickAsync();
        await Assertions.Expect(page.GetByTestId("certificates-none")).ToHaveTextAsync("No certificate matches.");
        await page.GetByTestId("certificates-search-clear").ClickAsync();
        await AtAsync("/ra/certificates");
        await Assertions.Expect(text).ToHaveValueAsync("");
        await Assertions.Expect(page.GetByTestId("certificates-person")).ToHaveValueAsync("");
        await Assertions.Expect(page.GetByTestId("certificates-source")).ToHaveValueAsync("Any");

        // A row's organization and person lead to everything of theirs, its app to the certificate on API Certificates.
        await OpenAsync($"/ra/certificates?q={api}");
        await rows.GetByTestId("certificates-row-organization").ClickAsync();
        await AtAsync($"/ra/certificates?org={clinic}");
        await ShouldListAsync(request, api);
        await rows.Filter(new() { HasText = api }).GetByTestId("certificates-row-person").ClickAsync();
        await AtAsync($"/ra/certificates?person={ada}");
        await ShouldListAsync(revoked, api);
        await rows.Filter(new() { HasText = api }).GetByRole(AriaRole.Link, new() { Name = $"Scheduler {t}" }).ClickAsync();
        await AtAsync($"/ra/api-certificates?q={api}");
        await Assertions.Expect(page.GetByTestId("api-certificate-row")).ToHaveCountAsync(1);
        await Assertions.Expect(page.GetByTestId("api-certificate-row")).ToContainTextAsync(api);
        await Assertions.Expect(page.GetByTestId("api-certificates-search").Locator("input")).ToHaveValueAsync(api);
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
