#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.RegularExpressions;
using Sigyll.Portal.Data.Entities;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// The staff's Certificates page as the server sends it: the address alone decides what is listed, and each row says
/// who is behind its certificate and leads to everything of theirs. What happens in the page is in
/// <see cref="CertificateSearchInABrowserTests"/>.
/// </summary>
[Collection(PortalAppCollection.Name)]
public partial class CertificateSearchPageTests(PortalApp app)
{
    private const string Certificates = "/ra/certificates";

    [Fact]
    public async Task ThePage_IsForStaffWhoSignedInWithASecondFactor()
    {
        using var stranger = app.Browser();
        (await Browser.GetAsync(stranger, Certificates)).Url.AbsolutePath.ShouldBe("/Account/Login");

        using var requester = await CertificateSearchRecords.SignedInAsync(app, authenticator: false);
        (await Browser.GetAsync(requester, Certificates)).Url.AbsolutePath.ShouldBe("/Account/AccessDenied");
        (await Browser.GetAsync(requester, "/requests")).Html.ShouldNotContain("href=\"ra/certificates\"");

        // Staff who have no second factor yet are sent to set one up.
        using var half = await CertificateSearchRecords.SignedInAsync(app, authenticator: false, "RA");
        (await Browser.GetAsync(half, Certificates)).PathAndQuery.ShouldBe("/Account/Manage/TwoFactorAuthentication?required=1");

        foreach (var role in new[] { "RA", "PortalAdmin" })
        {
            using var staff = await CertificateSearchRecords.SignedInAsync(app, authenticator: true, role);
            var page = await Browser.GetAsync(staff, Certificates);
            (page.Status, page.Url.AbsolutePath).ShouldBe((HttpStatusCode.OK, Certificates));
            page.Html.ShouldContain("href=\"ra/certificates\"");   // in the menu
            page.Html.ShouldContain("certificates-organization");
        }
    }

    [Fact]
    public async Task TheAddress_DecidesWhatIsListed_AndEachRowSaysWhoIsBehindIt()
    {
        await using var records = new CertificateSearchRecords(app);
        var t = records.Tag;
        var (ada, ben, gone) = (await records.PersonAsync($"ada.{t}@example.test"), await records.PersonAsync($"ben.{t}@example.test"), await records.PersonAsync($"gone.{t}@example.test"));
        var (clinic, closed) = (await records.OrganizationAsync($"Clinic <b>{t}</b>"), await records.OrganizationAsync($"Closed {t}"));
        var client = await records.AppAsync(ada, $"Scheduler <i>{t}</i>");
        var api = await records.ApiAsync(client, 5, clinic, c => c.Requester = "the <u>front</u> desk");
        var revoked = await records.ApiAsync(client, 4, null, c => c.Status = ApiCertificateStatus.Revoked);
        var request = await records.RequestAsync(ben, 3, null, r => r.CertificatePem = CertificateSearchRecords.Pem(DateTimeOffset.UtcNow.AddDays(-2)));
        var orphan = await records.RequestAsync(gone, 2, closed);
        var acme = await records.AcmeAsync(null, 1);
        await records.DeletePersonAsync(gone);
        await records.DeleteOrganizationAsync(closed);
        using var browser = await CertificateSearchRecords.SignedInAsync(app, authenticator: true, "RA");

        async Task<Dictionary<string, string>> RowsAsync(string query)
        {
            var page = await Browser.GetAsync(browser, $"{Certificates}?{query}");
            page.Status.ShouldBe(HttpStatusCode.OK, query);
            return Rows().Matches(page.Html).Select(m => m.Groups[1].Value).ToDictionary(r => Serial().Match(r).Groups[1].Value);
        }
        async Task ShouldListAsync(string query, params string[] serials) => (await RowsAsync(query)).Keys.ToArray().ShouldBe(serials, query);

        await ShouldListAsync($"q={t}", acme, orphan, request, revoked, api);
        await ShouldListAsync($"q={t}&how=api", revoked, api);
        await ShouldListAsync($"q={t}&how=request", orphan, request);
        await ShouldListAsync($"q={t}&how=ACME", acme);
        await ShouldListAsync($"q={t}&revoked=revoked", revoked);
        await ShouldListAsync($"q={t}&revoked=notrevoked&how=api", api);
        await ShouldListAsync($"org={clinic}", api);
        await ShouldListAsync($"person={ada}", revoked, api);
        await ShouldListAsync($"person={ada}&org={clinic}&how=api&revoked=notrevoked&q=scheduler", api);
        // What is none of the choices is no choice made.
        await ShouldListAsync($"q={t}&how=post&revoked=maybe", acme, orphan, request, revoked, api);
        await ShouldListAsync($"q={t}&how=7&revoked=7", acme, orphan, request, revoked, api);
        await ShouldListAsync($"q={t}&org=clinic", acme, orphan, request, revoked, api);

        var rows = await RowsAsync($"q={t}");
        static string Text(string html) => WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]+>", " "));
        static string Link(string row, string testId) =>
            WebUtility.HtmlDecode(Regex.Match(row, $"<a href=\"([^\"]*)\"[^>]*data-testid=\"{testId}\"").Groups[1].Value);

        new Uri(Link(rows[api], "certificates-row-organization")).PathAndQuery.ShouldBe($"{Certificates}?org={clinic}");
        new Uri(Link(rows[api], "certificates-row-person")).PathAndQuery.ShouldBe($"{Certificates}?person={ada}");
        rows[api].ShouldContain($"href=\"ra/api-certificates?q={api}\"");
        rows[api].ShouldNotContain("<b>");   // names are text, never markup
        rows[api].ShouldNotContain("<i>");
        rows[api].ShouldNotContain("<u>");
        foreach (var said in new[] { $"Clinic <b>{t}</b>", $"ada.{t}@example.test", "owns the app", $"Scheduler <i>{t}</i>", "for the <u>front</u> desk", "Issued", "expires ", records.TrustDomain })
            Text(rows[api]).ShouldContain(said);
        Text(rows[revoked]).ShouldContain("Revoked");
        rows[revoked].ShouldNotContain("certificates-row-organization");

        Text(rows[request]).ShouldContain("On these pages");
        Text(rows[request]).ShouldContain("Expired");
        Text(rows[request]).ShouldNotContain("owns the app");
        rows[request].ShouldNotContain("api-certificates");
        Text(rows[orphan]).ShouldContain("(deleted organization)");
        Text(rows[orphan]).ShouldContain("(deleted account)");
        new Uri(Link(rows[orphan], "certificates-row-person")).PathAndQuery.ShouldBe($"{Certificates}?person={gone}");
        Text(rows[acme]).ShouldContain("By ACME");
        Text(rows[acme]).ShouldContain("No one");
        rows[acme].ShouldNotContain("certificates-row-person");

        var none = await Browser.GetAsync(browser, $"{Certificates}?q=none-{t}");
        none.Html.ShouldContain("certificates-none");
        none.Html.ShouldContain("No certificate matches.");
        (await Browser.GetAsync(browser, $"{Certificates}?q={acme}")).Html.ShouldContain("1 certificate, newest first.");
    }

    [Fact]
    public async Task ThePage_ShowsTheNewest200_AndSaysHowManyMatch()
    {
        await using var records = new CertificateSearchRecords(app);
        var ada = await records.PersonAsync($"ada.{records.Tag}@example.test");
        var client = await records.AppAsync(ada, "An app");
        var newest = await records.RequestAsync(ada, 1);
        await records.WithDbAsync(db =>
        {
            db.ApiCertificates.AddRange(Enumerable.Range(0, 202).Select(i => new ApiCertificate
            {
                ApiClientId = client.Id, TrustDomainName = records.TrustDomain, ProfileName = "Client", Subject = $"CN=many-{i}", Status = ApiCertificateStatus.Issued,
                SerialNumber = $"{i:D4}{Guid.NewGuid():N}", CreatedAt = DateTime.UtcNow.AddMinutes(-10 - i),
            }));
            return db.SaveChangesAsync();
        });
        using var browser = await CertificateSearchRecords.SignedInAsync(app, authenticator: true, "PortalAdmin");

        var html = (await Browser.GetAsync(browser, $"{Certificates}?q={records.Tag}")).Html;

        var rows = Rows().Matches(html).Select(m => m.Groups[1].Value).ToList();
        rows.Count.ShouldBe(200);
        rows[0].ShouldContain(newest);
        rows[^1].ShouldContain("CN=many-198");
        html.ShouldContain("The newest 200 of 203 certificates. Narrow the search to see the rest.");
    }

    [Fact]
    public async Task ApiCertificates_OpensOnWhatTheAddressSays()
    {
        await using var records = new CertificateSearchRecords(app);
        var client = await records.AppAsync(await records.PersonAsync($"ada.{records.Tag}@example.test"), $"App {records.Tag}");
        var (one, other) = (await records.ApiAsync(client, 2), await records.ApiAsync(client, 1));
        using var browser = await CertificateSearchRecords.SignedInAsync(app, authenticator: true, "RA");
        async Task<string> OpenAsync(string query) => (await Browser.GetAsync(browser, "/ra/api-certificates" + query)).Html;

        var html = await OpenAsync($"?q={one}");
        html.Split("data-testid=\"api-certificate-row\"").Length.ShouldBe(2);
        html.ShouldContain($">{one}</code>");
        html.ShouldNotContain(other);

        foreach (var query in new[] { "", "?q=" })
        {
            html = await OpenAsync(query);
            html.ShouldContain(one);
            html.ShouldContain(other);
        }
    }

    [GeneratedRegex("<tr[^>]*data-testid=\"certificates-row\"[^>]*>(.*?)</tr>", RegexOptions.Singleline)]
    private static partial Regex Rows();

    [GeneratedRegex("<code class=\"pc-sub\">([^<]*)</code>")]
    private static partial Regex Serial();
}
