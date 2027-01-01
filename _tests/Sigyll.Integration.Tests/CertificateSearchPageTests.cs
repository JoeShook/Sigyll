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
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The Certificates page as the server sends it: the address alone decides what is listed, and each row says who
/// asked for its certificate. What happens in the page is in <see cref="CertificateSearchUiTests"/>.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public partial class CertificateSearchPageTests(SigyllApp app)
{
    [Fact]
    public async Task TheAddress_DecidesWhatIsListed_AndARowSaysWhoAskedAndLeadsToTheCertificate()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var (trustDomainId, otherId) = await SeedAsync(tag);
        using var browser = await SignedInAsync(SigyllRoles.Auditor);
        async Task<string[]> RowsAsync(string query)
        {
            var page = await Browser.GetAsync(browser, $"/certificates?{query}");
            page.Status.ShouldBe(HttpStatusCode.OK);
            return [.. Rows().Matches(page.Html).Select(m => m.Groups[1].Value)];
        }
        static string NameIn(string row) => Names().Match(row).Groups[1].Value;
        async Task<string[]> NamesAsync(string query) => [.. (await RowsAsync(query)).Select(NameIn)];

        (await NamesAsync($"q={tag}")).ShouldBe([$"revoked-{tag}", $"before-{tag}", $"operator-{tag}", $"portal-{tag}"]);
        (await NamesAsync($"td={trustDomainId}")).ShouldBe([$"before-{tag}", $"operator-{tag}", $"portal-{tag}"]);
        (await NamesAsync($"td={otherId}&status=revoked")).ShouldBe([$"revoked-{tag}"]);
        (await NamesAsync($"q={tag}&by=operator")).ShouldBe([$"revoked-{tag}", $"operator-{tag}"]);
        (await NamesAsync($"org=org_{tag}")).ShouldBe([$"portal-{tag}"]);
        (await NamesAsync($"app=api-{tag}")).ShouldBe([$"portal-{tag}"]);
        (await NamesAsync($"person=user-{tag}")).ShouldBe([$"portal-{tag}"]);
        // A word that is none of the choices is no choice made.
        (await NamesAsync($"q={tag}&by=nobody&status=odd")).Length.ShouldBe(4);

        var rows = (await RowsAsync($"q={tag}")).ToDictionary(NameIn);
        var portal = rows[$"portal-{tag}"];
        portal.ShouldContain($"href=\"/trust-domains/{trustDomainId}?thumbprint=PORTAL{tag}\"");
        portal.ShouldContain($"href=\"/certificates?person=user-{tag}\"");
        portal.ShouldContain($"href=\"/certificates?app=api-{tag}\"");
        portal.ShouldContain($"href=\"/certificates?org=org_{tag}\"");
        portal.ShouldContain($">ada-{tag}@example.test</a>");
        portal.ShouldContain("the team &lt;b&gt;that asked&lt;/b&gt;");
        rows[$"operator-{tag}"].ShouldContain("An operator, here");
        rows[$"before-{tag}"].ShouldContain("The portal; who is not on record");

        var none = await Browser.GetAsync(browser, $"/certificates?q=none-{tag}");
        none.Html.ShouldContain("certificate-search-none");
        none.Html.ShouldContain("No certificate matches.");
    }

    [Fact]
    public async Task ThePage_IsForThoseSignedIn()
    {
        using var stranger = app.Browser();
        (await Browser.GetAsync(stranger, "/certificates?q=anything")).Url.AbsolutePath.ShouldBe("/Account/Login");
    }

    private Task<(int, int)> SeedAsync(string tag) => app.WithServicesAsync(async services =>
    {
        await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        var (trustDomain, other) = (new TrustDomain { Name = $"Search {tag}" }, new TrustDomain { Name = $"Search other {tag}" });
        CaCertificate Ca(TrustDomain of, string name) => new()
        {
            TrustDomain = of, Name = name, Subject = $"CN={name}", X509CertificatePem = "pem", Thumbprint = $"{name}{tag}", SerialNumber = $"{name}{tag}",
            NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(2),
        };
        var minute = 0;
        IssuedCertificate Certificate(CaCertificate ca, string name) => new()
        {
            IssuingCaCertificate = ca, Name = $"{name}-{tag}", Subject = $"CN={name}", X509CertificatePem = "pem", Thumbprint = $"{name.ToUpperInvariant()}{tag}",
            SerialNumber = $"{name}{tag}", NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1), CreatedAt = DateTime.UtcNow.AddMinutes(minute++ - 60),
        };
        var ca = Ca(trustDomain, "CA");
        var portal = Certificate(ca, "portal");
        (portal.IssuedThroughRa, portal.RaRequesterId, portal.ApiClientId, portal.RaOrganizationId, portal.RaRequestedFor) =
            (true, $"user-{tag}", $"api-{tag}", $"org_{tag}", "the team <b>that asked</b>");
        var byOperator = Certificate(ca, "operator");
        var before = Certificate(ca, "before");
        before.IssuedThroughRa = true;
        var revoked = Certificate(Ca(other, "Other CA"), "revoked");
        revoked.IsRevoked = true;
        db.IssuedCertificates.AddRange(portal, byOperator, before, revoked);
        db.RaParties.Add(new RaParty { Kind = RaPartyKind.Person, PartyId = $"user-{tag}", Name = $"ada-{tag}@example.test", UpdatedAt = DateTime.UtcNow });
        await db.SaveChangesAsync();
        return (trustDomain.Id, other.Id);
    });

    private async Task<HttpClient> SignedInAsync(string role)
    {
        var email = $"search-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email, role: role);
        var browser = app.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email, ["Input.Password"] = SigyllApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa", new Dictionary<string, string>
        {
            ["Input.TwoFactorCode"] = Totp.Code(key!),
        });
        return browser;
    }

    [GeneratedRegex("<tr[^>]*data-testid=\"certificate-search-row\"[^>]*>(.*?)</tr>", RegexOptions.Singleline)]
    private static partial Regex Rows();

    [GeneratedRegex("class=\"sg-row-open\"[^>]*>(.*?)</a>", RegexOptions.Singleline)]
    private static partial Regex Names();
}
