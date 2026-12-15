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
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The public landing page: the certificate families, the galaxy, and the way back into the portal
/// for someone who is signed in.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class PortalHomeTests(PortalApp app)
{
    [Fact]
    public async Task ThePublicHome_DescribesTheFamilies_AndOffersSignIn()
    {
        using var browser = app.Browser();
        var page = await Browser.GetAsync(browser, "/");

        page.Status.ShouldBe(HttpStatusCode.OK);
        page.Url.AbsolutePath.ShouldBe("/");
        page.Html.ShouldContain("Pull every lever of your PKI");
        page.Html.ShouldContain("Private PKI for builders");
        page.Html.ShouldContain("Experiment fast");
        page.Html.ShouldContain("Test the edges");
        page.Html.ShouldContain("Ship it for real");
        page.Html.ShouldContain("Request a certificate");
        page.Html.ShouldNotContain("One trust anchor");
        page.Html.ShouldNotContain("one trust anchor");
        page.Html.ShouldContain("data-galaxy");
        page.Html.ShouldContain("js/galaxy");
        page.Html.ShouldContain("Certificate Request Portal");
        foreach (var family in new[] { "tls", "acme", "mtls", "did", "direct", "udap", "tefca", "pqc" })
            page.Html.ShouldContain($"data-galaxy-family=\"{family}\"");

        page.Html.ShouldContain("http-01");
        page.Html.ShouldContain("did:key");
        page.Html.ShouldContain("RCE-FHIR");
        page.Html.ShouldContain("ML-DSA");
        page.Html.ShouldContain("SLH-DSA");
        page.Html.ShouldContain("PKCS #11");
        page.Html.ShouldContain("Vault Transit");
        page.Html.ShouldContain("Account/Login");
        page.Html.ShouldContain("Account/Register");
        page.Html.ShouldNotContain("requests/new");
        page.Html.ShouldNotContain("ra/queue");
    }

    [Fact]
    public async Task ASignedInRequester_CanReachRequests_FromTheHomePage()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();

        var home = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });

        home.Url.AbsolutePath.ShouldBe("/");
        home.Html.ShouldContain("requests/new");
        home.Html.ShouldContain("My requests");
        home.Html.ShouldContain("data-galaxy");
        home.Html.ShouldNotContain("ra/queue");
    }

    [Fact]
    public async Task AnRa_SeesTheQueue_OnTheHomePage()
    {
        var email = $"ra-{Guid.NewGuid():N}@example.test";
        var key = await app.CreateUserAsync(email, authenticator: true, passkeys: 0, "RA");
        using var browser = app.Browser();

        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        twoFactor.Url.AbsolutePath.ShouldBe("/Account/LoginWith2fa");

        var home = await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });

        home.Url.AbsolutePath.ShouldBe("/");
        home.Html.ShouldContain("ra/queue");
        home.Html.ShouldContain("requests/new");
        home.Html.ShouldContain("data-galaxy");
    }
}
