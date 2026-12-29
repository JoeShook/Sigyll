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
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The home address: for a visitor, the page that says what Sigyll is; for someone signed in, their own
/// certificates and requests, with the side menu and the account menu around it.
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
        page.Html.ShouldContain("Under construction.");
        page.Html.ShouldNotContain("did:key");
        // The line under the family buttons, the legend and the row of facts are gone.
        page.Html.ShouldNotContain("Every arm stays visible");
        page.Html.ShouldNotContain("Passkey sign-in");
        page.Html.ShouldContain("Or just use this service to start.");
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
    public async Task ANewRequester_LandsOnTheirOwnHome_WhichSaysHowToStart()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();

        var home = await SignInAsync(browser, email);

        home.Url.AbsolutePath.ShouldBe("/");
        home.Html.ShouldContain("data-testid=\"signed-in-home\"");
        home.Html.ShouldContain("data-testid=\"home-first\"");
        home.Html.ShouldContain("You have no certificates yet");
        home.Html.ShouldContain("requests/new");
        // The pages about Sigyll are for visitors; the side menu is there instead.
        home.Html.ShouldNotContain("data-galaxy");
        home.Html.ShouldContain("href=\"certificates\"");
        home.Html.ShouldContain("href=\"requests\"");
        home.Html.ShouldContain("For apps");
        home.Html.ShouldNotContain("ra/queue");
        home.Html.ShouldNotContain("Administration");
        home.Html.ShouldNotContain("data-testid=\"home-review\"");
    }

    [Fact]
    public async Task TheHome_ListsWhatNeedsThePerson_TheirCertificates_AndRequestsUnderWay()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        var other = $"other-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        await app.CreateUserAsync(other);
        await IssuedAsync(email, "CN=soon.example.test", DateTime.UtcNow.AddDays(10));
        await IssuedAsync(email, "CN=later.example.test", DateTime.UtcNow.AddDays(300));
        await IssuedAsync(email, "CN=gone.example.test", DateTime.UtcNow.AddDays(-3));
        await IssuedAsync(other, "CN=someone-else.example.test", DateTime.UtcNow.AddDays(300));
        await RequestedAsync(email, "CN=review.example.test", RequestStatus.PendingRaApproval);
        await RequestedAsync(email, "CN=prove.example.test", RequestStatus.PendingValidation);
        using var browser = app.Browser();

        var home = await SignInAsync(browser, email);

        home.Html.ShouldNotContain("data-testid=\"home-first\"");
        var attention = Section(home.Html, "home-attention");
        attention.ShouldContain("CN=soon.example.test");
        attention.ShouldContain("Expires soon");
        attention.ShouldContain("CN=prove.example.test");
        attention.ShouldContain("Needs domain proof");
        attention.ShouldNotContain("CN=review.example.test");

        var certificates = Section(home.Html, "home-certificates");
        certificates.ShouldContain("CN=soon.example.test");
        certificates.ShouldContain("CN=later.example.test");
        certificates.ShouldContain("In use");
        certificates.ShouldNotContain("CN=gone.example.test");

        var requests = Section(home.Html, "home-requests");
        requests.ShouldContain("CN=review.example.test");
        requests.ShouldContain("Waiting for review");
        requests.ShouldContain("CN=prove.example.test");

        home.Html.ShouldNotContain("someone-else");
    }

    [Fact]
    public async Task TheCertificatesPage_ListsOnlyThePersonsOwn_WithTheirDownloads()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        var other = $"other-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        await app.CreateUserAsync(other);
        var current = await IssuedAsync(email, "CN=current.example.test", DateTime.UtcNow.AddDays(200));
        var expired = await IssuedAsync(email, "CN=expired.example.test", DateTime.UtcNow.AddDays(-1));
        var revoked = await IssuedAsync(email, "CN=revoked.example.test", DateTime.UtcNow.AddDays(200), RequestStatus.Revoked);
        await IssuedAsync(other, "CN=someone-else.example.test", DateTime.UtcNow.AddDays(200));
        using var browser = app.Browser();
        await SignInAsync(browser, email);

        var page = await Browser.GetAsync(browser, "/certificates");

        page.Status.ShouldBe(HttpStatusCode.OK);
        var inUse = Section(page.Html, "certificates-current");
        inUse.ShouldContain("CN=current.example.test");
        inUse.ShouldContain($"requests/{current}/download/cert");
        inUse.ShouldContain($"requests/{current}/download/chain");
        inUse.ShouldNotContain("CN=expired.example.test");
        inUse.ShouldNotContain("CN=revoked.example.test");

        var past = Section(page.Html, "certificates-past");
        past.ShouldContain("CN=expired.example.test");
        past.ShouldContain("Expired");
        past.ShouldContain("CN=revoked.example.test");
        past.ShouldContain("Revoked");
        past.ShouldContain($"requests/{expired}\"");
        past.ShouldContain($"requests/{revoked}\"");

        page.Html.ShouldNotContain("someone-else");
        // The page lists and hands out; a new request starts elsewhere.
        page.Html.ShouldNotContain("requests/new");

        using var visitor = app.Browser();
        (await Browser.GetAsync(visitor, "/certificates")).Url.AbsolutePath.ShouldBe("/Account/Login");
    }

    [Fact]
    public async Task AnRa_SeesTheReviewQueue_OnTheirHome_AndInTheMenu()
    {
        var email = $"ra-{Guid.NewGuid():N}@example.test";
        var key = await app.CreateUserAsync(email, authenticator: true, passkeys: 0, "RA");
        using var browser = app.Browser();

        var twoFactor = await SignInAsync(browser, email);
        twoFactor.Url.AbsolutePath.ShouldBe("/Account/LoginWith2fa");

        var home = await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });

        home.Url.AbsolutePath.ShouldBe("/");
        Section(home.Html, "home-review").ShouldContain("ra/queue");
        home.Html.ShouldContain("Review");
        home.Html.ShouldContain("requests/new");
        // An RA reviews; the pages that run the portal are an administrator's.
        home.Html.ShouldNotContain("Administration");
        home.Html.ShouldNotContain("ra/staff");
    }

    [Fact]
    public async Task WhatSigyllIs_StaysOpenToSomeoneSignedIn_AtAbout()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();
        var home = await SignInAsync(browser, email);
        home.Html.ShouldContain("href=\"about\"");

        var about = await Browser.GetAsync(browser, "/about");

        about.Status.ShouldBe(HttpStatusCode.OK);
        about.Html.ShouldContain("Pull every lever of your PKI");
        about.Html.ShouldContain("data-galaxy");
        about.Html.ShouldNotContain("data-testid=\"signed-in-home\"");
    }

    [Fact]
    public async Task TheAccountMenu_NamesThePerson_AndHoldsSettingsAndSignOut()
    {
        var email = $"user-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();

        var home = await SignInAsync(browser, email);

        var start = home.Html.IndexOf("data-account-menu", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0);
        var menu = home.Html[start..home.Html.IndexOf("</details>", start, StringComparison.Ordinal)];
        menu.ShouldContain(email);
        menu.ShouldContain("href=\"Account/Manage\"");
        menu.ShouldContain("Account/Logout");
        menu.ShouldContain("data-testid=\"portal-sign-out\"");
        // The portal's own sign-in is in use here, so there is no other service to send the person to.
        menu.ShouldNotContain("portal-account-provider");
    }

    private static Task<Page> SignInAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });

    /// <summary>The part of a page inside the element marked <paramref name="testId"/>, up to the end of its section.</summary>
    private static string Section(string html, string testId)
    {
        var start = html.IndexOf($"data-testid=\"{testId}\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0, $"the page has no {testId}");
        return html[start..html.IndexOf("</section>", start, StringComparison.Ordinal)];
    }

    /// <summary>A request of <paramref name="email"/>'s that was issued a certificate ending at <paramref name="notAfter"/>; returns its number.</summary>
    private async Task<int> IssuedAsync(string email, string subject, DateTime notAfter, RequestStatus status = RequestStatus.Issued)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(notAfter.AddDays(-365), notAfter);
        return await SaveAsync(email, new CertificateRequest
        {
            SubjectDn = subject, Status = status, IssuedAt = DateTime.UtcNow.AddDays(-1),
            SerialNumber = certificate.SerialNumber, Thumbprint = certificate.Thumbprint,
            CertificatePem = certificate.ExportCertificatePem(), ChainPem = certificate.ExportCertificatePem(),
        });
    }

    private Task<int> RequestedAsync(string email, string subject, RequestStatus status) =>
        SaveAsync(email, new CertificateRequest { SubjectDn = subject, Status = status });

    private async Task<int> SaveAsync(string email, CertificateRequest request)
    {
        var user = (await app.FindUserAsync(email))!;
        request.RequesterId = user.Id;
        request.TrustDomainName = "Test Trust";
        request.ProfileName = "TLS Server";
        request.CsrPem = "-----BEGIN CERTIFICATE REQUEST-----";
        using var scope = app.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync();
        return request.Id;
    }
}
