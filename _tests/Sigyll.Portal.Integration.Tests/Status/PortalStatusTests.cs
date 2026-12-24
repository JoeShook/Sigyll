#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Integration.Tests.SignIn;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Portal.Services.Status;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.Status;

/// <summary>
/// The portal's System status, over PostgreSQL: a portal admin sees which build is running, whether the database and
/// the CA answer, and what is waiting; nobody else sees any of it.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class PortalStatusTests(PortalApp app)
{
    [Fact]
    public async Task APortalAdmin_SeesTheBuild_TheChecks_AndWhatIsWaiting()
    {
        var withoutFactor = $"ra-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(withoutFactor, roles: "RA");

        var status = await GetAsync(Principal("PortalAdmin"));

        status.Version.ShouldMatch(@"^\d+\.\d+\.\d+");
        status.Revision.ShouldNotBeNullOrWhiteSpace();
        status.Started.ShouldEndWith(" UTC");
        status.Host.OperatingSystem.ShouldNotBeNullOrWhiteSpace();
        status.Host.Runtime.ShouldStartWith(".NET");
        status.Host.CryptoLibrary.ShouldNotBeNullOrWhiteSpace();
        status.Database.Ok.ShouldBeTrue();
        status.Database.Text.ShouldBe("Connected");
        status.CertificateAuthority!.Text.ShouldNotBeNullOrWhiteSpace();   // no CA runs beside these tests
        (await GetAsync(Principal("PortalAdmin"), checkAuthority: false)).CertificateAuthority.ShouldBeNull();
        status.Accounts!.Value.ShouldBeGreaterThan(0);
        status.Staff!.Value.ShouldBeGreaterThan(0);
        status.StaffWithoutSecondFactor!.Value.ShouldBeGreaterThan(0);
        status.RequestsWaitingForStaff.ShouldNotBeNull();
        status.ApiClientsWaitingForStaff.ShouldNotBeNull();
        status.ApiLimits.CertificatesPerHour.ShouldBeGreaterThanOrEqualTo(0);
        (DateTimeOffset.UtcNow - status.CheckedAt).ShouldBeLessThan(TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task WithoutAProvider_ItSaysWhatAProviderWouldBeTold()
    {
        var status = await GetAsync(Principal("PortalAdmin"), checkAuthority: false);

        status.SignIn.Provider.ShouldBeNull();
        status.SignIn.CallbackPath.ShouldBe("/signin-provider");
        status.SignIn.SignedOutCallbackPath.ShouldBe("/signout-callback-provider");
        await using var scope = app.Factory.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<PortalStatusService>().CheckProviderAsync(Principal("PortalAdmin"))).ShouldBeNull();
        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            scope.ServiceProvider.GetRequiredService<PortalStatusService>().CheckProviderAsync(Principal("RA")));
    }

    [Theory]
    [InlineData(FakeProvider.Issuer, true, "Answering")]
    [InlineData(FakeProvider.Issuer + "/", false, "names itself")]
    public async Task WithAProvider_ItShowsTheSetup_AndWhetherTheIssuerIsTheOneThatAnswers(string issuer, bool ok, string says)
    {
        await using var idp = new FakeProvider();
        await using var portal = app.Factory.WithWebHostBuilder(host =>
        {
            host.UseSetting("Auth:Provider:Issuer", issuer);
            host.UseSetting("Auth:Provider:ClientId", FakeProvider.ClientId);
            host.UseSetting("Auth:Provider:ClientSecret", FakeProvider.ClientSecret);
            host.UseSetting("Auth:Provider:DisplayName", "Example accounts");
            host.UseSetting("Auth:Provider:CallbackPath", "/signin-oidc");
            host.UseSetting("Auth:Provider:SecondFactor:Acr:0", "urn:example:mfa");
            host.UseSetting("Auth:Provider:EmergencyAdminSignIn", "true");
            host.ConfigureTestServices(services => services.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme,
                options => options.BackchannelHttpHandler = idp.Handler()));
        });
        await using var scope = portal.Services.CreateAsyncScope();
        var reports = scope.ServiceProvider.GetRequiredService<PortalStatusService>();

        var signIn = (await reports.GetAsync(Principal("PortalAdmin"), checkAuthority: false)).SignIn;
        var check = await reports.CheckProviderAsync(Principal("PortalAdmin"));

        signIn.CallbackPath.ShouldBe("/signin-oidc");
        signIn.SignedOutCallbackPath.ShouldBe("/signout-callback-provider");
        var provider = signIn.Provider.ShouldNotBeNull();
        (provider.Issuer, provider.ClientId, provider.DisplayName).ShouldBe((issuer, FakeProvider.ClientId, "Example accounts"));
        provider.Proof.ShouldBe("A client secret");
        provider.Proof.ShouldNotContain(FakeProvider.ClientSecret);
        provider.SecondFactor.ShouldBe("acr is one of: urn:example:mfa");
        provider.EmergencyAdminSignIn.ShouldBeTrue();
        check.ShouldNotBeNull().Ok.ShouldBe(ok);
        check.Text.ShouldContain(says);
    }

    [Fact]
    public async Task NobodyElse_SeesIt()
    {
        foreach (var actor in new[] { Principal("RA"), Principal(), new ClaimsPrincipal(new ClaimsIdentity()) })
            await Should.ThrowAsync<UnauthorizedAccessException>(() => GetAsync(actor));
    }

    [Fact]
    public async Task ThePage_IsForPortalAdminsOnly()
    {
        var email = $"ra-{Guid.NewGuid():N}@example.test";
        var key = await app.CreateUserAsync(email, authenticator: true, roles: "RA");
        using var browser = app.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });

        var queue = await Browser.GetAsync(browser, "/ra/queue");
        queue.Url.AbsolutePath.ShouldBe("/ra/queue");
        queue.Html.ShouldNotContain("href=\"ra/system-status\"");

        var page = await Browser.GetAsync(browser, "/ra/system-status");
        page.Url.AbsolutePath.ShouldNotBe("/ra/system-status");
        page.Html.ShouldNotContain("status-version");
    }

    private static ClaimsPrincipal Principal(params string[] roles) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, "status-test"), new Claim(ClaimTypes.Name, "status@example.test"),
            .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
        "test", ClaimTypes.Name, ClaimTypes.Role));

    private async Task<PortalStatus> GetAsync(ClaimsPrincipal actor, bool checkAuthority = true)
    {
        await using var scope = app.Factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<PortalStatusService>().GetAsync(actor, checkAuthority);
    }
}
