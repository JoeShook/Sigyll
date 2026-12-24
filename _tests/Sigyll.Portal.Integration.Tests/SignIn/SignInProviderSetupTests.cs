#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>
/// A portal admin sets the sign-in provider up from the portal: no deployment setting names one. What is saved
/// is in force without a restart.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class SignInProviderSetupTests(PortalApp app) : IAsyncLifetime
{
    private const string Login = "/Account/Login";

    // Each test starts with nothing saved, and leaves nothing for a portal another test starts.
    public Task InitializeAsync() => ForgetAsync();

    public Task DisposeAsync() => ForgetAsync();

    private Task ForgetAsync() => app.ExecuteSqlAsync(
        """DELETE FROM portal."SignInProviderSettings"; DELETE FROM portal."SignInProviderKeys";""");

    [Fact]
    public async Task AnAdminSavesAProvider_AndPeopleSignInThroughIt_WithoutARestart()
    {
        await using var rig = Start();
        rig.Idp.PublicClient = true;
        var admin = await NewAdminAsync();
        using var browser = rig.Browser();
        (await Browser.GetAsync(browser, Login)).Html.ShouldNotContain("PerformExternalLogin");

        await Setup(rig).SaveAsync(admin, Form(publicClient: true));

        var view = await Setup(rig).GetAsync(admin);
        view.InForce.ShouldBe(FakeProvider.Issuer);
        (view.CallbackPath, view.SignedOutCallbackPath).ShouldBe((ProviderSignIn.CallbackPath, ProviderSignIn.SignedOutCallbackPath));
        (await Browser.GetAsync(browser, Login)).Html.ShouldContain("Example accounts");
        string.Join(' ', (await browser.GetAsync(Login)).Headers.GetValues("Content-Security-Policy"))
            .ShouldContain($"form-action 'self' {FakeProvider.Issuer}");
        var email = NewEmail();
        rig.Idp.User = new FakeUser(Guid.NewGuid().ToString("N"), email, EmailVerified: true);
        (await SignInAsync(browser)).Html.ShouldContain(email);
        rig.Idp.LastClientAuthentication.ShouldBe("none");
        await using (var scope = rig.Services.CreateAsyncScope())
        {
            (await scope.ServiceProvider.GetRequiredService<PortalDbContext>().AuditEvents
                .AnyAsync(e => e.Action == "sign-in-provider.saved" && e.Detail!.Contains(FakeProvider.Issuer))).ShouldBeTrue();
        }

        // Switched off, the portal signs people in itself again, and what was entered is kept.
        await Setup(rig).SaveAsync(admin, Form(publicClient: true, enabled: false));

        using var later = rig.Browser();
        (await Browser.GetAsync(later, Login)).Html.ShouldNotContain("PerformExternalLogin");
        (await later.GetAsync(ProviderSignIn.CallbackPath)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        view = await Setup(rig).GetAsync(admin);
        view.InForce.ShouldBeNull();
        view.Form.Issuer.ShouldBe(FakeProvider.Issuer);
    }

    [Fact]
    public async Task ThePortalMakesItsOwnKey_SignsInWithIt_AndChangesToANewOne()
    {
        await using var rig = Start();
        var admin = await NewAdminAsync();
        var setup = Setup(rig);

        (await Should.ThrowAsync<SignInProviderException>(() => setup.SaveAsync(admin, Form()))).Message.ShouldContain("Make a key");
        var made = await setup.MakeKeyAsync(admin);
        (await Should.ThrowAsync<SignInProviderException>(() => setup.SaveAsync(admin, Form()))).Message.ShouldContain("Make a key");

        // Only the public half is ever given out, and the private half is not stored as it is.
        made.InUse.ShouldBeFalse();
        made.Algorithm.ShouldBe("ES384");
        made.PublicJwkSet.ShouldContain($"\"kid\":\"{made.KeyId}\"");
        made.PublicJwkSet.ShouldNotContain("\"d\"");
        // The key says when it expires, a year on, in both forms a provider takes: a certificate it signed
        // itself, and a JWK with exp.
        made.ExpiresAt.ShouldNotBeNull().ShouldBe(DateTime.UtcNow + SignInProviderService.KeyLifetime, TimeSpan.FromMinutes(1));
        using (var certificate = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(made.PublicPem))
        {
            certificate.NotAfter.ToUniversalTime().ShouldBe(made.ExpiresAt.Value);
            certificate.Subject.ShouldBe(certificate.Issuer);
            // What an API client's owner uploads is read by the same rules a provider would use.
            var read = Sigyll.Portal.Services.ApiAccess.ApiClientKeyParser.Parse(made.PublicPem).ShouldHaveSingleItem();
            read.Thumbprint.ShouldBe(made.KeyId);
            Sigyll.Portal.Services.ApiAccess.ApiClientKeyParser.Parse(made.PublicJwkSet).ShouldHaveSingleItem().ExpiresAt.UtcDateTime.ShouldBe(made.ExpiresAt.Value);
        }
        await using (var scope = rig.Services.CreateAsyncScope())
        {
            var stored = await scope.ServiceProvider.GetRequiredService<PortalDbContext>().SignInProviderKeys.SingleAsync();
            stored.ProtectedPrivateKey.ShouldNotContain("PRIVATE KEY");
        }

        await setup.UseKeyAsync(admin, made.Id);
        await setup.SaveAsync(admin, Form());
        using var first = PublicHalf(made);
        rig.Idp.ClientPublicKey = first;
        await SignsInAsync(rig);
        rig.Idp.LastClientAuthentication.ShouldBe("private_key_jwt");
        (await Should.ThrowAsync<SignInProviderException>(() => setup.RemoveKeyAsync(admin, made.Id))).Message.ShouldContain("People sign in with this key");

        // A new key waits beside the one in use until it is put in use; then the old one is gone.
        var next = await setup.MakeKeyAsync(admin);
        (await setup.GetAsync(admin)).Keys.Select(k => (k.KeyId, k.InUse)).ShouldBe([(made.KeyId, true), (next.KeyId, false)]);
        await SignsInAsync(rig);
        await setup.UseKeyAsync(admin, next.Id);
        using var second = PublicHalf(next);
        rig.Idp.ClientPublicKey = second;
        await SignsInAsync(rig);
        (await setup.GetAsync(admin)).Keys.ShouldHaveSingleItem().KeyId.ShouldBe(next.KeyId);
    }

    [Fact]
    public async Task AProviderThatWouldLockTheAdminOut_IsNotSaved()
    {
        await using var rig = Start();
        rig.Idp.PublicClient = true;
        var (admin, adminEmail) = await NewAdminWithEmailAsync();
        var setup = Setup(rig);

        // An address that finds the provider is enough to learn its issuer, exactly as it spells it.
        foreach (var typed in new[] { FakeProvider.Issuer, FakeProvider.Issuer + "/", "idp.test", " idp.test/ " })
        {
            var check = await setup.CheckAsync(admin, typed);
            check.Ok.ShouldBeTrue(typed);
            check.Issuer.ShouldBe(FakeProvider.Issuer);
            check.Text.ShouldContain(FakeProvider.Issuer);
        }
        await Should.ThrowAsync<SignInProviderException>(() => setup.CheckAsync(admin, "http://idp.test"));
        // Saving is still exact: a sign-in is taken only from the issuer as saved.
        // Saved, it is the provider's own spelling whatever was typed: a sign-in is taken only from that.
        await setup.SaveAsync(admin, Form(publicClient: true, issuer: "idp.test/"));
        (await setup.GetAsync(admin)).InForce.ShouldBe(FakeProvider.Issuer);
        await setup.SaveAsync(admin, Form(publicClient: true, enabled: false));
        (await Should.ThrowAsync<SignInProviderException>(() =>
            setup.SaveAsync(admin, Form(publicClient: true, issuer: "http://idp.test")))).Message.ShouldContain("https");
        (await setup.GetAsync(admin)).InForce.ShouldBeNull();

        // The emergency sign-in closes only for an admin the provider already knows.
        (await Should.ThrowAsync<SignInProviderException>(() =>
            setup.SaveAsync(admin, Form(publicClient: true, emergency: false)))).Message.ShouldContain("not connected");
        await app.WithUserAsync(adminEmail, (users, user) =>
            users.AddLoginAsync(user, new UserLoginInfo(FakeProvider.Issuer, Guid.NewGuid().ToString("N"), "Example accounts")));
        await setup.SaveAsync(admin, Form(publicClient: true, emergency: false));
        rig.Services.GetRequiredService<IOptions<ProviderOptions>>().Value.IsOnlyWay.ShouldBeTrue();

        await Should.ThrowAsync<UnauthorizedAccessException>(() => setup.SaveAsync(Principal("someone", "ra@example.test", "RA"), Form()));
    }

    [Fact]
    public async Task AProviderThePortalCannotReach_IsGivenUpOn_AndThePageSaysSo()
    {
        // The portal's wire to the provider leads nowhere, as from a network with no way out.
        await using var portal = app.Factory.WithWebHostBuilder(host => host.ConfigureTestServices(services =>
            services.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme, options => options.BackchannelHttpHandler = new NoWayOut())));
        var setup = portal.Services.CreateScope().ServiceProvider.GetRequiredService<SignInProviderService>();
        var admin = await NewAdminAsync();
        var started = DateTime.UtcNow;

        var check = await setup.CheckAsync(admin, "accounts.example.test");

        check.Ok.ShouldBeFalse();
        check.Text.ShouldContain("could not reach https://accounts.example.test");
        (DateTime.UtcNow - started).ShouldBeLessThan(TimeSpan.FromSeconds(20));
        (await Should.ThrowAsync<SignInProviderException>(() =>
            setup.SaveAsync(admin, Form(publicClient: true, issuer: "accounts.example.test")))).Message.ShouldContain("could not reach");
    }

    /// <summary>A connection that never opens and does not stop trying when asked to.</summary>
    private sealed class NoWayOut : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            new TaskCompletionSource<HttpResponseMessage>().Task;
    }

    [Fact]
    public async Task AProviderNamedByTheDeployment_IsShown_AndNotChangedFromThePortal()
    {
        await using var rig = Start(
            ("Auth:Provider:Issuer", FakeProvider.Issuer),
            ("Auth:Provider:ClientId", FakeProvider.ClientId),
            ("Auth:Provider:ClientSecret", FakeProvider.ClientSecret));
        var admin = await NewAdminAsync();

        var view = await Setup(rig).GetAsync(admin);

        view.SetByDeployment.ShouldBeTrue();
        view.Form.Issuer.ShouldBe(FakeProvider.Issuer);
        (await Should.ThrowAsync<SignInProviderException>(() => Setup(rig).SaveAsync(admin, Form(publicClient: true)))).Message.ShouldContain("deployment");
        (await Should.ThrowAsync<SignInProviderException>(() => Setup(rig).MakeKeyAsync(admin))).Message.ShouldContain("deployment");
    }

    [Fact]
    public async Task AnotherInstanceOfThePortal_TakesUpWhatWasSaved()
    {
        await using var saving = Start();
        await using var other = Start(("Auth:Provider:RefreshSeconds", "1"));
        saving.Idp.PublicClient = true;
        using var browser = other.Browser();
        (await Browser.GetAsync(browser, Login)).Html.ShouldNotContain("PerformExternalLogin");

        await Setup(saving).SaveAsync(await NewAdminAsync(), Form(publicClient: true));

        var until = DateTime.UtcNow.AddSeconds(20);
        while (!(await Browser.GetAsync(browser, Login)).Html.Contains("Example accounts"))
        {
            DateTime.UtcNow.ShouldBeLessThan(until, "the other instance never offered the provider");
            await Task.Delay(250);
        }
    }

    private static SignInProviderForm Form(bool publicClient = false, bool enabled = true, bool emergency = true, string issuer = FakeProvider.Issuer) => new()
    {
        Enabled = enabled,
        Issuer = issuer,
        ClientId = FakeProvider.ClientId,
        DisplayName = "Example accounts",
        PublicClient = publicClient,
        EmergencyAdminSignIn = emergency,
    };

    private static SignInProviderService Setup(ProviderRig rig) =>
        rig.Services.CreateScope().ServiceProvider.GetRequiredService<SignInProviderService>();

    private static ECDsa PublicHalf(SignInProviderKeyView key)
    {
        using var certificate = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(key.PublicPem);
        return System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions.GetECDsaPublicKey(certificate)!;
    }

    /// <summary>A new person signs in through the provider and lands in the portal under their email.</summary>
    private static async Task SignsInAsync(ProviderRig rig)
    {
        var email = NewEmail();
        rig.Idp.User = new FakeUser(Guid.NewGuid().ToString("N"), email, EmailVerified: true);
        using var browser = rig.Browser();
        (await SignInAsync(browser)).Html.ShouldContain(email);
    }

    private static Task<Page> SignInAsync(HttpClient browser) =>
        Browser.PostWithTokenAsync(browser, $"{Login}?ReturnUrl=%2F", "/Account/PerformExternalLogin",
            new Dictionary<string, string> { ["provider"] = ProviderSignIn.Scheme, ["returnUrl"] = "/" });

    private static string NewEmail() => $"setup-{Guid.NewGuid():N}@example.test";

    private async Task<ClaimsPrincipal> NewAdminAsync() => (await NewAdminWithEmailAsync()).Admin;

    private async Task<(ClaimsPrincipal Admin, string Email)> NewAdminWithEmailAsync()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email, roles: "PortalAdmin");
        return (Principal((await app.FindUserAsync(email))!.Id, email, "PortalAdmin"), email);
    }

    private static ClaimsPrincipal Principal(string id, string name, string role) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, id), new Claim(ClaimTypes.Name, name), new Claim(ClaimTypes.Role, role)],
        "test", ClaimTypes.Name, ClaimTypes.Role));

    /// <summary>A portal with no provider in its settings, which reaches the stand-in provider over the test's wire.</summary>
    private ProviderRig Start(params (string Key, string Value)[] settings)
    {
        var idp = new FakeProvider();
        var portal = app.Factory.WithWebHostBuilder(host =>
        {
            foreach (var (key, value) in settings)
                host.UseSetting(key, value);
            host.ConfigureTestServices(services => services.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme,
                options => options.BackchannelHttpHandler = idp.Handler()));
        });
        _ = portal.Server;
        return new ProviderRig(portal, idp);
    }
}
