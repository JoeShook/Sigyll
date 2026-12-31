#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>
/// Sign-in through an OpenID Connect provider (<c>Auth:Provider</c>), against a stand-in provider that is no
/// product's: the portal is set up for it with settings alone.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ProviderSignInTests(PortalApp app)
{
    private const string Login = "/Account/Login";
    private const string LoginStopped = ProviderOptions.LoginStoppedPath;
    private const string EmergencyLogin = ProviderOptions.EmergencyLoginPath;
    private static readonly string[] WithSecondFactor = ["pwd", "otp", "mfa"];
    // The emergency setting: the portal's own sign-in is open beside the provider, to administrators.
    private static readonly (string Key, string Value) Emergency = ("Auth:Provider:EmergencyAdminSignIn", "true");

    [Fact]
    public async Task WithNoProviderSetUp_ThePortalOffersNone()
    {
        using var browser = app.Browser();

        var page = await Browser.GetAsync(browser, Login);

        page.Html.ShouldNotContain("PerformExternalLogin");
        (await browser.GetAsync(ProviderSignIn.CallbackPath)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task TheBrowser_IsAllowedToFollowTheSignInButton_ToTheProvider_AndNowhereElse()
    {
        // A browser holds a form's redirects to the policy's form-action list; the sign-in and sign-out buttons are forms.
        using var without = app.Browser();
        Policy(await without.GetAsync(Login)).ShouldContain("form-action 'self';");

        await using var rig = Start(("Auth:Provider:OtherAddresses:0", "https://signout.example.test/logout"));
        using var browser = rig.Browser();
        Policy(await browser.GetAsync(LoginStopped)).ShouldContain($"form-action 'self' {new Uri(FakeProvider.Issuer).GetLeftPart(UriPartial.Authority)} https://signout.example.test;");

        static string Policy(HttpResponseMessage response) => response.Headers.GetValues("Content-Security-Policy").Single();
    }

    [Fact]
    public async Task WithAProvider_ItIsTheOnlyWayIn()
    {
        await using var rig = Start();
        var local = NewEmail();
        await app.CreateUserAsync(local);
        using var browser = rig.Browser();
        rig.Idp.AsksWhoIsThere = true;

        // The login address shows no page of the portal's: it leads straight to the provider.
        AtTheProvider(await Browser.GetAsync(browser, Login));
        rig.Idp.LastAuthorization.ShouldNotBeNull();
        // The page a sign-in that did not finish ends on offers the provider and takes no password or passkey.
        var page = await Browser.GetAsync(browser, LoginStopped);
        page.PathAndQuery.ShouldBe(LoginStopped);
        page.Html.ShouldContain("PerformExternalLogin");
        page.Html.ShouldContain("Example accounts");
        page.Html.ShouldNotContain("Input.Password");
        page.Html.ShouldNotContain("Input.Passkey");
        page.Html.ShouldNotContain("Account/Register");

        // The portal's own sign-in pages lead to the provider too, and nothing posted to them is taken.
        foreach (var own in new[] { EmergencyLogin, "/Account/Register", "/Account/ForgotPassword", "/Account/LoginWith2fa", "/Account/LoginWithRecoveryCode" })
            AtTheProvider(await Browser.GetAsync(browser, own), own);
        foreach (var own in new[] { Login, LoginStopped, "/Account/Register", "/Account/PasskeyRequestOptions", "/Account/PasskeyCreationOptions" })
        {
            var posted = await browser.PostAsync(own, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["Input.Email"] = local,
                ["Input.Password"] = PortalApp.Password,
            }));
            // Refused before it reaches the page: not found, which the error page may hand back as a bad request.
            posted.StatusCode.ShouldBeOneOf([HttpStatusCode.NotFound, HttpStatusCode.BadRequest], own);
        }
        AtTheProvider(await Browser.GetAsync(browser, "/Account/Manage"));

        // Signed in through the provider, there is no password, passkey or second factor to keep here.
        rig.Idp.AsksWhoIsThere = false;
        rig.Idp.User = new FakeUser(NewSubject(), NewEmail(), EmailVerified: true);
        (await SignInAsync(browser)).PathAndQuery.ShouldBe("/");
        var account = await Browser.GetAsync(browser, "/Account/Manage");
        account.PathAndQuery.ShouldBe("/Account/Manage");
        foreach (var own in new[] { "ChangePassword", "Passkeys", "ExternalLogins", "TwoFactorAuthentication" })
            account.Html.ShouldNotContain($"Account/Manage/{own}");
        foreach (var own in new[] { "ChangePassword", "SetPassword", "Passkeys", "EnableAuthenticator", "ExternalLogins" })
            (await Browser.GetAsync(browser, $"/Account/Manage/{own}")).PathAndQuery.ShouldBe("/Account/Manage", own);
    }

    [Fact]
    public async Task AsTheOnlyWayIn_AnAccountThatExists_IsNotTakenOverByItsEmail()
    {
        await using var rig = Start();
        var email = NewEmail();
        await app.CreateUserAsync(email);
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        page.PathAndQuery.ShouldStartWith(Login);
        page.Html.ShouldContain("is not connected to Example accounts");
        (await app.WithUserAsync(email, (users, u) => users.GetLoginsAsync(u))).ShouldBeEmpty();
    }

    [Fact]
    public async Task AsTheOnlyWayIn_OnlyASecondFactorTheProviderReports_Counts()
    {
        await using var rig = Start();
        var email = NewEmail();
        var subject = NewSubject();
        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true, Amr: ["pwd"]);
        using (var first = rig.Browser())
            await SignInAsync(first);
        // An authenticator app left on the account from before the provider.
        await app.WithUserAsync(email, async (users, u) =>
        {
            await users.ResetAuthenticatorKeyAsync(u);
            return await users.SetTwoFactorEnabledAsync(u, true);
        });

        // Its code is not asked for: that page is closed.
        using var requester = rig.Browser();
        (await SignInAsync(requester)).PathAndQuery.ShouldBe("/");

        // And it does not let staff in: they are told where a second factor is set up.
        (await app.WithUserAsync(email, (users, u) => users.AddToRoleAsync(u, "RA"))).Succeeded.ShouldBeTrue();
        using var staff = rig.Browser();
        var held = await SignInAsync(staff, "/ra/queue");
        held.PathAndQuery.ShouldBe($"{StaffMfaTestPaths.Enroll}?required=1");
        held.Html.ShouldContain("Second factors are set up at");
        held.Html.ShouldNotContain("EnableAuthenticator");

        rig.Idp.User = rig.Idp.User with { Amr = WithSecondFactor };
        using var twoFactors = rig.Browser();
        (await SignInAsync(twoFactors, "/ra/queue")).PathAndQuery.ShouldBe("/ra/queue");
    }

    [Fact]
    public async Task AFirstSignIn_MakesAnAccount_KnownByIssuerAndSubject()
    {
        await using var rig = Start();
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        page.Html.ShouldContain(email);
        page.PathAndQuery.ShouldBe("/");
        // The standard flow and nothing else: authorization code with PKCE.
        var asked = rig.Idp.LastAuthorization!;
        asked["response_type"].ToString().ShouldBe("code");
        asked["code_challenge_method"].ToString().ShouldBe("S256");
        asked["client_id"].ToString().ShouldBe(FakeProvider.ClientId);
        asked["scope"].ToString().Split(' ').ShouldBe(["openid", "email"], ignoreOrder: true);
        asked["redirect_uri"].ToString().ShouldBe("https://localhost" + ProviderSignIn.CallbackPath);
        rig.Idp.LastClientAuthentication.ShouldBe("client_secret");

        var user = (await app.FindUserAsync(email)).ShouldNotBeNull();
        user.EmailConfirmed.ShouldBeTrue();
        user.PasswordHash.ShouldBeNull();
        var login = (await app.WithUserAsync(email, (users, u) => users.GetLoginsAsync(u))).ShouldHaveSingleItem();
        (login.LoginProvider, login.ProviderKey).ShouldBe((FakeProvider.Issuer, rig.Idp.User.Subject));
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Action == "user.signed-in" && e.Detail!.Contains(FakeProvider.Issuer));

        // The same person later, under another email at the provider: the same account.
        rig.Idp.User = rig.Idp.User with { Email = NewEmail() };
        using var later = rig.Browser();
        (await SignInAsync(later)).Html.ShouldContain(email);
    }

    [Fact]
    public async Task AnEmail_NeverAttachesASignIn_ToAnAccountThatExists_ItsAdministratorConnectsIt()
    {
        await using var rig = Start(Emergency);
        var email = NewEmail();
        await app.CreateUserAsync(email);
        (await app.WithUserAsync(email, (users, u) => users.AddToRoleAsync(u, "PortalAdmin"))).Succeeded.ShouldBeTrue();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        page.PathAndQuery.ShouldStartWith(Login);
        page.Html.ShouldContain("is not connected to Example accounts");
        (await app.WithUserAsync(email, (users, u) => users.GetLoginsAsync(u))).ShouldBeEmpty();
        (await Browser.GetAsync(browser, "/Account/Manage")).PathAndQuery.ShouldStartWith(Login);

        // The administrator signs in the portal's own way, open in an emergency, and adds the provider there.
        await Browser.SubmitAsync(browser, EmergencyLogin, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        var linked = await Browser.PostWithTokenAsync(browser, "/Account/Manage/ExternalLogins", "/Account/Manage/LinkExternalLogin",
            new Dictionary<string, string> { ["provider"] = ProviderSignIn.Scheme });
        linked.Html.ShouldContain("The external login was added.");
        var login = (await app.WithUserAsync(email, (users, u) => users.GetLoginsAsync(u))).ShouldHaveSingleItem();
        (login.LoginProvider, login.ProviderKey).ShouldBe((FakeProvider.Issuer, rig.Idp.User.Subject));

        // From then on the administrator comes in through the provider, with the second factor it reports.
        rig.Idp.User = rig.Idp.User with { Amr = WithSecondFactor };
        using var again = rig.Browser();
        (await SignInAsync(again)).PathAndQuery.ShouldBe("/");
    }

    [Fact]
    public async Task WithoutAnEmailTheProviderVouchesFor_ThePortalAsksForOne()
    {
        await using var rig = Start();
        rig.Idp.User = new FakeUser(NewSubject(), NewEmail(), EmailVerified: false);
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        page.PathAndQuery.ShouldStartWith("/Account/ExternalLogin");
        page.Html.ShouldContain("Input.Email");
        (await app.FindUserAsync(rig.Idp.User.Email!)).ShouldBeNull();
    }

    [Fact]
    public async Task AnAddressTheProviderDoesNotVouchFor_IsConfirmedOnlyByWhoeverSignedInThere()
    {
        await using var rig = Start();
        var address = NewEmail();
        var asker = new FakeUser(NewSubject(), EmailVerified: false);
        rig.Idp.User = asker;
        using var browser = rig.Browser();
        var form = await SignInAsync(browser);
        await Browser.SubmitAsync(browser, form.PathAndQuery, "confirmation", new Dictionary<string, string> { ["Input.Email"] = address });
        var link = await app.WithUserAsync(address, async (users, user) =>
            $"/Account/ConfirmEmail?userId={user.Id}&code={WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(await users.GenerateEmailConfirmationTokenAsync(user)))}");

        // Someone else reads the mail at that address: the link alone gives the sign-in nothing.
        rig.Idp.User = new FakeUser(NewSubject(), address, EmailVerified: true);
        using var owner = rig.Browser();
        var asked = await Browser.GetAsync(owner, link);
        asked.Html.ShouldContain("Log in with Example accounts");
        await ContinueAsync(owner, link);
        (await app.FindUserAsync(address))!.EmailConfirmed.ShouldBeFalse();

        // The person who signed in there and gave the address, in a browser that has forgotten them.
        rig.Idp.User = asker;
        using var again = rig.Browser();
        (await ContinueAsync(again, link)).Html.ShouldContain("Thank you for confirming your email");
        (await app.FindUserAsync(address))!.EmailConfirmed.ShouldBeTrue();
        (await SignInAsync(again)).PathAndQuery.ShouldBe("/");

        // The button on the confirmation page: to the provider, and back to the link.
        static Task<Page> ContinueAsync(HttpClient browser, string link) => Browser.PostWithTokenAsync(browser, link,
            "/Account/PerformExternalLogin", new Dictionary<string, string> { ["provider"] = ProviderSignIn.Scheme, ["returnUrl"] = link });
    }

    [Fact]
    public async Task WhenNewAccountsAreOff_AnUnknownPersonIsTurnedAway()
    {
        await using var rig = Start(("Auth:Provider:AllowNewAccounts", "false"));
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        page.PathAndQuery.ShouldStartWith(Login);
        page.Html.ShouldContain("no portal account");
        (await app.FindUserAsync(email)).ShouldBeNull();
    }

    [Fact]
    public async Task Staff_GetIn_OnlyWhenTheProviderReportsASecondFactor()
    {
        await using var rig = Start();
        var email = NewEmail();
        var subject = NewSubject();
        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true);
        using (var first = rig.Browser())
            await SignInAsync(first);
        (await app.WithUserAsync(email, (users, u) => users.AddToRoleAsync(u, "RA"))).Succeeded.ShouldBeTrue();

        // The provider says only a password was used: staff are sent to set up a second factor here.
        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true, Amr: ["pwd"]);
        using var passwordOnly = rig.Browser();
        (await SignInAsync(passwordOnly, "/ra/queue")).PathAndQuery.ShouldBe($"{StaffMfaTestPaths.Enroll}?required=1");

        // It reports a second factor (RFC 8176 "mfa"): staff are in.
        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true, Amr: WithSecondFactor);
        using var twoFactors = rig.Browser();
        (await SignInAsync(twoFactors, "/ra/queue")).PathAndQuery.ShouldBe("/ra/queue");
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Action == "user.signed-in" && e.Detail!.Contains("reported a second factor"));
    }

    [Fact]
    public async Task HowASecondFactorIsRecognised_IsASetting()
    {
        // This provider says it with acr, and its amr values mean nothing here.
        await using var rig = Start(("Auth:Provider:SecondFactor:Acr:0", "urn:example:two-factor"));
        var email = NewEmail();
        var subject = NewSubject();
        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true);
        using (var first = rig.Browser())
            await SignInAsync(first);
        (await app.WithUserAsync(email, (users, u) => users.AddToRoleAsync(u, "RA"))).Succeeded.ShouldBeTrue();

        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true, Amr: WithSecondFactor, Acr: "urn:example:one-factor");
        using var one = rig.Browser();
        (await SignInAsync(one, "/ra/queue")).PathAndQuery.ShouldBe($"{StaffMfaTestPaths.Enroll}?required=1");

        rig.Idp.User = new FakeUser(subject, email, EmailVerified: true, Acr: "urn:example:two-factor");
        using var two = rig.Browser();
        (await SignInAsync(two, "/ra/queue")).PathAndQuery.ShouldBe("/ra/queue");
    }

    [Fact]
    public async Task InAnEmergency_ThePortalsOwnSignIn_TakesAdministratorsOnly()
    {
        await using var rig = Start(Emergency);
        var admin = NewEmail();
        var requester = NewEmail();
        await app.CreateUserAsync(admin);
        await app.CreateUserAsync(requester);
        (await app.WithUserAsync(admin, (users, u) => users.AddToRoleAsync(u, "PortalAdmin"))).Succeeded.ShouldBeTrue();

        using var first = rig.Browser();
        rig.Idp.AsksWhoIsThere = true;
        // The login address leads to the provider, and the page a sign-in that did not finish ends on offers the
        // provider alone: no form of the portal's own, and no word of the emergency sign-in.
        AtTheProvider(await Browser.GetAsync(first, Login));
        var front = await Browser.GetAsync(first, LoginStopped);
        front.Html.ShouldContain("PerformExternalLogin");
        front.Html.ShouldNotContain("Input.Password");
        front.Html.ShouldNotContain("mergency");
        // An administrator's password posted to it is refused before it reaches the page, as when the provider is the only way.
        var posted = await first.PostAsync(Login, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Email"] = admin,
            ["Input.Password"] = PortalApp.Password,
        }));
        posted.StatusCode.ShouldBeOneOf(HttpStatusCode.NotFound, HttpStatusCode.BadRequest);
        AtTheProvider(await Browser.GetAsync(first, "/Account/Manage"));

        var login = await Browser.GetAsync(first, EmergencyLogin);
        login.Html.ShouldContain("Emergency sign-in for portal administrators");
        login.Html.ShouldContain("noindex");
        login.Html.ShouldNotContain("Account/Register");
        AtTheProvider(await Browser.GetAsync(first, "/Account/Register"));

        var refused = await Browser.SubmitAsync(first, EmergencyLogin, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = requester,
            ["Input.Password"] = PortalApp.Password,
        });
        refused.Html.ShouldContain("Invalid login attempt");
        AtTheProvider(await Browser.GetAsync(first, "/Account/Manage"));
        (await app.AuditEventsAsync(requester)).ShouldContain(e => e.Action == "user.sign-in-failed" && e.Detail!.Contains("closed to this account"));

        using var second = rig.Browser();
        await Browser.SubmitAsync(second, EmergencyLogin, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = admin,
            ["Input.Password"] = PortalApp.Password,
        });
        (await Browser.GetAsync(second, "/Account/Manage")).PathAndQuery.ShouldBe("/Account/Manage");
    }

    [Fact]
    public async Task ThePortal_CanProveItselfWithASignedAssertion()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var rig = Start(
            ("Auth:Provider:ClientSecret", ""),
            ("Auth:Provider:ClientKey", key.ExportPkcs8PrivateKeyPem()));
        rig.Idp.ClientPublicKey = key;
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        (await SignInAsync(browser)).Html.ShouldContain(email);

        rig.Idp.LastClientAuthentication.ShouldBe("private_key_jwt");
        rig.Idp.LastAssertionAudience.ShouldBe(FakeProvider.Issuer);
    }

    [Fact]
    public async Task ASignInTheProviderRefuses_EndsOnTheLoginPage_SayingSo()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var another = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await using var rig = Start(
            ("Auth:Provider:ClientSecret", ""),
            ("Auth:Provider:ClientKey", key.ExportPkcs8PrivateKeyPem()));
        // The provider holds a different public key, so it turns the portal's proof away.
        rig.Idp.ClientPublicKey = another;
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        // On a page of its own: the login address would send the browser to the provider again, and round and round.
        page.PathAndQuery.ShouldBe(LoginStopped);
        page.Html.ShouldContain("Example accounts did not finish the sign-in");
        page.Html.ShouldContain("PerformExternalLogin");
        (await app.FindUserAsync(email)).ShouldBeNull();
    }

    [Fact]
    public async Task SigningIn_GoesStraightToTheProvider_AndBackToThePageAskedFor()
    {
        await using var rig = Start();
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        // A page that needs an account: through the provider and back to it, with no page of the portal's in between.
        var page = await Browser.GetAsync(browser, "/Account/Manage");

        page.PathAndQuery.ShouldBe("/Account/Manage");
        page.Html.ShouldContain(email);
    }

    [Fact]
    public async Task APagesScript_FollowingALinkToTheLoginAddress_IsToldToLoadItWhole()
    {
        await using var rig = Start();
        using var browser = rig.Browser();
        using var request = new HttpRequestMessage(HttpMethod.Get, Login + "?ReturnUrl=%2Frequests");
        // How Blazor's script asks for a page it means to swap in. It could not follow a redirect to the provider.
        request.Headers.TryAddWithoutValidation("Accept", "text/html; blazor-enhanced-nav=on");

        using var response = await browser.SendAsync(request);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.RequestMessage!.RequestUri!.Host.ShouldBe("localhost");
        response.Headers.GetValues("blazor-enhanced-nav-redirect-location").Single().ShouldBe(Login + "?ReturnUrl=%2Frequests");
        rig.Idp.LastAuthorization.ShouldBeNull();
    }

    [Fact]
    public async Task SomeoneSignedIn_GetsTheLoginPage_NotAnotherTripToTheProvider()
    {
        await using var rig = Start();
        rig.Idp.User = new FakeUser(NewSubject(), NewEmail(), EmailVerified: true);
        using var browser = rig.Browser();
        await SignInAsync(browser);
        var before = rig.Idp.LastAuthorization;

        // A page that refuses someone signed in sends them here. The provider would only say the same person
        // again, and they would go round without end, so the portal does not ask it.
        var page = await Browser.GetAsync(browser, Login + "?ReturnUrl=%2Fra%2Fqueue");

        page.PathAndQuery.ShouldStartWith(Login + "?");
        page.Html.ShouldContain("PerformExternalLogin");
        rig.Idp.LastAuthorization.ShouldBeSameAs(before);
    }

    [Fact]
    public async Task WithNoProvider_TheStoppedSignInAddress_IsTheLoginPage()
    {
        using var browser = app.Browser();

        (await Browser.GetAsync(browser, LoginStopped)).PathAndQuery.ShouldBe(Login);
    }

    [Fact]
    public async Task AsAPublicClient_AtRedirectAddressesTheProviderChose_ThePortalSignsPeopleIn()
    {
        await using var rig = Start(
            ("Auth:Provider:ClientSecret", ""),
            ("Auth:Provider:PublicClient", "true"),
            ("Auth:Provider:CallbackPath", "/signin-oidc"),
            ("Auth:Provider:SignedOutCallbackPath", "/signout-callback-oidc"));
        rig.Idp.PublicClient = true;
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();

        (await SignInAsync(browser)).Html.ShouldContain(email);

        rig.Idp.LastClientAuthentication.ShouldBe("none");
        var asked = rig.Idp.LastAuthorization!;
        asked["redirect_uri"].ToString().ShouldBe("https://localhost/signin-oidc");
        asked["code_challenge_method"].ToString().ShouldBe("S256");
    }

    [Theory]
    [InlineData("Auth:Provider:PublicClient", "true")] // a public client with a secret as well
    [InlineData("Auth:Provider:CallbackPath", "https://elsewhere.example/signin")]
    [InlineData("Auth:Provider:SignedOutCallbackPath", "//elsewhere.example")]
    public async Task ASettingThatDoesNotAddUp_StopsSignIn_AndIsNotGuessedAt(string key, string value)
    {
        await using var rig = Start((key, value));
        rig.Idp.User = new FakeUser(NewSubject(), NewEmail(), EmailVerified: true);
        using var browser = rig.Browser();

        await Should.ThrowAsync<Exception>(() => SignInAsync(browser));
    }

    [Fact]
    public async Task AnOldSignInAtTheProvider_IsNotTaken_WhenARecentOneIsAskedFor()
    {
        await using var rig = Start(("Auth:Provider:MaxAgeSeconds", "300"));
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true, AuthTime: DateTimeOffset.UtcNow.AddHours(-2));
        using var browser = rig.Browser();

        var page = await SignInAsync(browser);

        rig.Idp.LastAuthorization!["max_age"].ToString().ShouldBe("300");
        page.PathAndQuery.ShouldBe(LoginStopped);
        (await app.FindUserAsync(email)).ShouldBeNull();

        rig.Idp.User = rig.Idp.User with { AuthTime = DateTimeOffset.UtcNow.AddMinutes(-1) };
        using var recent = rig.Browser();
        (await SignInAsync(recent)).Html.ShouldContain(email);
    }

    [Fact]
    public async Task SigningOut_EndsTheSessionAtTheProviderToo_WhenItOffersThat()
    {
        await using var rig = Start(Emergency);
        var email = NewEmail();
        rig.Idp.User = new FakeUser(NewSubject(), email, EmailVerified: true);
        using var browser = rig.Browser();
        await SignInAsync(browser);

        var page = await Browser.PostWithTokenAsync(browser, "/", "/Account/Logout", new Dictionary<string, string> { ["returnUrl"] = "" });

        var ended = rig.Idp.LastEndSession.ShouldNotBeNull();
        ended["client_id"].ToString().ShouldBe(FakeProvider.ClientId);
        ended["id_token_hint"].ToString().ShouldNotBeEmpty();
        ended["post_logout_redirect_uri"].ToString().ShouldBe("https://localhost" + ProviderSignIn.SignedOutCallbackPath);
        page.Url.Host.ShouldBe("localhost");
        rig.Idp.AsksWhoIsThere = true;
        AtTheProvider(await Browser.GetAsync(browser, "/Account/Manage"));

        // A session the portal made itself is no business of the provider's.
        var local = NewEmail();
        await app.CreateUserAsync(local);
        (await app.WithUserAsync(local, (users, u) => users.AddToRoleAsync(u, "PortalAdmin"))).Succeeded.ShouldBeTrue();
        using var own = rig.Browser();
        await Browser.SubmitAsync(own, EmergencyLogin, "login", new Dictionary<string, string> { ["Input.Email"] = local, ["Input.Password"] = PortalApp.Password });
        var before = rig.Idp.LastEndSession;
        await Browser.PostWithTokenAsync(own, "/", "/Account/Logout", new Dictionary<string, string> { ["returnUrl"] = "" });
        rig.Idp.LastEndSession.ShouldBeSameAs(before);
    }

    [Fact]
    public async Task AProviderWithoutAnEndSessionAddress_StillSignsOutOfThePortal()
    {
        await using var rig = Start();
        rig.Idp.OffersEndSession = false;
        rig.Idp.User = new FakeUser(NewSubject(), NewEmail(), EmailVerified: true);
        using var browser = rig.Browser();
        await SignInAsync(browser);

        var page = await Browser.PostWithTokenAsync(browser, "/", "/Account/Logout", new Dictionary<string, string> { ["returnUrl"] = "" });

        page.Url.Host.ShouldBe("localhost");
        rig.Idp.LastEndSession.ShouldBeNull();
        rig.Idp.AsksWhoIsThere = true;
        AtTheProvider(await Browser.GetAsync(browser, "/Account/Manage"));
    }

    private static string NewEmail() => $"sso-{Guid.NewGuid():N}@example.test";
    private static string NewSubject() => Guid.NewGuid().ToString("N");

    /// <summary>Opens the login address and follows the browser through the provider and back.</summary>
    private static Task<Page> SignInAsync(HttpClient browser, string returnUrl = "/") =>
        Browser.GetAsync(browser, $"{Login}?ReturnUrl={Uri.EscapeDataString(returnUrl)}");

    /// <summary>The browser was sent to the provider to sign in, so the portal holds no session for it.</summary>
    private static void AtTheProvider(Page page, string? asked = null) =>
        page.Url.Host.ShouldBe(new Uri(FakeProvider.Issuer).Host, asked);

    /// <summary>The portal set up for the stand-in provider, by settings alone.</summary>
    private ProviderRig Start(params (string Key, string Value)[] settings)
    {
        var idp = new FakeProvider();
        var portal = app.Factory.WithWebHostBuilder(host =>
        {
            host.UseSetting("Auth:Provider:Issuer", FakeProvider.Issuer);
            host.UseSetting("Auth:Provider:ClientId", FakeProvider.ClientId);
            host.UseSetting("Auth:Provider:ClientSecret", FakeProvider.ClientSecret);
            host.UseSetting("Auth:Provider:DisplayName", "Example accounts");
            foreach (var (key, value) in settings)
                host.UseSetting(key, value);
            // The portal reaches the provider over the test's wire, not the network.
            host.ConfigureTestServices(services => services.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme,
                options => options.BackchannelHttpHandler = idp.Handler()));
        });
        return new ProviderRig(portal, idp);
    }

    private static class StaffMfaTestPaths
    {
        public const string Enroll = "/Account/Manage/TwoFactorAuthentication";
    }
}
