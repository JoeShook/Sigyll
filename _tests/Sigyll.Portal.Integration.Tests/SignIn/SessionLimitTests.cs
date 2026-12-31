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
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>
/// How long someone stays signed in to the portal (<c>Auth:Session</c>): 30 minutes without activity, 8 hours after
/// signing in, on a clock the test moves. Through the portal's own pages and cookie.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class SessionLimitTests(PortalApp app, SessionLimitTests.OrdinaryPortal ordinary) : IClassFixture<SessionLimitTests.OrdinaryPortal>
{
    /// <summary>One portal with the usual settings, for every test that needs no others. Its clock only goes on.</summary>
    public sealed class OrdinaryPortal(PortalApp app) : IAsyncLifetime
    {
        internal SessionPortal Portal { get; } = new(app);
        public Task InitializeAsync() => Task.CompletedTask;
        public Task DisposeAsync() => Portal.DisposeAsync().AsTask();
    }

    private const string Login = "/Account/Login";
    private const string Expired = PortalSession.ExpiredPath;

    [Fact]
    public async Task ASessionLeftIdle_IsOver_AndThePersonIsToldSo()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);

        portal.Clock.Advance(TimeSpan.FromMinutes(29));
        (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe("/requests");   // which counts as activity
        portal.Clock.Advance(TimeSpan.FromMinutes(29));
        (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe("/requests");

        portal.Clock.Advance(TimeSpan.FromMinutes(31));
        var page = await Browser.GetAsync(browser, "/requests");

        page.PathAndQuery.ShouldBe($"{Expired}?reason=idle&returnUrl=%2Frequests");
        page.Html.ShouldContain("There was no activity for 30 minutes");
        page.Html.ShouldContain("Account/Login?ReturnUrl=%2Frequests");
        browser.Session.ShouldBeNull();
        (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe(Login);   // told once

        var ended = (await EndsAsync(email)).ShouldHaveSingleItem();
        ended.Actor.ShouldBe(email);
        ended.Account.ShouldBe(email);
        ended.Detail.ShouldStartWith("Signed out after 30 minutes without activity");
    }

    [Fact]
    public async Task ASessionKeptActive_IsOverAfterEightHoursAllTheSame()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        var start = browser.Start;

        for (var minutes = 20; minutes < 8 * 60; minutes += 20)
        {
            portal.Clock.Advance(TimeSpan.FromMinutes(20));
            (await KeepAliveAsync(browser)).Status.ShouldBe(HttpStatusCode.NoContent, $"after {minutes} minutes");
            browser.Start.ShouldBe(start);   // renewed each time, and its start came along
        }
        portal.Clock.Advance(TimeSpan.FromMinutes(20));

        // Keeping it alive does nothing for it any more, and says why.
        (await KeepAliveAsync(browser)).ShouldBe((HttpStatusCode.Unauthorized, "limit"));
        browser.Session.ShouldBeNull();
        (await KeepAliveAsync(browser)).ShouldBe((HttpStatusCode.Unauthorized, "signed-out"));
        (await EndsAsync(email)).ShouldHaveSingleItem().Detail.ShouldStartWith("Signed out 8 hours after signing in");
    }

    [Fact]
    public async Task ThePageForTheTimeLimit_SaysThatIsWhatItWas()
    {
        var portal = ordinary.Portal;
        using var browser = portal.Browser();
        await SignInAsync(browser, await NewUserAsync());
        for (var i = 0; i < 24; i++)
        {
            portal.Clock.Advance(TimeSpan.FromMinutes(20));
            if (i < 23)
                await KeepAliveAsync(browser);
        }

        // The home page is there for visitors too; it says what happened all the same.
        var page = await Browser.GetAsync(browser, "/");

        page.PathAndQuery.ShouldBe($"{Expired}?reason=limit");
        page.Html.ShouldContain("You signed in 8 hours ago");
    }

    [Fact]
    public async Task TheNextMorning_ItWasTheIdleTimeThatEndedIt()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);

        portal.Clock.Advance(TimeSpan.FromHours(63));   // a weekend

        (await Browser.GetAsync(browser, "/")).PathAndQuery.ShouldBe($"{Expired}?reason=idle");
        (await EndsAsync(email)).ShouldHaveSingleItem().Detail.ShouldStartWith("Signed out after 30 minutes without activity");
    }

    [Fact]
    public async Task ASessionThatDoesNotSayWhenItBegan_IsOver()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        // A cookie from before there was a limit: good in every other way.
        browser.Rewrite(claim => claim.Type is not (PortalSession.StartClaimType or PortalSession.IdClaimType));

        var page = await Browser.GetAsync(browser, "/requests");

        page.PathAndQuery.ShouldBe($"{Expired}?reason=ended&returnUrl=%2Frequests");
        page.Html.ShouldContain("Your session has ended.");
        (await EndsAsync(email)).ShouldHaveSingleItem().Detail.ShouldStartWith("Signed out: the session did not say when it began");
    }

    [Fact]
    public async Task TheStart_StaysWithTheSession_ThroughTheAccountCheckAndARefreshedSignIn()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        var (start, id, cookie) = (browser.Start, browser.Claim(PortalSession.IdClaimType), browser.Session);

        // The once-a-minute check rebuilds the session from the account.
        portal.Clock.Advance(TimeSpan.FromMinutes(5));
        await Browser.GetAsync(browser, "/requests");
        browser.Session.ShouldNotBe(cookie);
        browser.Start.ShouldBe(start);
        browser.Claim(PortalSession.IdClaimType).ShouldBe(id);
        browser.IssuedAt.ShouldBe(portal.Clock.GetUtcNow(), TimeSpan.FromSeconds(1));

        // Changing the password signs the same session in again.
        portal.Clock.Advance(TimeSpan.FromMinutes(5));
        var replacement = "Another-long-phrase-" + Guid.NewGuid().ToString("N");
        var changed = await Browser.SubmitAsync(browser, "/Account/Manage/ChangePassword", "change-password", new Dictionary<string, string>
        {
            ["Input.OldPassword"] = PortalApp.Password,
            ["Input.NewPassword"] = replacement,
            ["Input.ConfirmPassword"] = replacement,
        });
        changed.Html.ShouldContain("Your password has been changed");
        browser.Start.ShouldBe(start);
        browser.IssuedAt.ShouldBe(portal.Clock.GetUtcNow(), TimeSpan.FromSeconds(1));

        // So the 8 hours still count from the first sign-in.
        for (var i = 0; i < 23; i++)
        {
            portal.Clock.Advance(TimeSpan.FromMinutes(20));
            (await KeepAliveAsync(browser)).Status.ShouldBe(HttpStatusCode.NoContent);
        }
        portal.Clock.Advance(TimeSpan.FromMinutes(11));
        (await KeepAliveAsync(browser)).ShouldBe((HttpStatusCode.Unauthorized, "limit"));
    }

    [Fact]
    public async Task ANewSignIn_BeginsANewSession()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        var (start, id) = (browser.Start, browser.Claim(PortalSession.IdClaimType));

        portal.Clock.Advance(TimeSpan.FromMinutes(10));
        await SignInAsync(browser, email);

        browser.Start.ShouldNotBe(start);
        browser.Claim(PortalSession.IdClaimType).ShouldNotBe(id);
    }

    [Fact]
    public async Task AChangedRole_EndsTheSession_WithoutCallingItALimit()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        await app.WithUserAsync(email, (users, user) => users.UpdateSecurityStampAsync(user));

        portal.Clock.Advance(TimeSpan.FromSeconds(61));

        (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe(Login);
        (await EndsAsync(email)).ShouldBeEmpty();
    }

    // ---- every way of signing in ----

    [Fact]
    public async Task APasswordAndAnAuthenticatorCode_BeginASession()
    {
        var portal = ordinary.Portal;
        var email = NewEmail();
        var key = await app.CreateUserAsync(email, authenticator: true);
        using var browser = portal.Browser();

        var step = await SignInAsync(browser, email);
        browser.Session.ShouldBeNull();
        await Browser.SubmitAsync(browser, step.PathAndQuery, "login-with-2fa", new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });

        ShouldBeNew(browser, portal);
    }

    [Fact]
    public async Task ARecoveryCode_BeginsASession()
    {
        var portal = ordinary.Portal;
        var email = NewEmail();
        await app.CreateUserAsync(email, authenticator: true);
        var codes = await app.RecoveryCodesAsync(email);
        using var browser = portal.Browser();

        await SignInAsync(browser, email);
        await Browser.SubmitAsync(browser, "/Account/LoginWithRecoveryCode", "login-with-recovery-code", new Dictionary<string, string> { ["Input.RecoveryCode"] = codes[0] });

        ShouldBeNew(browser, portal);
    }

    [Fact]
    public async Task AnEmailedCode_BeginsASession()
    {
        var mail = new LastCode();
        await using var portal = new SessionPortal(app, services => services.AddSingleton<Services.Email.ISignInCodeMailer>(mail));
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        await Browser.SubmitAsync(browser, "/Account/Manage/EmailCodes", "send-email-code", new Dictionary<string, string>());
        await Browser.SubmitAsync(browser, "/Account/Manage/EmailCodes", "turn-on-email-codes", new Dictionary<string, string> { ["Input.Code"] = mail.Code });

        using var second = portal.Browser();
        var step = await SignInAsync(second, email);
        step.Url.AbsolutePath.ShouldBe("/Account/LoginWithEmailCode");
        await Browser.SubmitAsync(second, step.PathAndQuery, "login-with-email-code", new Dictionary<string, string> { ["Input.Code"] = mail.Code });

        ShouldBeNew(second, portal);
    }

    [Fact]
    public async Task APasskey_BeginsASession()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();

        var home = await SignInWithAPasskeyAsync(browser, email);

        home.Url.AbsolutePath.ShouldBe("/", home.Html);
        ShouldBeNew(browser, portal);
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Action == PortalAuditActions.SignedIn && e.Detail!.StartsWith("Passkey"));
    }

    [Fact]
    public async Task APasskey_OfAnAccountWhoseAddressIsNotConfirmed_DoesNotSignIn()
    {
        var email = await NewUserAsync();
        await app.WithUserAsync(email, async (users, user) =>
        {
            user.EmailConfirmed = false;
            return await users.UpdateAsync(user);
        });
        using var browser = ordinary.Portal.Browser();

        var page = await SignInWithAPasskeyAsync(browser, email);

        page.Html.ShouldContain("Invalid login attempt");
        (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe(Login);
    }

    /// <summary>What PasskeySubmit.razor.js does: ask for the options, have the authenticator sign, post the form.</summary>
    private async Task<Page> SignInWithAPasskeyAsync(HttpClient browser, string email)
    {
        using var passkey = new SoftPasskey();
        var userId = await app.WithUserAsync(email, async (users, user) =>
        {
            (await users.AddOrUpdatePasskeyAsync(user, passkey.Info)).Succeeded.ShouldBeTrue();
            return user.Id;
        });
        var html = await browser.GetStringAsync(Login);
        var options = await browser.PostAsync("/Account/PasskeyRequestOptions", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value,
        }));
        options.StatusCode.ShouldBe(HttpStatusCode.OK);
        var challenge = JsonDocument.Parse(await options.Content.ReadAsStringAsync()).RootElement.GetProperty("challenge").GetString()!;
        browser.DefaultRequestHeaders.Add("Origin", "https://localhost");
        return await Browser.SubmitAsync(browser, Login, "login", new Dictionary<string, string>
        {
            ["Input.Passkey.CredentialJson"] = passkey.Assert(challenge, userId),
        });
    }

    [Fact]
    public async Task RegisteringWhereNoConfirmationIsAsked_BeginsASession()
    {
        await using var portal = new SessionPortal(app, services =>
            services.PostConfigure<IdentityOptions>(identity => identity.SignIn.RequireConfirmedAccount = false));
        using var browser = portal.Browser();

        await Browser.SubmitAsync(browser, "/Account/Register", "register", new Dictionary<string, string>
        {
            ["Input.Email"] = NewEmail(),
            ["Input.Password"] = PortalApp.Password,
            ["Input.ConfirmPassword"] = PortalApp.Password,
        });

        ShouldBeNew(browser, portal);
    }

    [Fact]
    public async Task TheSignInProvider_BeginsASession_AndWhatItSaidStaysThroughRenewals()
    {
        await using var idp = new FakeProvider();
        await using var portal = new SessionPortal(app, provider: idp);
        var email = NewEmail();
        idp.User = new FakeUser(Guid.NewGuid().ToString("N"), email, EmailVerified: true, Amr: ["pwd", "mfa"]);
        using var browser = portal.Browser();

        (await Browser.GetAsync(browser, "/requests")).PathAndQuery.ShouldBe("/requests");
        ShouldBeNew(browser, portal);
        var start = browser.Start;

        // Rebuilt from the account, and then signed in again after a change to the account.
        portal.Clock.Advance(TimeSpan.FromMinutes(2));
        await Browser.GetAsync(browser, "/requests");
        portal.Clock.Advance(TimeSpan.FromMinutes(2));
        var saved = await Browser.SubmitAsync(browser, "/Account/Manage", "profile", new Dictionary<string, string> { ["Input.PhoneNumber"] = "555-0100" });
        saved.Html.ShouldContain("Your profile has been updated");

        browser.IssuedAt.ShouldBe(portal.Clock.GetUtcNow(), TimeSpan.FromSeconds(1));
        browser.Start.ShouldBe(start);
        browser.Claim(ProviderSignIn.SessionClaim).ShouldBe(FakeProvider.Issuer);
        browser.Claim(ProviderSignIn.SecondFactorClaim).ShouldBe(FakeProvider.Issuer);
        (await app.AuditEventsAsync(email)).ShouldNotContain(e => e.Action == PortalAuditActions.SignInFailed);
    }

    [Fact]
    public async Task TheEmergencySignIn_BeginsASession()
    {
        await using var idp = new FakeProvider();
        await using var portal = new SessionPortal(app, provider: idp, settings: ("Auth:Provider:EmergencyAdminSignIn", "true"));
        var email = NewEmail();
        await app.CreateUserAsync(email, roles: "PortalAdmin");
        using var browser = portal.Browser();

        await Browser.SubmitAsync(browser, ProviderOptions.EmergencyLoginPath, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });

        ShouldBeNew(browser, portal);
    }

    // ---- the page that says so ----

    [Fact]
    public async Task WithAProvider_AnEndedSession_StopsAtThePage_AndSaysNothingOfTheEmergencySignIn()
    {
        await using var idp = new FakeProvider();
        await using var portal = new SessionPortal(app, provider: idp, settings: ("Auth:Provider:EmergencyAdminSignIn", "true"));
        idp.User = new FakeUser(Guid.NewGuid().ToString("N"), NewEmail(), EmailVerified: true);
        using var browser = portal.Browser();
        await Browser.GetAsync(browser, "/requests");
        var before = idp.LastAuthorization;
        portal.Clock.Advance(TimeSpan.FromMinutes(31));

        // The provider would sign the same person in again at once; the portal does not ask it until they say so.
        var page = await Browser.GetAsync(browser, "/requests");
        page.PathAndQuery.ShouldBe($"{Expired}?reason=idle&returnUrl=%2Frequests");
        page.Html.ShouldNotContain("mergency");
        idp.LastAuthorization.ShouldBeSameAs(before);
        // Nor does loading the page again.
        (await Browser.GetAsync(browser, page.PathAndQuery)).PathAndQuery.ShouldBe(page.PathAndQuery);
        idp.LastAuthorization.ShouldBeSameAs(before);

        (await Browser.GetAsync(browser, $"{Login}?ReturnUrl=%2Frequests")).PathAndQuery.ShouldBe("/requests");
        idp.LastAuthorization.ShouldNotBeSameAs(before);
    }

    [Theory]
    [InlineData("", "Your session has ended.")]
    [InlineData("?reason=idle", "There was no activity for 30 minutes")]
    [InlineData("?reason=limit", "You signed in 8 hours ago")]
    [InlineData("?reason=%3Cb%3E", "Your session has ended.")]
    public async Task AVisitor_CanReadThePage(string query, string says)
    {
        var portal = ordinary.Portal;
        using var browser = portal.Browser();

        var page = await Browser.GetAsync(browser, Expired + query);

        page.Status.ShouldBe(HttpStatusCode.OK);
        page.PathAndQuery.ShouldBe(Expired + query);
        page.Html.ShouldContain("You were signed out");
        page.Html.ShouldContain(says);
    }

    [Theory]
    [InlineData("https://elsewhere.example/")]
    [InlineData("//elsewhere.example/")]
    [InlineData("/\\elsewhere.example/")]
    [InlineData("javascript:alert(1)")]
    [InlineData("/Account/SessionExpired?reason=idle")]
    public async Task ThePage_LeadsNowhereButBackIntoThePortal(string returnUrl)
    {
        var portal = ordinary.Portal;
        using var browser = portal.Browser();
        var address = $"{Expired}?reason=idle&returnUrl={Uri.EscapeDataString(returnUrl)}";

        (await Browser.GetAsync(browser, address)).Html.ShouldContain("href=\"Account/Login\"");
        await SignInAsync(browser, await NewUserAsync());
        (await Browser.GetAsync(browser, address)).Url.ShouldBe(new Uri("https://localhost/"));
    }

    [Fact]
    public async Task ThePagesScript_LeavingWhenIdle_EndsTheSession()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        // A little ahead of the cookie, which was last renewed after the person's last movement.
        portal.Clock.Advance(TimeSpan.FromMinutes(28.5));

        var page = await Browser.GetAsync(browser, $"{Expired}?reason=idle&returnUrl=%2Frequests");

        page.PathAndQuery.ShouldBe($"{Expired}?reason=idle&returnUrl=%2Frequests");
        browser.Session.ShouldBeNull();
        (await EndsAsync(email)).ShouldHaveSingleItem().Detail.ShouldStartWith("Signed out after 30 minutes without activity");
    }

    [Fact]
    public async Task ALinkToThePage_DoesNotSignOutSomeoneWhoIsActive()
    {
        var portal = ordinary.Portal;
        var email = await NewUserAsync();
        using var browser = portal.Browser();
        await SignInAsync(browser, email);
        portal.Clock.Advance(TimeSpan.FromMinutes(5));

        (await Browser.GetAsync(browser, $"{Expired}?returnUrl=%2Frequests")).PathAndQuery.ShouldBe("/requests");

        browser.Session.ShouldNotBeNull();
        (await EndsAsync(email)).ShouldBeEmpty();
    }

    [Fact]
    public async Task SigningOut_WhenTheSessionIsAlreadyOver_SaysSo()
    {
        var portal = ordinary.Portal;
        using var browser = portal.Browser();
        await SignInAsync(browser, await NewUserAsync());
        portal.Clock.Advance(TimeSpan.FromMinutes(31));

        var response = await browser.PostAsync("/Account/Logout", new FormUrlEncodedContent(new Dictionary<string, string> { ["returnUrl"] = "" }));

        response.RequestMessage!.RequestUri!.PathAndQuery.ShouldBe($"{Expired}?reason=idle");
    }

    // ---- keeping a session alive ----

    [Fact]
    public async Task KeepAlive_IsForSomeoneSignedIn_AndNeverLeadsToASignInPage()
    {
        await using var idp = new FakeProvider();
        await using var portal = new SessionPortal(app, provider: idp);
        using var browser = portal.Browser();

        (await KeepAliveAsync(browser)).ShouldBe((HttpStatusCode.Unauthorized, "signed-out"));
        idp.LastAuthorization.ShouldBeNull();
        browser.Session.ShouldBeNull();
    }

    [Fact]
    public async Task APagesConnectionComingBackByItself_IsNotActivity()
    {
        var portal = ordinary.Portal;
        using var browser = portal.Browser();
        await SignInAsync(browser, await NewUserAsync());
        portal.Clock.Advance(TimeSpan.FromMinutes(20));

        await browser.PostAsync("/_blazor/negotiate?negotiateVersion=1", null);

        portal.Clock.Advance(TimeSpan.FromMinutes(11));
        (await KeepAliveAsync(browser)).ShouldBe((HttpStatusCode.Unauthorized, "idle"));
    }

    [Fact]
    public async Task ApiAndAcmeCalls_AreNotTouchedByASessionThatIsOver()
    {
        await using var portal = new SessionPortal(app, settings: ("Acme:Enabled", "true"));
        using var browser = portal.Browser();
        await SignInAsync(browser, await NewUserAsync());
        var cookie = browser.Session!;
        portal.Clock.Advance(TimeSpan.FromHours(9));

        foreach (var (path, status) in new[]
                 {
                     ("/api/v1/profiles", HttpStatusCode.Unauthorized),
                     ("/.well-known/oauth-authorization-server", HttpStatusCode.OK),
                     ("/acme/directory", HttpStatusCode.OK),
                 })
        {
            browser.Session = cookie;
            var answer = await browser.GetAsync(path);
            answer.StatusCode.ShouldBe(status, path);
            answer.RequestMessage!.RequestUri!.AbsolutePath.ShouldBe(path);
        }
    }

    // ---- an open page ----

    [Fact]
    public async Task AnOpenPage_LeftIdle_IsSentAway_AndNothingOnItIsCarriedOut()
    {
        var portal = ordinary.Portal;
        await using var page = await OpenPage.StartAsync(portal, User(portal));
        portal.Clock.Advance(TimeSpan.FromMinutes(29));
        (await page.ClickAsync()).ShouldBeTrue();
        portal.Clock.Advance(TimeSpan.FromMinutes(29));
        (await page.IsStillGoodAsync()).ShouldBeTrue();   // the click counted

        portal.Clock.Advance(TimeSpan.FromMinutes(2));

        (await page.ClickAsync()).ShouldBeFalse();
        page.LeftFor.ShouldBe($"{Expired}?returnUrl=%2Fra%2Fqueue");
        (await page.IsStillGoodAsync()).ShouldBeFalse();
        (await page.ClickAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task AnOpenPage_InUsePastTheLimit_IsSentAway()
    {
        var portal = ordinary.Portal;
        await using var page = await OpenPage.StartAsync(portal, User(portal));
        for (var i = 0; i < 23; i++)
        {
            portal.Clock.Advance(TimeSpan.FromMinutes(20));
            (await page.ClickAsync()).ShouldBeTrue();
        }

        portal.Clock.Advance(TimeSpan.FromMinutes(21));

        (await page.IsStillGoodAsync()).ShouldBeFalse();
        (await page.ClickAsync()).ShouldBeFalse();
        page.LeftFor.ShouldNotBeNull();
    }

    [Fact]
    public async Task ActivityOnOnePage_KeepsTheSessionsOtherPages()
    {
        var portal = ordinary.Portal;
        var user = User(portal);
        await using var one = await OpenPage.StartAsync(portal, user);
        await using var other = await OpenPage.StartAsync(portal, user);
        await using var stranger = await OpenPage.StartAsync(portal, User(portal));
        portal.Clock.Advance(TimeSpan.FromMinutes(20));
        (await one.ClickAsync()).ShouldBeTrue();

        portal.Clock.Advance(TimeSpan.FromMinutes(20));

        (await other.IsStillGoodAsync()).ShouldBeTrue();
        (await stranger.IsStillGoodAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task AnOpenPage_WhoseSessionIsFoundOver_IsSentAwayWithoutAClick()
    {
        var portal = ordinary.Portal;
        await using var page = await OpenPage.StartAsync(portal, User(portal));

        page.SignedOut();   // what the once-a-minute check does with a session that is over, or whose account changed

        page.LeftFor.ShouldBe($"{Expired}?returnUrl=%2Fra%2Fqueue");
        (await page.ClickAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task AVisitorsOpenPage_HasNoLimit()
    {
        var portal = ordinary.Portal;
        await using var page = await OpenPage.StartAsync(portal, new ClaimsPrincipal(new ClaimsIdentity()));

        portal.Clock.Advance(TimeSpan.FromHours(10));

        (await page.ClickAsync()).ShouldBeTrue();
        page.LeftFor.ShouldBeNull();
    }

    // ---- settings ----

    [Fact]
    public async Task TheLimits_AreSettings()
    {
        await using var portal = new SessionPortal(app, settings: [("Auth:Session:IdleTimeout", "00:10:00"), ("Auth:Session:MaxSessionLength", "01:00:00")]);
        using var browser = portal.Browser();
        await SignInAsync(browser, await NewUserAsync());
        (await browser.GetStringAsync("/requests")).ShouldContain("name=\"sigyll-idle-minutes\" content=\"10\"");

        portal.Clock.Advance(TimeSpan.FromMinutes(11));

        (await Browser.GetAsync(browser, "/requests")).Html.ShouldContain("There was no activity for 10 minutes");
        (await browser.GetStringAsync(Expired)).ShouldContain("1 hour after signing in");
        (await browser.GetStringAsync(Login)).ShouldNotContain("sigyll-idle-minutes");
    }

    [Theory]
    [InlineData("Auth:Session:IdleTimeout", "30")]   // read as 30 days
    [InlineData("Auth:Session:IdleTimeout", "00:00:00")]
    [InlineData("Auth:Session:MaxSessionLength", "-01:00:00")]
    [InlineData("Auth:Session:AccountCheckInterval", "00:20:00")]
    public void ASettingThatWouldLeaveNoRealLimit_StopsThePortalAtStart(string key, string value) =>
        Should.Throw<OptionsValidationException>(() => new SessionPortal(app, settings: (key, value)))
            .Message.ShouldContain("Auth:Session");

    // ---- helpers ----

    private static string NewEmail() => $"session-{Guid.NewGuid():N}@example.test";

    private async Task<string> NewUserAsync()
    {
        var portal = ordinary.Portal;
        var email = NewEmail();
        await app.CreateUserAsync(email);
        return email;
    }

    private static Task<Page> SignInAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, Login, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });

    private static async Task<(HttpStatusCode Status, string Body)> KeepAliveAsync(HttpClient browser)
    {
        var answer = await browser.PostAsync(PortalSession.KeepAlivePath, null);
        answer.RequestMessage!.RequestUri!.PathAndQuery.ShouldBe(PortalSession.KeepAlivePath);
        return (answer.StatusCode, await answer.Content.ReadAsStringAsync());
    }

    private async Task<List<AuditEvent>> EndsAsync(string email) =>
        [.. (await app.AuditEventsAsync(email)).Where(e => e.Action == PortalAuditActions.SessionEnded)];

    /// <summary>A session that began now, and goes with the browser.</summary>
    private static void ShouldBeNew(SessionBrowser browser, SessionPortal portal)
    {
        browser.Session.ShouldNotBeNull();
        browser.Start.ShouldBe(portal.Clock.GetUtcNow().ToUnixTimeSeconds().ToString());
        browser.Claim(PortalSession.IdClaimType).ShouldNotBeNullOrEmpty();
        browser.IsPersistent.ShouldBeFalse();
    }

    /// <summary>Someone signed in, as an open page sees them.</summary>
    private static ClaimsPrincipal User(SessionPortal portal) => new(new ClaimsIdentity(
    [
        new Claim(ClaimTypes.NameIdentifier, "nobody-stored"),
        new Claim(ClaimTypes.Name, "someone@example.test"),
        new Claim(PortalSession.StartClaimType, portal.Clock.GetUtcNow().ToUnixTimeSeconds().ToString()),
        new Claim(PortalSession.IdClaimType, Guid.NewGuid().ToString("N")),
    ], "test"));

    /// <summary>A page open in a browser: the portal's own services for one circuit, without the browser.</summary>
    private sealed class OpenPage : IAsyncDisposable
    {
        private readonly AsyncServiceScope _scope;
        private readonly CircuitHandler _handler;
        private readonly RecordingNavigation _navigation = new();

        private OpenPage(SessionPortal portal, ClaimsPrincipal user)
        {
            _scope = portal.Services.CreateAsyncScope();
            User = user;
            SetUser(user);
            // The portal's handler, but told where to go by a stand-in: the real one needs a browser on the line.
            var type = typeof(PortalSession).Assembly.GetType("Sigyll.Portal.Components.Account.SessionCircuitHandler")!;
            _scope.ServiceProvider.GetServices<CircuitHandler>().ShouldContain(h => h.GetType() == type);
            _handler = (CircuitHandler)ActivatorUtilities.CreateInstance(_scope.ServiceProvider, type, (NavigationManager)_navigation);
        }

        private ClaimsPrincipal User { get; }

        public string? LeftFor => _navigation.LeftFor;

        public static async Task<OpenPage> StartAsync(SessionPortal portal, ClaimsPrincipal user)
        {
            var page = new OpenPage(portal, user);
            await page._handler.OnCircuitOpenedAsync(null!, default);
            return page;
        }

        /// <summary>Whether what the person clicked was carried out.</summary>
        public async Task<bool> ClickAsync()
        {
            var done = false;
            await _handler.CreateInboundActivityHandler(_ => { done = true; return Task.CompletedTask; })(null!);
            return done;
        }

        /// <summary>The limits as the once-a-minute check asks about them.</summary>
        public Task<bool> IsStillGoodAsync() =>
            Task.FromResult(_scope.ServiceProvider.GetRequiredService<CircuitSession>().EndOf(User) is null);

        public void SignedOut() => SetUser(new ClaimsPrincipal(new ClaimsIdentity()));

        private void SetUser(ClaimsPrincipal user) =>
            ((IHostEnvironmentAuthenticationStateProvider)_scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>())
                .SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));

        public ValueTask DisposeAsync()
        {
            ((IDisposable)_handler).Dispose();
            return _scope.DisposeAsync();
        }

        private sealed class RecordingNavigation : NavigationManager
        {
            public RecordingNavigation() => Initialize("https://localhost/", "https://localhost/ra/queue");
            public string? LeftFor { get; private set; }

            protected override void NavigateToCore(string uri, NavigationOptions options)
            {
                options.ForceLoad.ShouldBeTrue();
                LeftFor.ShouldBeNull();
                LeftFor = uri;
            }
        }
    }

    private sealed class LastCode : Services.Email.ISignInCodeMailer
    {
        public string Code { get; private set; } = "";

        public Task<bool> SendSignInCodeAsync(PortalUser user, string email, string code)
        {
            Code = code;
            return Task.FromResult(true);
        }
    }

    /// <summary>A passkey kept in memory: what an authenticator holds and how it answers a sign-in.</summary>
    private sealed class SoftPasskey : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly byte[] _id = Guid.NewGuid().ToByteArray();

        public UserPasskeyInfo Info => new(_id, CosePublicKey(), DateTimeOffset.UtcNow, signCount: 0, transports: ["internal"],
            isUserVerified: true, isBackupEligible: false, isBackedUp: false, attestationObject: [4], clientDataJson: [5]);

        public string Assert(string challenge, string userId)
        {
            var clientData = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.get", challenge, origin = "https://localhost", crossOrigin = false });
            // The relying party, then "present and verified", then a signature counter of zero.
            byte[] authenticatorData = [.. SHA256.HashData("localhost"u8), 0x05, 0, 0, 0, 0];
            var signature = _key.SignData([.. authenticatorData, .. SHA256.HashData(clientData)], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            return JsonSerializer.Serialize(new
            {
                id = Encode(_id),
                rawId = Encode(_id),
                type = "public-key",
                clientExtensionResults = new { },
                response = new
                {
                    clientDataJSON = Encode(clientData),
                    authenticatorData = Encode(authenticatorData),
                    signature = Encode(signature),
                    userHandle = Encode(Encoding.UTF8.GetBytes(userId)),
                },
            });
        }

        private static string Encode(byte[] bytes) => System.Buffers.Text.Base64Url.EncodeToString(bytes);

        private byte[] CosePublicKey()
        {
            var point = _key.ExportParameters(false).Q;
            // A COSE key: an elliptic curve key (1: 2) for ES256 (3: -7) on P-256 (-1: 1), then x (-2) and y (-3).
            return [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, .. point.X!, 0x22, 0x58, 0x20, .. point.Y!];
        }

        public void Dispose() => _key.Dispose();
    }
}
