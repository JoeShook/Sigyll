#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Email;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>A code sent by email as a requester's second sign-in step, on a portal that has a mail server.</summary>
[Collection(PortalAppCollection.Name)]
public class EmailCodeTests(PortalApp app)
{
    private const string Login = "/Account/Login";
    private const string Codes = "/Account/Manage/EmailCodes";
    private const string TwoFactor = "/Account/Manage/TwoFactorAuthentication";
    private const string EnterCode = "/Account/LoginWithEmailCode";

    [Fact]
    public async Task ARequester_TurnsOnEmailedCodes_ByEnteringOne_AndThenSignsInWithOne()
    {
        var mail = new Mailbox();
        await using var portal = WithMail(mail);
        var email = NewEmail();
        await app.CreateUserAsync(email);

        using (var browser = Open(portal))
        {
            (await SignInWithPasswordAsync(browser, email)).Url.AbsolutePath.ShouldBe("/");
            (await Browser.GetAsync(browser, TwoFactor)).Html.ShouldContain("Set up codes by email");

            var sent = await Browser.SubmitAsync(browser, Codes, "send-email-code", new Dictionary<string, string>());
            sent.Html.ShouldContain("We sent a code to your email address");

            // A wrong code turns nothing on.
            (await Browser.SubmitAsync(browser, Codes, "turn-on-email-codes", new Dictionary<string, string> { ["Input.Code"] = Wrong(mail.Code(email)) }))
                .Html.ShouldContain("That code is wrong or has expired");
            (await app.WithUserAsync(email, EmailCodes.IsOnAsync)).ShouldBeFalse();

            var on = await Browser.SubmitAsync(browser, Codes, "turn-on-email-codes", new Dictionary<string, string> { ["Input.Code"] = mail.Code(email) });
            on.Url.AbsolutePath.ShouldBe(TwoFactor);
            on.Html.ShouldContain("Sign-in codes by email are on");
            (await app.WithUserAsync(email, EmailCodes.IsOnAsync)).ShouldBeTrue();
        }

        using (var browser = Open(portal))
        {
            // The password alone no longer signs in: a new code is mailed.
            var before = mail.Count(email);
            var step = await SignInWithPasswordAsync(browser, email);
            step.Url.AbsolutePath.ShouldBe(EnterCode);
            step.Html.ShouldContain("We sent a code to your email address");
            mail.Count(email).ShouldBe(before + 1);
            (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe(Login);

            (await Browser.SubmitAsync(browser, step.PathAndQuery, "login-with-email-code", new Dictionary<string, string> { ["Input.Code"] = Wrong(mail.Code(email)) }))
                .Html.ShouldContain("That code is wrong or has expired");

            // Asking again at once sends nothing more.
            (await Browser.SubmitAsync(browser, step.PathAndQuery, "resend-email-code", new Dictionary<string, string>()))
                .Html.ShouldContain("A code was sent moments ago");
            mail.Count(email).ShouldBe(before + 1);

            (await Browser.SubmitAsync(browser, step.PathAndQuery, "login-with-email-code", new Dictionary<string, string> { ["Input.Code"] = mail.Code(email) }))
                .Url.AbsolutePath.ShouldBe("/");
            (await Browser.GetAsync(browser, "/requests")).Url.AbsolutePath.ShouldBe("/requests");
        }

        var audit = await app.AuditEventsAsync(email);
        audit.ShouldContain(e => e.Action == PortalAuditActions.SecurityChanged && e.Detail!.Contains("Emailed codes turned on"));
        audit.ShouldContain(e => e.Action == PortalAuditActions.SignInFailed && e.Detail!.Contains("Wrong emailed code"));
        audit.ShouldContain(e => e.Action == PortalAuditActions.SignedIn && e.Detail!.Contains("Password and emailed code"));
    }

    [Fact]
    public async Task TurningEmailedCodesOff_GoesBackToThePasswordAlone()
    {
        var mail = new Mailbox();
        await using var portal = WithMail(mail);
        var email = NewEmail();
        await app.CreateUserAsync(email);
        using var browser = Open(portal);
        await SignInWithPasswordAsync(browser, email);
        await TurnOnAsync(browser, mail, email);

        var off = await Browser.SubmitAsync(browser, Codes, "turn-off-email-codes", new Dictionary<string, string>());

        off.Html.ShouldContain("Sign-in codes by email are off");
        (await app.WithUserAsync(email, EmailCodes.IsMarkedAsync)).ShouldBeFalse();
        using var again = Open(portal);
        (await SignInWithPasswordAsync(again, email)).Url.AbsolutePath.ShouldBe("/");
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Detail!.Contains("Emailed codes turned off"));
    }

    [Fact]
    public async Task SettingUpTheAuthenticatorApp_TakesOverFromEmailedCodes()
    {
        var mail = new Mailbox();
        await using var portal = WithMail(mail);
        var email = NewEmail();
        await app.CreateUserAsync(email);
        using var browser = Open(portal);
        await SignInWithPasswordAsync(browser, email);
        await TurnOnAsync(browser, mail, email);

        // What the set-up page does once the app's first code checks out.
        var key = await app.WithUserAsync(email, async (users, user) =>
        {
            await users.ResetAuthenticatorKeyAsync(user);
            await EmailCodes.ForgetAsync(users, user);
            await users.SetTwoFactorEnabledAsync(user, true);
            return await users.GetAuthenticatorKeyAsync(user);
        });

        using var again = Open(portal);
        var step = await SignInWithPasswordAsync(again, email);
        step.Url.AbsolutePath.ShouldBe("/Account/LoginWith2fa");
        (await Browser.SubmitAsync(again, step.PathAndQuery, "login-with-2fa", new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) }))
            .Url.AbsolutePath.ShouldBe("/");
    }

    [Theory]
    [InlineData("RA")]
    [InlineData("PortalAdmin")]
    public async Task Staff_AreNotOfferedEmailedCodes(string role)
    {
        var mail = new Mailbox();
        await using var portal = WithMail(mail);
        var email = NewEmail();
        var key = await app.CreateUserAsync(email, authenticator: true, roles: role);
        using var browser = Open(portal);
        var step = await SignInWithPasswordAsync(browser, email);
        await Browser.SubmitAsync(browser, step.PathAndQuery, "login-with-2fa", new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });

        (await Browser.GetAsync(browser, TwoFactor)).Html.ShouldNotContain("Set up codes by email");
        var page = await Browser.GetAsync(browser, Codes);
        page.Html.ShouldContain("RA staff sign in with an authenticator app or a passkey");
        page.Html.ShouldNotContain("send-email-code");
    }

    [Fact]
    public async Task ARequesterMadeStaff_MustStillSetUpARealSecondFactor()
    {
        var mail = new Mailbox();
        await using var portal = WithMail(mail);
        var email = NewEmail();
        await app.CreateUserAsync(email);
        using (var browser = Open(portal))
        {
            await SignInWithPasswordAsync(browser, email);
            await TurnOnAsync(browser, mail, email);
        }
        await app.WithUserAsync(email, async (users, user) => (await users.AddToRoleAsync(user, "RA")).Succeeded);

        (await app.WithUserAsync(email, StaffMfa.HasSecondFactorAsync)).ShouldBeFalse();
        using var staff = Open(portal);
        var step = await SignInWithPasswordAsync(staff, email);
        step.Url.AbsolutePath.ShouldBe(EnterCode);
        await Browser.SubmitAsync(staff, step.PathAndQuery, "login-with-email-code", new Dictionary<string, string> { ["Input.Code"] = mail.Code(email) });

        // Signed in, but the emailed code counts for nothing: only the account pages, to set up a real one.
        var queue = await Browser.GetAsync(staff, "/ra/queue");
        queue.Url.AbsolutePath.ShouldBe(TwoFactor);
        queue.Html.ShouldContain("RA staff need a second factor");
    }

    [Fact]
    public async Task APortalWithoutAMailServer_DoesNotOfferEmailedCodes()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email);
        using var browser = app.Browser();
        await SignInWithPasswordAsync(browser, email);

        (await Browser.GetAsync(browser, TwoFactor)).Html.ShouldNotContain("Set up codes by email");
        var page = await Browser.GetAsync(browser, Codes);
        page.Html.ShouldContain("not set up to send email");
        page.Html.ShouldNotContain("send-email-code");
    }

    [Fact]
    public async Task AMailServerThatRefuses_SaysSo_AndTurnsNothingOn()
    {
        var mail = new Mailbox { Refuse = true };
        await using var portal = WithMail(mail);
        var email = NewEmail();
        await app.CreateUserAsync(email);
        using var browser = Open(portal);
        await SignInWithPasswordAsync(browser, email);

        (await Browser.SubmitAsync(browser, Codes, "send-email-code", new Dictionary<string, string>()))
            .Html.ShouldContain("The code could not be sent");
        (await app.WithUserAsync(email, EmailCodes.IsOnAsync)).ShouldBeFalse();
    }

    private static async Task TurnOnAsync(HttpClient browser, Mailbox mail, string email)
    {
        await Browser.SubmitAsync(browser, Codes, "send-email-code", new Dictionary<string, string>());
        (await Browser.SubmitAsync(browser, Codes, "turn-on-email-codes", new Dictionary<string, string> { ["Input.Code"] = mail.Code(email) }))
            .Html.ShouldContain("Sign-in codes by email are on");
    }

    private WebApplicationFactory<Program> WithMail(Mailbox mail) =>
        app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<ISignInCodeMailer>(mail)));

    private static HttpClient Open(WebApplicationFactory<Program> portal) => portal.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = true,
        HandleCookies = true,
    });

    private static string NewEmail() => $"codes-{Guid.NewGuid():N}@example.test";

    private static string Wrong(string code) => code == "000000" ? "111111" : "000000";

    private static Task<Page> SignInWithPasswordAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, Login, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });

    /// <summary>Stands in for the mail server: keeps each code it is asked to send.</summary>
    private sealed class Mailbox : ISignInCodeMailer
    {
        private readonly ConcurrentDictionary<string, List<string>> _codes = new();

        public bool Refuse { get; init; }

        public Task<bool> SendSignInCodeAsync(PortalUser user, string email, string code)
        {
            if (Refuse) return Task.FromResult(false);
            lock (_codes) _codes.GetOrAdd(email, _ => []).Add(code);
            return Task.FromResult(true);
        }

        public string Code(string email) => _codes[email][^1];

        public int Count(string email) => _codes.TryGetValue(email, out var codes) ? codes.Count : 0;
    }
}
