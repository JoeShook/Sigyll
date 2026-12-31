#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Staff;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// An account belongs to whoever reads the mail at its address. Whatever was put on it before the address was
/// confirmed is gone once it is, and an address can't be given to an account by someone who only follows a link.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class EmailProofTests(PortalApp app)
{
    private const string Login = "/Account/Login";
    private const string NewPassword = "Another-correct-horse-2";

    [Fact]
    public async Task Registering_AsksForNoPassword()
    {
        var email = NewEmail();
        using var browser = app.Browser();
        (await Browser.GetAsync(browser, "/Account/Register")).Html.ShouldNotContain("type=\"password\"");

        var page = await Browser.SubmitAsync(browser, "/Account/Register", "register", new Dictionary<string, string> { ["Input.Email"] = email });

        page.Url.AbsolutePath.ShouldBe("/Account/RegisterConfirmation");
        var user = (await app.FindUserAsync(email)).ShouldNotBeNull();
        user.PasswordHash.ShouldBeNull();
        user.EmailConfirmed.ShouldBeFalse();
    }

    [Fact]
    public async Task ConfirmingAnAddress_ClearsWhatWasSetUpBeforeIt_AndAsksForAPassword()
    {
        var email = NewEmail();
        var key = await app.CreateUserAsync(email, authenticator: true, passkeys: 2);
        await app.RecoveryCodesAsync(email);
        await UnconfirmAsync(email);
        using var browser = app.Browser();

        var page = await Browser.GetAsync(browser, await ConfirmLinkAsync(email));

        page.Url.AbsolutePath.ShouldBe("/Account/ResetPassword");
        page.Html.ShouldContain("Your email address is confirmed");
        var user = (await app.FindUserAsync(email)).ShouldNotBeNull();
        user.EmailConfirmed.ShouldBeTrue();
        user.PasswordHash.ShouldBeNull();
        user.TwoFactorEnabled.ShouldBeFalse();
        (await app.WithUserAsync(email, (users, u) => users.GetPasskeysAsync(u))).ShouldBeEmpty();
        (await app.WithUserAsync(email, (users, u) => users.CountRecoveryCodesAsync(u))).ShouldBe(0);
        (await app.WithUserAsync(email, (users, u) => users.GetAuthenticatorKeyAsync(u))).ShouldNotBe(key);
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Action == PortalAuditActions.SecurityChanged
            && e.Detail!.StartsWith("Email address confirmed; removed what was set up before: password, 2 passkeys, authenticator app, recovery codes"));

        // The password from before no longer signs in; the one chosen now does.
        (await SignInAsync(app.Browser(), email, PortalApp.Password)).Html.ShouldContain("Invalid login attempt");
        await Browser.SubmitAsync(browser, page.PathAndQuery, "reset-password", new Dictionary<string, string>
        {
            ["Input.Email"] = email, ["Input.Password"] = NewPassword, ["Input.ConfirmPassword"] = NewPassword,
        });
        (await SignInAsync(browser, email, NewPassword)).Url.AbsolutePath.ShouldBe("/");
    }

    [Fact]
    public async Task ConfirmingAgain_ClearsNothing()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email, passkeys: 1);
        using var browser = app.Browser();

        var page = await Browser.GetAsync(browser, await ConfirmLinkAsync(email));

        page.Url.AbsolutePath.ShouldBe("/Account/ConfirmEmail");
        page.Html.ShouldContain("Thank you for confirming your email");
        (await app.WithUserAsync(email, (users, u) => users.GetPasskeysAsync(u))).Count.ShouldBe(1);
        (await SignInAsync(browser, email, PortalApp.Password)).Url.AbsolutePath.ShouldBe("/");
    }

    [Theory]
    [InlineData("not-a-code")]
    [InlineData("%%%")]
    public async Task AWrongLink_ConfirmsNothing_AndSaysWhatToDo(string code)
    {
        var email = NewEmail();
        await app.CreateUserAsync(email);
        await UnconfirmAsync(email);
        var id = (await app.FindUserAsync(email))!.Id;
        using var browser = app.Browser();

        var page = await Browser.GetAsync(browser, $"/Account/ConfirmEmail?userId={id}&code={Uri.EscapeDataString(code)}");

        page.Html.ShouldContain("Account/ResendEmailConfirmation");
        page.Html.ShouldContain("Account/ForgotPassword");
        var user = (await app.FindUserAsync(email))!;
        user.EmailConfirmed.ShouldBeFalse();
        user.PasswordHash.ShouldNotBeNull();
    }

    [Fact]
    public async Task AnAccountWithAnUnconfirmedAddress_CanNotBeMadeStaff()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email);
        await UnconfirmAsync(email);
        var admin = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, PortalApp.BootstrapAdmin), new Claim(ClaimTypes.Role, StaffService.PortalAdmin)],
            "test", ClaimTypes.Name, ClaimTypes.Role));
        await using var scope = app.Factory.Services.CreateAsyncScope();
        var staff = scope.ServiceProvider.GetRequiredService<StaffService>();

        (await Should.ThrowAsync<StaffException>(() => staff.GrantAsync(admin, email, StaffService.Ra)))
            .Message.ShouldContain("has not confirmed");

        (await app.WithUserAsync(email, (users, u) => users.GetRolesAsync(u))).ShouldBeEmpty();
    }

    [Fact]
    public async Task APasswordReset_RemovesARequestersPasskeys_AndKeepsTheirAuthenticator()
    {
        var email = NewEmail();
        await app.CreateUserAsync(email, authenticator: true, passkeys: 2);
        using var browser = app.Browser();

        var page = await ResetPasswordAsync(browser, email);

        page.Html.ShouldContain("Your password has been reset");
        page.Html.ShouldContain("2 passkeys");
        page.Html.ShouldContain("removed");
        (await app.WithUserAsync(email, (users, u) => users.GetPasskeysAsync(u))).ShouldBeEmpty();
        (await app.WithUserAsync(email, (users, u) => users.GetTwoFactorEnabledAsync(u))).ShouldBeTrue();
        (await app.AuditEventsAsync(email)).ShouldContain(e => e.Detail!.StartsWith("2 passkeys removed with the password reset"));
    }

    [Fact]
    public async Task APasswordReset_ListsAStaffMembersPasskeys_AndKeepsThem()
    {
        // The passkey is their second factor: were it removed, reading their mail would be enough to become staff.
        var email = NewEmail();
        await app.CreateUserAsync(email, passkeys: 1, roles: "RA");
        await app.WithUserAsync(email, async (users, u) =>
        {
            var passkey = (await users.GetPasskeysAsync(u)).Single();
            passkey.Name = "Office <laptop>";
            return await users.AddOrUpdatePasskeyAsync(u, passkey);
        });
        using var browser = app.Browser();

        var page = await ResetPasswordAsync(browser, email);

        page.Html.ShouldContain("Office &lt;laptop&gt;");
        (await app.WithUserAsync(email, (users, u) => users.GetPasskeysAsync(u))).Count.ShouldBe(1);
        (await SignInAsync(browser, email, NewPassword)).Html.ShouldContain("This account also needs your passkey");
    }

    [Fact]
    public async Task ANewAddress_IsTakenOnlyInTheBrowserOfTheAccountThatAskedForIt()
    {
        var email = NewEmail();
        var wanted = NewEmail();
        await app.CreateUserAsync(email);
        var link = await app.WithUserAsync(email, async (users, u) =>
            $"/Account/ConfirmEmailChange?userId={u.Id}&email={Uri.EscapeDataString(wanted)}&code={Encode(await users.GenerateChangeEmailTokenAsync(u, wanted))}");

        // Whoever reads the mail at the address, signed in as nobody or as someone else.
        using var stranger = app.Browser();
        (await Browser.GetAsync(stranger, link)).Url.AbsolutePath.ShouldBe(Login);
        var other = NewEmail();
        await app.CreateUserAsync(other);
        await SignInAsync(stranger, other, PortalApp.Password);
        (await Browser.GetAsync(stranger, link)).Html.ShouldContain("another account");
        (await app.FindUserAsync(wanted)).ShouldBeNull();

        // The person who asked for the change.
        using var owner = app.Browser();
        await SignInAsync(owner, email, PortalApp.Password);
        (await Browser.GetAsync(owner, link)).Html.ShouldContain("Thank you for confirming your email change");
        (await app.FindUserAsync(wanted)).ShouldNotBeNull();
    }

    private static string NewEmail() => $"proof-{Guid.NewGuid():N}@example.test";

    private static string Encode(string code) => WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(code));

    /// <summary>As someone leaves an account they registered under an address that is not theirs.</summary>
    private Task UnconfirmAsync(string email) => app.WithUserAsync(email, async (users, user) =>
    {
        user.EmailConfirmed = false;
        (await users.UpdateAsync(user)).Succeeded.ShouldBeTrue();
        return true;
    });

    /// <summary>The link the portal mails to the address.</summary>
    private Task<string> ConfirmLinkAsync(string email) => app.WithUserAsync(email, async (users, user) =>
        $"/Account/ConfirmEmail?userId={user.Id}&code={Encode(await users.GenerateEmailConfirmationTokenAsync(user))}");

    private async Task<Page> ResetPasswordAsync(HttpClient browser, string email)
    {
        var code = await app.WithUserAsync(email, (users, user) => users.GeneratePasswordResetTokenAsync(user));
        return await Browser.SubmitAsync(browser, $"/Account/ResetPassword?code={Encode(code)}", "reset-password", new Dictionary<string, string>
        {
            ["Input.Email"] = email, ["Input.Password"] = NewPassword, ["Input.ConfirmPassword"] = NewPassword,
        });
    }

    private static Task<Page> SignInAsync(HttpClient browser, string email, string password) =>
        Browser.SubmitAsync(browser, Login, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = password,
        });
}
