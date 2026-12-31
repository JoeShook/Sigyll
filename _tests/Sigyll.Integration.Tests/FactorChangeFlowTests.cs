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
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// An operator who has a second factor confirms it's them with it before changing any of their factors; being signed
/// in is not enough. An operator with none yet sets up their first one without being asked. Also: what an account
/// may do, and whether it exists, is looked at again on the session's next request.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class FactorChangeFlowTests(SigyllApp app)
{
    private const string Manage = "/Account/Manage";
    private const string Enable = "/Account/Manage/EnableAuthenticator";
    private const string Passkeys = "/Account/Manage/Passkeys";
    private const string PasskeyOptions = "/Account/PasskeyCreationOptions";

    [Theory]
    [InlineData("ResetAuthenticator", "reset-authenticator")]
    [InlineData("GenerateRecoveryCodes", "generate-recovery-codes")]
    [InlineData("Disable2fa", "disable-2fa")]
    [InlineData("EnableAuthenticator", "send-code", false)]
    [InlineData("Passkeys", "add-passkey")]
    [InlineData("Passkeys", "update-passkey")]
    public async Task WithAFactor_ASessionAlone_ChangesNothing_AndIsSentToConfirm(string page, string form, bool authenticator = true)
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email, authenticator);
        if (authenticator) await app.RecoveryCodesAsync(email);
        using var browser = app.Browser();
        if (authenticator) await SignInAsync(browser, email, key!);
        else await PasswordAsync(browser, email);
        var passkey = await AddPasskeyAsync(email);
        var before = await FactorsAsync(email);

        // Straight to the form's address, as a script holding the session would: opening the page is not needed for it.
        var fields = new Dictionary<string, string>
        {
            ["_handler"] = form == "update-passkey" ? $"update-passkey-{passkey}" : form,
        };
        if (form == "send-code") fields["Input.Code"] = "123456";
        if (form == "add-passkey") fields["Input.CredentialJson"] = "{}";
        if (form == "update-passkey") (fields["Action"], fields["CredentialId"]) = ("delete", passkey);
        var result = await Browser.PostWithTokenAsync(browser, Manage, $"{Manage}/{page}", fields);

        result.Url.AbsolutePath.ShouldBe(RecentVerification.ConfirmPath);
        result.Url.Query.ShouldContain(Uri.EscapeDataString($"{Manage}/{page}"));
        (await FactorsAsync(email)).ShouldBe(before);
    }

    [Theory]
    [InlineData("ResetAuthenticator")]
    [InlineData("GenerateRecoveryCodes")]
    [InlineData("Disable2fa")]
    public async Task WithAFactor_OpeningThePage_AsksFirst(string page)
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);

        (await Browser.GetAsync(browser, $"{Manage}/{page}")).Url.AbsolutePath.ShouldBe(RecentVerification.ConfirmPath);
    }

    [Fact]
    public async Task ThePasskeyPrompt_IsNotStarted_ForASessionAlone()
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);

        (await PasskeyOptionsAsync(browser)).ShouldBe(HttpStatusCode.Forbidden);

        await ConfirmAsync(browser, key!, Passkeys);
        (await PasskeyOptionsAsync(browser)).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TheKeyOfAnAuthenticatorInUse_IsNeverShown_EvenAfterConfirming()
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);

        ShowsAKey(await Browser.GetAsync(browser, Enable)).ShouldBeFalse();

        await ConfirmAsync(browser, key!, Manage);
        var page = await Browser.GetAsync(browser, Enable);
        ShowsAKey(page).ShouldBeFalse();
        page.Html.ShouldContain("already set up");
        (await FactorsAsync(email)).Key.ShouldBe(key);
    }

    [Fact]
    public async Task OnceConfirmed_NewRecoveryCodes_AndAReset_GoThrough_AndTheSessionGoesOn()
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);
        await ConfirmAsync(browser, key!, $"{Manage}/GenerateRecoveryCodes");
        await AddPasskeyAsync(email);

        (await Browser.SubmitAsync(browser, $"{Manage}/GenerateRecoveryCodes", "generate-recovery-codes", new Dictionary<string, string>()))
            .Html.ShouldContain("You have generated new recovery codes.");

        // The reset changes the account's security stamp, which ends its other sessions; this one goes on, still
        // confirmed, to the page with the new key.
        var reset = await Browser.SubmitAsync(browser, $"{Manage}/ResetAuthenticator", "reset-authenticator", new Dictionary<string, string>());
        reset.Url.AbsolutePath.ShouldBe(Enable);
        ShowsAKey(reset).ShouldBeTrue();
        (await FactorsAsync(email)).Key.ShouldNotBe(key);
    }

    [Fact]
    public async Task WithOnlyAPasskey_SettingUpTheAuthenticator_AsksForThePasskeyFirst()
    {
        var email = NewEmail();
        await app.CreateOperatorAsync(email, authenticator: false);
        using var browser = app.Browser();
        await PasswordAsync(browser, email);
        await AddPasskeyAsync(email);

        var page = await Browser.GetAsync(browser, Enable);

        page.Url.AbsolutePath.ShouldBe(RecentVerification.ConfirmPath);
        page.Html.ShouldContain("Confirm with your passkey");
        (await PasskeyOptionsAsync(browser)).ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task WithNoFactorYet_TheFirstOneIsSetUp_WithoutBeingAsked_AndInOneSession()
    {
        var email = NewEmail();
        await app.CreateOperatorAsync(email, authenticator: false);
        using var browser = app.Browser();
        await PasswordAsync(browser, email);

        (await PasskeyOptionsAsync(browser)).ShouldBe(HttpStatusCode.OK);
        var setUp = await Browser.GetAsync(browser, Enable);
        setUp.Url.AbsolutePath.ShouldBe(Enable);
        ShowsAKey(setUp).ShouldBeTrue();

        // Making the key and turning the app on each change the security stamp; the session doing it goes on.
        var code = Totp.Code((await FactorsAsync(email)).Key!);
        (await Browser.SubmitAsync(browser, Enable, "send-code", new Dictionary<string, string> { ["Input.Code"] = code }))
            .Html.ShouldContain("recovery codes");
        (await Browser.GetAsync(browser, "/")).Url.AbsolutePath.ShouldBe("/");
    }

    [Fact]
    public async Task ARoleTakenAway_ClosesItsPages_OnTheNextRequest()
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email, role: SigyllRoles.Admin);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);
        var open = await Browser.GetAsync(browser, "/admin/operators");
        open.Url.AbsolutePath.ShouldBe("/admin/operators");
        open.Html.ShouldContain("Reset 2nd factor");

        await WithUserAsync(email, async (users, user) => (await users.RemoveFromRoleAsync(user, SigyllRoles.Admin)).Succeeded.ShouldBeTrue());

        (await Browser.GetAsync(browser, "/admin/operators")).Html.ShouldNotContain("Reset 2nd factor");
    }

    [Fact]
    public async Task ARemovedOperator_IsSignedOut_OnTheNextRequest()
    {
        var email = NewEmail();
        var key = await app.CreateOperatorAsync(email);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);

        await WithUserAsync(email, async (users, user) => (await users.DeleteAsync(user)).Succeeded.ShouldBeTrue());

        (await Browser.GetAsync(browser, "/")).Url.AbsolutePath.ShouldBe("/Account/Login");
    }

    private sealed record Factors(bool Authenticator, string? Key, int RecoveryCodes, int Passkeys);

    private static string NewEmail() => $"factor-{Guid.NewGuid():N}@sigyll.test";

    private static bool ShowsAKey(Page page) => page.Html.Contains("<kbd>") || page.Html.Contains("data:image/png");

    private Task<int> WithUserAsync(string email, Func<UserManager<SigyllUser>, SigyllUser, Task> work) =>
        app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            await work(users, (await users.FindByEmailAsync(email))!);
            return 0;
        });

    private Task<Factors> FactorsAsync(string email) => app.WithServicesAsync(async services =>
    {
        var users = services.GetRequiredService<UserManager<SigyllUser>>();
        var user = (await users.FindByEmailAsync(email))!;
        return new Factors(await users.GetTwoFactorEnabledAsync(user), await users.GetAuthenticatorKeyAsync(user),
            await users.CountRecoveryCodesAsync(user), (await users.GetPasskeysAsync(user)).Count);
    });

    /// <summary>A passkey record, as a browser's registration would leave it; returns its id as the page writes it.</summary>
    private async Task<string> AddPasskeyAsync(string email)
    {
        var id = Guid.NewGuid().ToByteArray();
        await WithUserAsync(email, async (users, user) => (await users.AddOrUpdatePasskeyAsync(user, new UserPasskeyInfo(
            id, [1, 2, 3], DateTimeOffset.UtcNow, signCount: 0, transports: ["internal"], isUserVerified: true,
            isBackupEligible: true, isBackedUp: true, attestationObject: [4], clientDataJson: [5]))).Succeeded.ShouldBeTrue());
        return System.Buffers.Text.Base64Url.EncodeToString(id);
    }

    private static async Task<HttpStatusCode> PasskeyOptionsAsync(HttpClient browser)
    {
        var html = await browser.GetStringAsync(Manage);
        var token = Regex.Match(html, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"").Groups[1].Value;
        var request = new HttpRequestMessage(HttpMethod.Post, PasskeyOptions);
        request.Headers.Add("RequestVerificationToken", token);
        return (await browser.SendAsync(request)).StatusCode;
    }

    private static async Task ConfirmAsync(HttpClient browser, string key, string returnTo) =>
        (await Browser.SubmitAsync(browser, RecentVerification.ConfirmUrl(returnTo), "confirm",
            new Dictionary<string, string> { ["Input.Code"] = Totp.Code(key) })).Url.AbsolutePath.ShouldBe(returnTo);

    private static Task<Page> PasswordAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = SigyllApp.Password,
        });

    private static async Task SignInAsync(HttpClient browser, string email, string key)
    {
        var twoFactor = await PasswordAsync(browser, email);
        (await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key) })).Url.AbsolutePath.ShouldBe("/");
    }
}
