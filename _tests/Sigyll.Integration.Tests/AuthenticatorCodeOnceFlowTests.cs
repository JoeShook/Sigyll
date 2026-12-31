#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Services.Audit;
using Sigyll.Data;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>Each authenticator code is accepted once in the admin app, through its own pages and over PostgreSQL.</summary>
[Collection(SigyllAppCollection.Name)]
public class AuthenticatorCodeOnceFlowTests(SigyllApp app)
{
    [Fact]
    public async Task ACodeThatSignedIn_IsRefusedInAnotherBrowser_LikeAnyWrongCode_AndTheNextOneWorks()
    {
        var email = NewEmail();
        var key = (await app.CreateOperatorAsync(email))!;
        var code = Totp.Code(key);

        (await SignInAsync(email, code)).Url.AbsolutePath.ShouldBe("/");
        var again = await SignInAsync(email, code);
        again.Url.AbsolutePath.ShouldBe("/Account/LoginWith2fa");
        again.Html.ShouldContain("Invalid authenticator code.");
        (await SignInAsync(email, Totp.Code(key))).Url.AbsolutePath.ShouldBe("/");

        var events = await app.AuditEventsAsync(email);
        events.Select(e => e.Action).ShouldBe(
            [AuditActions.OperatorSignedIn, AuditActions.OperatorSignInFailed, AuditActions.OperatorSignedIn]);
        events[1].Detail.ShouldNotBeNull().ShouldStartWith("Wrong authenticator code");
    }

    [Fact]
    public async Task TheCodeThatSetUpTheAuthenticator_CannotSignIn()
    {
        var email = NewEmail();
        await app.CreateOperatorAsync(email, authenticator: false);
        using var browser = app.Browser();
        await PasswordAsync(browser, email);
        const string setUp = "/Account/Manage/EnableAuthenticator";
        await Browser.GetAsync(browser, setUp);   // makes the key, which ends the session here: every request checks it
        await PasswordAsync(browser, email);
        var key = await app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            return (await users.GetAuthenticatorKeyAsync((await users.FindByEmailAsync(email))!))!;
        });
        var code = Totp.Code(key);
        (await Browser.SubmitAsync(browser, setUp, "send-code", new Dictionary<string, string> { ["Input.Code"] = code }))
            .Html.ShouldContain("recovery codes");

        (await SignInAsync(email, code)).Url.AbsolutePath.ShouldBe("/Account/LoginWith2fa");
        (await SignInAsync(email, Totp.Code(key))).Url.AbsolutePath.ShouldBe("/");
    }

    [Fact]
    public async Task OneCodeUsedManyTimesAtOnce_IsAcceptedOnce()
    {
        var email = NewEmail();
        var code = Totp.Code((await app.CreateOperatorAsync(email))!);
        using var together = new Barrier(8);

        var accepted = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            var user = (await users.FindByEmailAsync(email))!;
            together.SignalAndWait();
            return await users.VerifyTwoFactorTokenAsync(user, users.Options.Tokens.AuthenticatorTokenProvider, code);
        }))));

        accepted.Count(a => a).ShouldBe(1);
    }

    private static string NewEmail() => $"once-{Guid.NewGuid():N}@sigyll.test";

    /// <summary>Signs in from a new browser with the password and <paramref name="code"/>; returns where it ends up.</summary>
    private async Task<Page> SignInAsync(string email, string code)
    {
        using var browser = app.Browser();
        var twoFactor = await PasswordAsync(browser, email);
        twoFactor.Url.AbsolutePath.ShouldBe("/Account/LoginWith2fa");
        return await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = code });
    }

    private static Task<Page> PasswordAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = SigyllApp.Password,
        });
}
