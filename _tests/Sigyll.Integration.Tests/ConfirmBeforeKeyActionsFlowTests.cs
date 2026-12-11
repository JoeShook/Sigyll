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
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// A key custodian downloading a P12 is refused until they confirm it's them on <c>/Account/Confirm</c>; an operator
/// without a passkey confirms with a fresh authenticator code. The page only ever goes back to a page in Sigyll.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class ConfirmBeforeKeyActionsFlowTests(SigyllApp app)
{
    // No certificate has this id: once confirmed the download gets as far as looking it up.
    private const string P12Download = "/api/issued/987654/download/p12";

    [Fact]
    public async Task AKeyCustodian_ConfirmsWithTheirAuthenticatorCode_ThenMayDownloadAKey()
    {
        var email = $"custodian-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email, role: SigyllRoles.KeyCustodian);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);

        (await browser.GetAsync(P12Download)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        var confirmPage = RecentVerification.ConfirmUrl("/Account/Manage");
        var form = await Browser.GetAsync(browser, confirmPage);
        form.Html.ShouldContain("Confirm it&#x27;s you");
        form.Html.ShouldContain("Authenticator code");

        var wrong = await Browser.SubmitAsync(browser, confirmPage, "confirm", Code("000000"));
        wrong.Url.AbsolutePath.ShouldBe(RecentVerification.ConfirmPath);
        wrong.Html.ShouldContain("Wrong code.");
        (await browser.GetAsync(P12Download)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        var done = await Browser.SubmitAsync(browser, confirmPage, "confirm", Code(Totp.Code(key!)));
        done.Url.AbsolutePath.ShouldBe("/Account/Manage");
        (await browser.GetAsync(P12Download)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        var events = (await app.AuditEventsAsync(email)).Where(e => e.Action == AuditActions.OperatorVerified).ToList();
        events.Select(e => e.Succeeded).ShouldBe([false, true]);
    }

    [Fact]
    public async Task TheConfirmPage_GoesBackOnlyToAPageInSigyll()
    {
        var email = $"custodian-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email, role: SigyllRoles.KeyCustodian);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);

        var done = await Browser.SubmitAsync(browser, RecentVerification.ConfirmUrl("//evil.example/steal"), "confirm",
            Code(Totp.Code(key!)));

        done.Url.Host.ShouldNotBe("evil.example");
        done.Url.AbsolutePath.ShouldBe("/");
    }

    private static Dictionary<string, string> Code(string code) => new() { ["Input.Code"] = code };

    private static async Task SignInAsync(HttpClient browser, string email, string key)
    {
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = SigyllApp.Password,
        });
        var signedIn = await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key) });
        signedIn.Url.AbsolutePath.ShouldNotStartWith("/Account/Login");
    }
}
