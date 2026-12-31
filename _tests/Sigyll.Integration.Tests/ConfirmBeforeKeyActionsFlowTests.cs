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
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Components.Account;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// A key custodian downloading a P12 is refused until they confirm it's them on <c>/Account/Confirm</c>; an operator
/// without a passkey confirms with a fresh authenticator code. The page only ever goes back to a page in Sigyll.
/// An open page asks in place instead (<c>/Account/ConfirmInPlace</c>): the same check, recorded against that page's ticket.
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
    public async Task AKeyCustodian_ConfirmsFromThePageTheyAreOn_AndOnlyThatPageLearnsOfIt()
    {
        var email = $"custodian-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email, role: SigyllRoles.KeyCustodian);
        using var browser = app.Browser();
        await SignInAsync(browser, email, key!);
        (await browser.GetAsync(P12Download)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        // What the prompt asks first: how this operator confirms, and the token to send back.
        var start = (await browser.GetFromJsonAsync<JsonElement>(ConfirmInPlaceEndpoints.Path));
        start.GetProperty("method").GetString().ShouldBe("code");
        start.GetProperty("account").GetString().ShouldBe(email);
        var header = start.GetProperty("headerName").GetString()!;
        var token = start.GetProperty("token").GetString()!;
        var ticket = ConfirmationTicket.NewTicket();

        async Task<HttpResponseMessage> PostAsync(object body, bool withToken = true)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, ConfirmInPlaceEndpoints.Path) { Content = JsonContent.Create(body) };
            if (withToken) request.Headers.Add(header, token);
            return await browser.SendAsync(request);
        }

        // Refused without the anti-forgery token, with a ticket of the wrong shape, and with a wrong code.
        var code = Totp.Code(key!);
        (await PostAsync(new { ticket, code }, withToken: false)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await PostAsync(new { ticket = "short", code })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var wrong = await (await PostAsync(new { ticket, code = "000000" })).Content.ReadFromJsonAsync<JsonElement>();
        wrong.GetProperty("succeeded").GetBoolean().ShouldBeFalse();
        wrong.GetProperty("error").GetString().ShouldBe("Wrong code.");
        (await browser.GetAsync(P12Download)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var tickets = await app.WithServicesAsync(services => Task.FromResult(services.GetRequiredService<IConfirmationTickets>()));
        (await tickets.RedeemAsync(ticket, email)).ShouldBeNull();

        // The right code, not used up by the requests refused before it was checked, stamps the session, so a download goes through...
        var done = await (await PostAsync(new { ticket, code })).Content.ReadFromJsonAsync<JsonElement>();
        done.GetProperty("succeeded").GetBoolean().ShouldBeTrue();
        (await browser.GetAsync(P12Download)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        // ...and the page that made the ticket collects the confirmation: its own account only, and once.
        (await tickets.RedeemAsync(ConfirmationTicket.NewTicket(), email)).ShouldBeNull();
        (await tickets.RedeemAsync(ticket, "someone-else@sigyll.test")).ShouldBeNull();
        (await tickets.RedeemAsync(ticket, email)).ShouldBeNull();   // a wrong account uses the ticket up

        var second = ConfirmationTicket.NewTicket();
        (await PostAsync(new { ticket = second, code = Totp.Code(key!) })).StatusCode.ShouldBe(HttpStatusCode.OK);
        var at = await tickets.RedeemAsync(second, email);
        at.ShouldNotBeNull();
        (DateTimeOffset.UtcNow - at.Value).ShouldBeLessThan(TimeSpan.FromMinutes(1));
        (await tickets.RedeemAsync(second, email)).ShouldBeNull();

        var events = (await app.AuditEventsAsync(email)).Where(e => e.Action == AuditActions.OperatorVerified).ToList();
        events.Select(e => e.Succeeded).ShouldBe([false, true, true]);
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
