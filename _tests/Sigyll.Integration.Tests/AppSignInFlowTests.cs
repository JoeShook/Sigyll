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
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Services;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// A Sigyll app signs an operator in through the browser (authorization code with PKCE) and is given a token
/// that reads the status report and nothing else, for as long as the operator's account allows it.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class AppSignInFlowTests(SigyllApp app)
{
    private const string Login = "/Account/Login";
    private const string Redirect = "http://127.0.0.1:53124/callback";

    [Fact]
    public async Task AnAppTheOperatorSignedIn_ReadsTheStatusReport_AndCanRefresh()
    {
        var (browser, _) = await SignedInOperatorAsync();
        using var _b = browser;

        var tokens = await SignTheAppInAsync(browser);
        tokens.AccessToken.ShouldNotBeNullOrEmpty();
        tokens.RefreshToken.ShouldNotBeNullOrEmpty();

        using var device = app.Browser();   // the app: no cookies of the operator's
        var report = await StatusAsync(device, tokens.AccessToken);
        report.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var body = JsonDocument.Parse(await report.Content.ReadAsStringAsync());
        body.RootElement.GetProperty("version").GetString().ShouldNotBeNullOrEmpty();
        body.RootElement.GetProperty("databaseConnected").GetBoolean().ShouldBeTrue();

        var refreshed = await TokenAsync(device, new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = tokens.RefreshToken!,
            ["client_id"] = AppSignIn.StatusAppClientId,
        });
        refreshed.AccessToken.ShouldNotBeNullOrEmpty();
        (await StatusAsync(device, refreshed.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TheToken_ReadsStatus_AndNothingElse()
    {
        var (browser, _) = await SignedInOperatorAsync();
        using var _b = browser;
        var tokens = await SignTheAppInAsync(browser);

        using var device = app.Browser();
        device.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);

        // Pages and the other API endpoints want the operator's own session; the token is not one.
        (await device.GetAsync("/")).RequestMessage!.RequestUri!.AbsolutePath.ShouldBe(Login);
        (await device.GetAsync("/api/ca/1/download/cer")).RequestMessage!.RequestUri!.AbsolutePath.ShouldBe(Login);
    }

    [Fact]
    public async Task WithoutAToken_OrWithAMadeUpOne_TheStatusReportIsRefused()
    {
        using var device = app.Browser();
        var none = await device.GetAsync("/api/status");
        (none.StatusCode == HttpStatusCode.OK && none.RequestMessage!.RequestUri!.AbsolutePath == "/api/status").ShouldBeFalse();

        (await StatusAsync(device, "not-a-token")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AnOperatorWhoLosesTheirRole_LosesTheApp()
    {
        var (browser, email) = await SignedInOperatorAsync();
        using var _b = browser;
        var tokens = await SignTheAppInAsync(browser);
        using var device = app.Browser();
        (await StatusAsync(device, tokens.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);

        await app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            var user = await users.FindByEmailAsync(email);
            return await users.RemoveFromRoleAsync(user!, SigyllRoles.Auditor);
        });

        (await StatusAsync(device, tokens.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task NobodySignedIn_IsSentToSignInFirst()
    {
        using var browser = app.Browser();
        var page = await Browser.GetAsync(browser, AuthorizeUrl(Challenge(NewVerifier()), Redirect));
        page.Url.AbsolutePath.ShouldBe(Login);
    }

    [Fact]
    public async Task AnAddressTheAppIsNotRegisteredFor_IsRefused_WithNoCode()
    {
        var (browser, _) = await SignedInOperatorAsync();
        using var _b = browser;

        var page = await Browser.GetAsync(browser, AuthorizeUrl(Challenge(NewVerifier()), "https://elsewhere.example/callback"));

        page.Status.ShouldBe(HttpStatusCode.BadRequest);
        page.Url.Host.ShouldBe("localhost");
        page.Url.Query.ShouldNotContain("code=");
    }

    [Fact]
    public async Task ACode_WithoutItsProofKey_BuysNothing()
    {
        var (browser, _) = await SignedInOperatorAsync();
        using var _b = browser;
        var code = await CodeAsync(browser, Challenge(NewVerifier()));

        using var device = app.Browser();
        var response = await device.PostAsync(AppSignIn.TokenPath, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = Redirect,
            ["client_id"] = AppSignIn.StatusAppClientId,
            ["code_verifier"] = NewVerifier(),   // not the one the code was asked for with
        }));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    private async Task<(HttpClient Browser, string Email)> SignedInOperatorAsync()
    {
        var email = $"op-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email);
        var browser = app.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, Login, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = SigyllApp.Password,
        });
        var home = await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });
        home.Url.AbsolutePath.ShouldBe("/");
        return (browser, email);
    }

    private async Task<Tokens> SignTheAppInAsync(HttpClient browser)
    {
        var verifier = NewVerifier();
        var code = await CodeAsync(browser, Challenge(verifier));
        using var device = app.Browser();
        return await TokenAsync(device, new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = Redirect,
            ["client_id"] = AppSignIn.StatusAppClientId,
            ["code_verifier"] = verifier,
        });
    }

    /// <summary>The operator's browser is sent back to the app's address with a code; the port is the app's to pick.</summary>
    private static async Task<string> CodeAsync(HttpClient browser, string challenge)
    {
        var page = await Browser.GetAsync(browser, AuthorizeUrl(challenge, Redirect));
        page.Url.GetLeftPart(UriPartial.Path).ShouldBe(Redirect);
        var query = HttpUtility.ParseQueryString(page.Url.Query);
        query["state"].ShouldBe("abc");
        return query["code"].ShouldNotBeNull();
    }

    private static string AuthorizeUrl(string challenge, string redirect) =>
        QueryHelpers.AddQueryString(AppSignIn.AuthorizePath, new Dictionary<string, string?>
        {
            ["client_id"] = AppSignIn.StatusAppClientId,
            ["response_type"] = "code",
            ["redirect_uri"] = redirect,
            ["scope"] = $"{AppSignIn.StatusScope} offline_access",
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["state"] = "abc",
        });

    private static async Task<Tokens> TokenAsync(HttpClient device, Dictionary<string, string> form)
    {
        var response = await device.PostAsync(AppSignIn.TokenPath, new FormUrlEncodedContent(form));
        var text = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, text);
        using var json = JsonDocument.Parse(text);
        return new Tokens(
            json.RootElement.GetProperty("access_token").GetString()!,
            json.RootElement.TryGetProperty("refresh_token", out var refresh) ? refresh.GetString() : null);
    }

    private static Task<HttpResponseMessage> StatusAsync(HttpClient device, string accessToken)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/status");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return device.SendAsync(request);
    }

    private static string NewVerifier() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    private static string Challenge(string verifier) =>
        WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private sealed record Tokens(string AccessToken, string? RefreshToken);
}
