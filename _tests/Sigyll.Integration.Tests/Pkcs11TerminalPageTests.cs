#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Security;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>The PKCS #11 terminal page is for Admins only, and renders without inline script.</summary>
[Collection(SigyllAppCollection.Name)]
public class Pkcs11TerminalPageTests(SigyllApp app)
{
    private async Task<HttpClient> SignInAsync(string role)
    {
        var email = $"pkcs11-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email, role: role);
        var browser = app.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = SigyllApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(key!) });
        return browser;
    }

    [Fact]
    public async Task AnAdmin_GetsTheTerminal()
    {
        using var browser = await SignInAsync(SigyllRoles.Admin);

        var page = await Browser.GetAsync(browser, "/admin/pkcs11");

        page.Url.AbsolutePath.ShouldBe("/admin/pkcs11");
        page.Html.ShouldContain("PKCS #11 Terminal");
        page.Html.ShouldContain("pkcs11&gt;");
        InlineScripts.In(page.Html).ShouldBeEmpty();
    }

    [Theory]
    [InlineData(SigyllRoles.Auditor)]
    [InlineData(SigyllRoles.CaOperator)]
    public async Task OtherRoles_AreTurnedAway(string role)
    {
        using var browser = await SignInAsync(role);

        var page = await Browser.GetAsync(browser, "/admin/pkcs11");

        page.Html.ShouldNotContain("pkcs11&gt;");
    }
}
