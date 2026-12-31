#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Sigyll.Common.Security;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>The pages that once took any path on the server, as the app starts when no import folder is set.</summary>
[Collection(SigyllAppCollection.Name)]
public class ServerPathPagesTests(SigyllApp app)
{
    [Fact]
    public async Task CsrFromFile_TakesAnUpload_AndNoPathOnTheServer()
    {
        var html = await PageAsync(SigyllRoles.CaOperator, "/csr");

        html.ShouldContain("csr-file-input");
        html.ShouldNotContain("path on the Sigyll server");
    }

    [Fact]
    public async Task WithNoImportFolder_TheImportPageSaysItIsOff_AndHowToTurnItOn()
    {
        var html = await PageAsync(SigyllRoles.Admin, "/import");

        html.ShouldContain("Folder import is off");
        html.ShouldContain("Import__Folder");
        html.ShouldNotContain("Password for every P12");
    }

    private async Task<string> PageAsync(string role, string path)
    {
        var email = $"paths-{Guid.NewGuid():N}@sigyll.test";
        var key = await app.CreateOperatorAsync(email, role: role);
        using var browser = app.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email, ["Input.Password"] = SigyllApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa", new Dictionary<string, string>
        {
            ["Input.TwoFactorCode"] = Totp.Code(key!),
        });
        var page = await Browser.GetAsync(browser, path);
        page.Status.ShouldBe(HttpStatusCode.OK);
        page.PathAndQuery.ShouldBe(path);
        return page.Html;
    }
}
