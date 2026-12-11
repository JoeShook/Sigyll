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
using Sigyll.Common.Services.Audit;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The first sign-in on a new install: the setup account from Auth:BootstrapAdmin can only create the first operator,
/// and is retired as it does, so its password, still in the configuration, no longer signs in.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class SetupAccountFlowTests(SigyllApp app)
{
    private const string Login = "/Account/Login";
    private const string Setup = "/Account/Setup";

    [Fact]
    public async Task TheSetupAccount_CreatesTheFirstOperator_AndIsRetired()
    {
        var first = $"first-{Guid.NewGuid():N}@sigyll.test";
        using var browser = app.Browser();

        // Signing in with the configured password lands on setup, with no second factor asked for.
        (await SignInAsync(browser, SigyllApp.SetupAccount)).Url.AbsolutePath.ShouldBe(Setup);

        // It can reach nothing else.
        (await Browser.GetAsync(browser, "/")).Url.AbsolutePath.ShouldBe(Setup);
        (await Browser.GetAsync(browser, "/admin/operators")).Url.AbsolutePath.ShouldBe(Setup);
        (await Browser.GetAsync(browser, "/Account/Manage")).Url.AbsolutePath.ShouldBe(Setup);

        // Mismatched passwords are refused, and nothing changes.
        var mismatch = await Browser.SubmitAsync(browser, Setup, "setup", Fields(first, "Different-horse-battery-2"));
        mismatch.Url.AbsolutePath.ShouldBe(Setup);
        mismatch.Html.ShouldContain("The passwords do not match.");

        var done = await Browser.SubmitAsync(browser, Setup, "setup", Fields(first, SigyllApp.Password));
        done.Url.AbsolutePath.ShouldBe(Login);
        done.Html.ShouldContain($"Operator &#x27;{first}&#x27; created and the setup account retired");
        (await app.RolesAsync(first)).Order().ShouldBe([SigyllRoles.Admin, SigyllRoles.KeyCustodian]);

        // The setup account's password, left in the configuration, no longer signs in.
        using var again = app.Browser();
        var refused = await SignInAsync(again, SigyllApp.SetupAccount);
        refused.Url.AbsolutePath.ShouldBe(Login);
        refused.Html.ShouldContain("setup is complete");
        (await Browser.GetAsync(again, "/")).Url.AbsolutePath.ShouldBe(Login);

        // The first operator signs in and must set up a second factor first.
        using var operatorBrowser = app.Browser();
        var signedIn = await SignInAsync(operatorBrowser, first);
        signedIn.PathAndQuery.ShouldStartWith("/Account/Manage/TwoFactorAuthentication");

        var created = await app.AuditEventsAsync(first);
        created.ShouldContain(e => e.Action == AuditActions.OperatorCreated && e.Actor == SigyllApp.SetupAccount);
        var setupEvents = await app.AuditEventsAsync(SigyllApp.SetupAccount);
        setupEvents.ShouldContain(e => e.Action == AuditActions.OperatorSetupAccountRetired);
        setupEvents.Last(e => e.Action == AuditActions.OperatorSignInFailed || e.Action == AuditActions.OperatorSignedIn)
            .Succeeded.ShouldBeFalse();
    }

    private static Dictionary<string, string> Fields(string email, string confirm) => new()
    {
        ["Input.Email"] = email,
        ["Input.DisplayName"] = "First Operator",
        ["Input.Password"] = SigyllApp.Password,
        ["Input.ConfirmPassword"] = confirm,
    };

    private static Task<Page> SignInAsync(HttpClient browser, string email) =>
        Browser.SubmitAsync(browser, Login, "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = SigyllApp.Password,
        });
}
