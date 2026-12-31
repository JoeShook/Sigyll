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
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Components.Account;
using Sigyll.Data;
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

    /// <summary>Two people post the setup form at the same moment: one operator comes of it, and the other is told.</summary>
    [Fact]
    public async Task OfTwoSetupFormsPostedAtOnce_OnlyOneCreatesAnOperator()
    {
        for (var round = 0; round < 3; round++)
        {
            var setup = $"setup-{Guid.NewGuid():N}@sigyll.test";
            (await app.WithServicesAsync(async services => (await BootstrapSetup.CreateSetupAccountAsync(
                services.GetRequiredService<UserManager<SigyllUser>>(), setup, SigyllApp.Password)).Succeeded)).ShouldBeTrue();

            string[] emails = [$"first-{Guid.NewGuid():N}@sigyll.test", $"second-{Guid.NewGuid():N}@sigyll.test"];
            HttpClient[] browsers = [app.Browser(), app.Browser()];
            foreach (var browser in browsers)
                (await SignInAsync(browser, setup)).Url.AbsolutePath.ShouldBe(Setup);

            var pages = await Task.WhenAll(emails.Zip(browsers, (email, browser) =>
                Task.Run(() => Browser.SubmitAsync(browser, Setup, "setup", Fields(email, SigyllApp.Password)))));

            pages.Count(p => p.Html.Contains("created and the setup account retired")).ShouldBe(1);
            pages.Count(p => p.Html.Contains("Setup is already complete")).ShouldBe(1);
            var made = await app.WithServicesAsync(async services =>
            {
                var users = services.GetRequiredService<UserManager<SigyllUser>>();
                var found = new List<string>();
                foreach (var email in emails)
                    if (await users.FindByEmailAsync(email) is not null)
                        found.Add(email);
                return found;
            });
            (await app.RolesAsync(made.ShouldHaveSingleItem())).Order().ShouldBe([SigyllRoles.Admin, SigyllRoles.KeyCustodian]);
            (await app.AuditEventsAsync(setup)).Count(e => e.Action == AuditActions.OperatorSetupAccountRetired).ShouldBe(1);
            foreach (var browser in browsers)
                browser.Dispose();
        }
    }

    /// <summary>A form that is refused uses nothing up: the setup account is still there for the next try.</summary>
    [Fact]
    public async Task ARefusedSetupForm_LeavesSetupOpen()
    {
        var setup = $"setup-{Guid.NewGuid():N}@sigyll.test";
        (await app.WithServicesAsync(async services => (await BootstrapSetup.CreateSetupAccountAsync(
            services.GetRequiredService<UserManager<SigyllUser>>(), setup, SigyllApp.Password)).Succeeded)).ShouldBeTrue();
        using var browser = app.Browser();
        (await SignInAsync(browser, setup)).Url.AbsolutePath.ShouldBe(Setup);

        var email = $"first-{Guid.NewGuid():N}@sigyll.test";
        var weak = Fields(email, "short");
        weak["Input.Password"] = "short";
        var refused = await Browser.SubmitAsync(browser, Setup, "setup", weak);
        refused.Url.AbsolutePath.ShouldBe(Setup);
        refused.Html.ShouldContain("Passwords must be at least");

        (await Browser.SubmitAsync(browser, Setup, "setup", Fields(email, SigyllApp.Password)))
            .Html.ShouldContain("created and the setup account retired");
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
