#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Runtime.CompilerServices;
using Microsoft.Playwright;
using Xunit.Abstractions;

namespace Sigyll.Portal.E2E;

/// <summary>
/// Signing in to the portal through the accounts server as someone who is not portal staff, and the accounts
/// server's own pages on the way: a new account, its confirmed address, its authenticator app, too many wrong
/// passwords, and a forgotten password.
/// </summary>
/// <remarks>
/// Two ways to run, by what the environment offers (README.md):
/// a mail inbox the test can read, where a new account walks the whole path; or an account that already exists,
/// which signs in and out, for a deployed portal.
/// </remarks>
[Trait("Category", "PortalSignIn")]
public class PortalSignInTests(BrowserFixture browser, ITestOutputHelper output) : IClassFixture<BrowserFixture>
{
    /// <summary>Wrong passwords in a row before the accounts server locks the account for a while.</summary>
    private const int WrongPasswordsUntilLocked = 5;

    private static string Portal => E2ESettings.PortalUrl!;

    [MailboxFact]
    public Task ANewPerson_SignsIn_IsLockedOutByWrongPasswords_AndRecoversWithAForgottenPassword() => TracedAsync(async page =>
    {
        var mailbox = E2ESettings.Mailbox!;
        var email = $"regression-{DateTime.UtcNow:yyyyMMdd-HHmmss}@sigyll.dev.localhost";
        var firstPassword = "first " + Guid.NewGuid().ToString("N");
        var secondPassword = "second " + Guid.NewGuid().ToString("N");

        var accounts = await AccountsOriginAsync(page);
        output.WriteLine($"{Portal} signs people in at {accounts}; the new account is {email}.");

        // A new account. Nobody signs in with it until its address is confirmed.
        await page.GotoAsync($"{accounts}/Account/Register");
        await page.GetByTestId("register-name").FillAsync("Regression Person");
        await page.GetByTestId("register-email").FillAsync(email);
        await page.GetByTestId("register-password").FillAsync(firstPassword);
        await page.GetByTestId("register-password-again").FillAsync(firstPassword);
        await page.GetByTestId("register-submit").ClickAsync();
        await Assertions.Expect(page.GetByTestId("register-sent")).ToBeVisibleAsync();

        await EnterPasswordAsync(page, email, firstPassword);
        await ExpectRefusedAsync(page);

        await page.GotoAsync(await mailbox.LinkAsync(email, "ConfirmEmail", alreadyRead: 0));
        await Assertions.Expect(page.GetByTestId("confirm-ok")).ToBeVisibleAsync();

        // The portal asks for a second step, so the first sign-in sets up an authenticator app on the way.
        await EnterPasswordAsync(page, email, firstPassword);
        var authenticator = await SetUpAuthenticatorAsync(page);
        await ExpectSignedInAsNonStaffAsync(page, email);
        await SignOutAsync(page);

        // Too many wrong passwords lock the account: the right one is refused too.
        for (var attempt = 1; attempt <= WrongPasswordsUntilLocked; attempt++)
        {
            await EnterPasswordAsync(page, email, $"wrong {attempt} {Guid.NewGuid():N}");
            await ExpectRefusedAsync(page);
        }
        await EnterPasswordAsync(page, email, firstPassword);
        await ExpectRefusedAsync(page);
        output.WriteLine($"After {WrongPasswordsUntilLocked} wrong passwords the right one is refused.");

        // A forgotten password: ask for the link, follow it, choose a new one. Holding the mailbox ends the lock.
        var read = await mailbox.CountAsync(email);
        await page.GotoAsync($"{accounts}/Account/ForgotPassword");
        await page.GetByTestId("forgot-email").FillAsync(email);
        await page.GetByTestId("forgot-submit").ClickAsync();
        await Assertions.Expect(page.GetByTestId("forgot-sent")).ToBeVisibleAsync();

        await page.GotoAsync(await mailbox.LinkAsync(email, "ResetPassword", alreadyRead: read));
        await page.GetByTestId("reset-password").FillAsync(secondPassword);
        await page.GetByTestId("reset-password-again").FillAsync(secondPassword);
        await page.GetByTestId("reset-submit").ClickAsync();
        await Assertions.Expect(page.GetByTestId("reset-done")).ToBeVisibleAsync();

        // The old password no longer works; the new one does, with the same authenticator app.
        await EnterPasswordAsync(page, email, firstPassword);
        await ExpectRefusedAsync(page);
        await EnterPasswordAsync(page, email, secondPassword);
        await EnterCodeAsync(page, authenticator);
        await ExpectSignedInAsNonStaffAsync(page, email);
        await SignOutAsync(page);
    });

    [ExistingAccountFact]
    public Task APersonWhoIsNotStaff_SignsInAndOut() => TracedAsync(async page =>
    {
        var account = E2ESettings.Account!;

        await AccountsOriginAsync(page);
        await EnterPasswordAsync(page, account.Email, account.Password);
        await EnterCodeAsync(page, new AuthenticatorApp(account.AuthenticatorKey));
        await ExpectSignedInAsNonStaffAsync(page, account.Email);
        await SignOutAsync(page);
    });

    /// <summary>Runs a test on a page of its own and keeps the browser's trace when it fails.</summary>
    private async Task TracedAsync(Func<IPage, Task> test, [CallerMemberName] string name = "")
    {
        var page = await browser.NewPageAsync();
        try
        {
            await test(page);
        }
        catch
        {
            output.WriteLine($"Trace: {await BrowserFixture.SaveTraceAsync(page, name)}");
            throw;
        }
        finally
        {
            await page.Context.DisposeAsync();
        }
    }

    /// <summary>Where the portal sends people to sign in: the origin its sign-in button leads to.</summary>
    private static async Task<string> AccountsOriginAsync(IPage page)
    {
        await StartSignInAsync(page);
        return new Uri(page.Url).GetLeftPart(UriPartial.Authority);
    }

    /// <summary>From the portal's login page, through its sign-in button, to the accounts server's sign-in page.</summary>
    private static async Task StartSignInAsync(IPage page)
    {
        await page.GotoAsync("/Account/Login");
        var button = page.GetByTestId("provider-sign-in");
        (await button.CountAsync()).ShouldBe(1, $"{Portal} offers no sign-in through an accounts server (Auth:Provider is not set).");
        await button.ClickAsync();
        await page.GetByTestId("login-email").WaitForAsync();
    }

    private static async Task EnterPasswordAsync(IPage page, string email, string password)
    {
        await StartSignInAsync(page);
        await page.GetByTestId("login-email").FillAsync(email);
        await page.GetByTestId("login-password").FillAsync(password);
        await page.GetByTestId("login-submit").ClickAsync();
        await page.WaitForLoadStateAsync(LoadState.NetworkIdle);
    }

    /// <summary>Still on the accounts server's sign-in page, and the portal has no session.</summary>
    private static async Task ExpectRefusedAsync(IPage page)
    {
        page.Url.ShouldNotStartWith(Portal, Case.Insensitive, "Sign-in went through with a password that must be refused.");
        await Assertions.Expect(page.GetByTestId("login-email")).ToBeVisibleAsync();

        await page.GotoAsync("/");
        await Assertions.Expect(page.GetByTestId("portal-account-name")).ToHaveCountAsync(0);
    }

    /// <summary>
    /// After the password on a first sign-in: the accounts server's security page, where the authenticator app is
    /// set up with the key it shows, and from there on to the portal.
    /// </summary>
    private static async Task<AuthenticatorApp> SetUpAuthenticatorAsync(IPage page)
    {
        var key = page.GetByTestId("security-authenticator-key");
        await key.WaitForAsync(new LocatorWaitForOptions { State = WaitForSelectorState.Attached });
        var authenticator = new AuthenticatorApp((await key.TextContentAsync())!.Replace(" ", ""));

        await page.GetByTestId("security-authenticator-code").FillAsync(await authenticator.NextCodeAsync());
        await page.GetByTestId("security-authenticator-confirm").ClickAsync();
        await page.GetByTestId("security-continue").ClickAsync();
        await page.WaitForURLAsync(url => url.StartsWith(Portal, StringComparison.OrdinalIgnoreCase));
        return authenticator;
    }

    private static async Task EnterCodeAsync(IPage page, AuthenticatorApp authenticator)
    {
        await page.GetByTestId("second-step-code").FillAsync(await authenticator.NextCodeAsync());
        await page.GetByTestId("second-step-submit").ClickAsync();
        await page.WaitForURLAsync(url => url.StartsWith(Portal, StringComparison.OrdinalIgnoreCase));
    }

    private async Task ExpectSignedInAsNonStaffAsync(IPage page, string email)
    {
        await page.GotoAsync("/");
        await Assertions.Expect(page.GetByTestId("portal-account-name")).ToHaveTextAsync(email);

        // Their own pages open; the staff pages do not.
        (await page.GotoAsync("/requests"))!.Status.ShouldBe(200);
        new Uri(page.Url).AbsolutePath.ShouldBe("/requests");
        await page.GotoAsync("/ra/queue");
        new Uri(page.Url).AbsolutePath.ShouldNotBe("/ra/queue", $"{email} must not reach the staff pages.");
        output.WriteLine($"{email} is signed in to the portal and is not staff.");
    }

    /// <summary>Sign out from the portal's header; the accounts server may ask once to confirm.</summary>
    private async Task SignOutAsync(IPage page)
    {
        await page.GotoAsync("/");
        await page.GetByTestId("portal-sign-out").ClickAsync();

        var confirm = page.GetByTestId("sign-out-confirm");
        var signedOut = page.GetByTestId("portal-sign-in");
        await confirm.Or(signedOut).First.WaitForAsync();
        if (await confirm.IsVisibleAsync())
        {
            await confirm.ClickAsync();
            await page.WaitForURLAsync(url => url.StartsWith(Portal, StringComparison.OrdinalIgnoreCase));
        }

        await page.GotoAsync("/");
        await Assertions.Expect(page.GetByTestId("portal-account-name")).ToHaveCountAsync(0);

        // The accounts server's own session ended too: the portal's sign-in button leads to the password page again.
        await StartSignInAsync(page);
        output.WriteLine("Signed out of the portal and of the accounts server.");
    }
}
