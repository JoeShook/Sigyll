#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.E2E;

/// <summary>
/// Where the tests run and with whom, read from environment variables so the same tests run against a portal on
/// this machine or a deployed one. See README.md.
/// </summary>
public static class E2ESettings
{
    /// <summary>The portal under test (SIGYLL_PORTAL_URL). Every test is skipped without it.</summary>
    public static string? PortalUrl => Optional("SIGYLL_PORTAL_URL")?.TrimEnd('/');

    /// <summary>
    /// Where the accounts server's emails can be read: the Mailpit inbox it sends to (SIGYLL_MAILPIT_URL, on a
    /// developer's machine http://localhost:8025). Without it the test that follows the links in them is skipped.
    /// </summary>
    public static IAccountMailbox? Mailbox =>
        Optional("SIGYLL_MAILPIT_URL") is { } inbox ? new MailpitMailbox(inbox.TrimEnd('/')) : null;

    /// <summary>
    /// An account that already exists at the accounts server, is not portal staff, and has an authenticator app
    /// (SIGYLL_ACCOUNT_EMAIL, SIGYLL_ACCOUNT_PASSWORD, SIGYLL_ACCOUNT_AUTHENTICATOR_KEY: the key the app was set up
    /// with). For a deployed portal, where the tests cannot read anyone's mail.
    /// </summary>
    public static ExistingAccount? Account =>
        Optional("SIGYLL_ACCOUNT_EMAIL") is { } email && Optional("SIGYLL_ACCOUNT_PASSWORD") is { } password
            && Optional("SIGYLL_ACCOUNT_AUTHENTICATOR_KEY") is { } key
            ? new ExistingAccount(email, password, key)
            : null;

    /// <summary>Show the browser while the tests drive it (SIGYLL_E2E_HEADED=1).</summary>
    public static bool Headed => Optional("SIGYLL_E2E_HEADED") == "1";

    /// <summary>Where a failed test's trace is kept (SIGYLL_E2E_TRACES; the temp folder when unset).</summary>
    public static string TraceFolder => Optional("SIGYLL_E2E_TRACES") ?? Path.Combine(Path.GetTempPath(), "Sigyll.Portal.E2E");

    private static string? Optional(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;
}

public sealed record ExistingAccount(string Email, string Password, string AuthenticatorKey);

/// <summary>A test that reads the accounts server's emails. Skipped without SIGYLL_PORTAL_URL and SIGYLL_MAILPIT_URL.</summary>
public sealed class MailboxFactAttribute : FactAttribute
{
    public MailboxFactAttribute()
    {
        if (E2ESettings.PortalUrl is null || E2ESettings.Mailbox is null)
            Skip = "Set SIGYLL_PORTAL_URL, and SIGYLL_MAILPIT_URL to the Mailpit inbox the accounts server sends to (http://localhost:8025).";
    }
}

/// <summary>A test that signs in with an account that already exists. Skipped without SIGYLL_PORTAL_URL and the three SIGYLL_ACCOUNT_ settings.</summary>
public sealed class ExistingAccountFactAttribute : FactAttribute
{
    public ExistingAccountFactAttribute()
    {
        if (E2ESettings.PortalUrl is null || E2ESettings.Account is null)
            Skip = "Set SIGYLL_PORTAL_URL, SIGYLL_ACCOUNT_EMAIL, SIGYLL_ACCOUNT_PASSWORD and SIGYLL_ACCOUNT_AUTHENTICATOR_KEY (an account that is not portal staff).";
    }
}
