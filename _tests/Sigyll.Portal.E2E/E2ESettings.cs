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

    /// <summary>
    /// Whether an address is on this machine: localhost, a name under <c>.localhost</c>, or a loopback address.
    /// </summary>
    public static bool IsOnThisMachine(string? address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri)
        && (uri.IsLoopback || uri.Host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Stops a test that sets off a limit before it touches anything that is not on this machine. The rule: limits
    /// (locks after wrong passwords, rate limits) are never tested against a deployed portal or accounts server,
    /// where they would lock real accounts out and look like an attack.
    /// </summary>
    public static void RequireOnThisMachine(string address, string what)
    {
        if (!IsOnThisMachine(address))
            throw new InvalidOperationException($"{what} is at {address}, which is not on this machine. Limits are never tested against a deployed system.");
    }

    private static string? Optional(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;
}

public sealed record ExistingAccount(string Email, string Password, string AuthenticatorKey);

/// <summary>A test that needs only a running portal, and signs nobody in.</summary>
public sealed class PortalFactAttribute : FactAttribute
{
    public PortalFactAttribute()
    {
        if (E2ESettings.PortalUrl is null)
            Skip = "Set SIGYLL_PORTAL_URL to the portal under test.";
    }
}

/// <summary>A test that reads the accounts server's emails. Skipped without SIGYLL_PORTAL_URL and SIGYLL_MAILPIT_URL.</summary>
public sealed class MailboxFactAttribute : FactAttribute
{
    public MailboxFactAttribute()
    {
        if (E2ESettings.PortalUrl is null || E2ESettings.Mailbox is null)
            Skip = "Set SIGYLL_PORTAL_URL, and SIGYLL_MAILPIT_URL to the Mailpit inbox the accounts server sends to (http://localhost:8025).";
    }
}

/// <summary>
/// A test that sets off a limit on purpose, such as the lock after too many wrong passwords. It runs only against a
/// portal on this machine, with a mailbox to read: never against a deployed one, whatever else is set.
/// </summary>
public sealed class RateLimitFactAttribute : FactAttribute
{
    public RateLimitFactAttribute()
    {
        if (E2ESettings.PortalUrl is null || E2ESettings.Mailbox is null)
            Skip = "Set SIGYLL_PORTAL_URL to a portal on this machine, and SIGYLL_MAILPIT_URL to the Mailpit inbox the accounts server sends to.";
        else if (!E2ESettings.IsOnThisMachine(E2ESettings.PortalUrl))
            Skip = $"{E2ESettings.PortalUrl} is not on this machine. Limits are never tested against a deployed portal.";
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
