#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using Microsoft.AspNetCore.Identity;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services.Email;

namespace Sigyll.Portal.Components.Account;

public enum EmailCodeSend
{
    Sent,
    /// <summary>One went out moments ago; that code still works.</summary>
    SentRecently,
    /// <summary>The mail server did not take it.</summary>
    Failed,
    /// <summary>The portal has no mail server.</summary>
    Unavailable,
}

/// <summary>
/// A code sent by email as a requester's second sign-in step. It is the weakest second factor on offer (whoever reads
/// the mailbox reads the code), so it is for requesters only: portal staff need an authenticator app or a passkey
/// (<see cref="StaffMfa"/>), and an emailed code never counts as theirs. Identity has one "two-factor on" flag; a
/// stored marker says that it stands for emailed codes and not the authenticator app.
/// </summary>
public sealed class EmailCodes(UserManager<PortalUser> users, IServiceProvider services)
{
    // Kept with the account's sign-in tokens, so no column of its own.
    private const string Store = "[SigyllPortal]";
    private const string Marker = "SecondFactor";
    private const string MarkerValue = "Email";
    private const string SentAt = "EmailCodeSentAt";

    /// <summary>How long before another code may be mailed to the same account.</summary>
    public static readonly TimeSpan ResendAfter = TimeSpan.FromSeconds(30);

    public static readonly string Provider = TokenOptions.DefaultEmailProvider;

    /// <summary>Whether the portal can mail codes at all.</summary>
    public bool Available => services.GetService<ISignInCodeMailer>() is not null;

    /// <summary>Whether this account's second step is an emailed code.</summary>
    public static async Task<bool> IsOnAsync(UserManager<PortalUser> users, PortalUser user) =>
        await users.GetTwoFactorEnabledAsync(user) && await IsMarkedAsync(users, user);

    public static async Task<bool> IsMarkedAsync(UserManager<PortalUser> users, PortalUser user) =>
        await users.GetAuthenticationTokenAsync(user, Store, Marker) == MarkerValue;

    /// <summary>Whether this account may turn emailed codes on: a requester with no second step yet.</summary>
    public async Task<bool> CanTurnOnAsync(PortalUser user) =>
        Available
        && await users.IsEmailConfirmedAsync(user)
        && !await users.GetTwoFactorEnabledAsync(user)
        && !await StaffMfa.IsStaffAsync(users, user);

    public async Task TurnOnAsync(PortalUser user)
    {
        // The marker first, so the audit trail names the right factor.
        Check(await users.SetAuthenticationTokenAsync(user, Store, Marker, MarkerValue));
        Check(await users.SetTwoFactorEnabledAsync(user, true));
        // Turning it on ends the code that proved the address, so the next sign-in must not be told one "still works".
        if (await users.GetAuthenticationTokenAsync(user, Store, SentAt) is not null)
            Check(await users.RemoveAuthenticationTokenAsync(user, Store, SentAt));
    }

    /// <summary>Forgets that the account used emailed codes; the caller turns two-factor off, or has just set up the app.</summary>
    public static async Task ForgetAsync(UserManager<PortalUser> users, PortalUser user)
    {
        if (await users.GetAuthenticationTokenAsync(user, Store, Marker) is not null)
            Check(await users.RemoveAuthenticationTokenAsync(user, Store, Marker));
        if (await users.GetAuthenticationTokenAsync(user, Store, SentAt) is not null)
            Check(await users.RemoveAuthenticationTokenAsync(user, Store, SentAt));
    }

    /// <summary>Mails the account a code, unless one went out within <see cref="ResendAfter"/>.</summary>
    public async Task<EmailCodeSend> SendAsync(PortalUser user)
    {
        if (services.GetService<ISignInCodeMailer>() is not { } mailer || await users.GetEmailAsync(user) is not { } email)
            return EmailCodeSend.Unavailable;

        var now = DateTimeOffset.UtcNow;
        if (long.TryParse(await users.GetAuthenticationTokenAsync(user, Store, SentAt), NumberStyles.None, CultureInfo.InvariantCulture, out var ticks)
            && now - new DateTimeOffset(ticks, TimeSpan.Zero) < ResendAfter)
            return EmailCodeSend.SentRecently;

        var code = await users.GenerateTwoFactorTokenAsync(user, Provider);
        if (!await mailer.SendSignInCodeAsync(user, email, code))
            return EmailCodeSend.Failed;

        Check(await users.SetAuthenticationTokenAsync(user, Store, SentAt, now.UtcTicks.ToString(CultureInfo.InvariantCulture)));
        return EmailCodeSend.Sent;
    }

    /// <summary>What to tell the person after <see cref="SendAsync"/>.</summary>
    public static string Describe(EmailCodeSend result) => result switch
    {
        EmailCodeSend.Sent => "We sent a code to your email address. It works for a few minutes.",
        EmailCodeSend.SentRecently => "A code was sent moments ago and still works. You can ask for another in half a minute.",
        EmailCodeSend.Failed => "Error: The code could not be sent. Try again shortly.",
        _ => "Error: This portal can't send email at the moment, so no code was sent.",
    };

    private static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException("Could not save the account's sign-in settings: "
                + string.Join("; ", result.Errors.Select(e => e.Description)));
    }
}
