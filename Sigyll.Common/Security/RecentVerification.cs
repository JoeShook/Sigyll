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
using System.Security.Claims;

namespace Sigyll.Common.Security;

/// <summary>
/// Exporting or destroying a private key needs the operator to have confirmed it's them a moment ago, with their
/// passkey or, if they have none, a fresh authenticator code, not only to be signed in. A stolen session cookie then
/// can't take a key out of Sigyll or destroy one. Changing the operator's own second factors needs the same, so that
/// session can't bring a factor of its own to confirm with. An open page asks in place (<see cref="IConfirmationTickets"/>); the
/// confirm page (<see cref="ConfirmPath"/>) is for a page that can't. Either stamps the session
/// with <see cref="ClaimType"/>; the services check it with <see cref="DemandRecentVerificationAsync"/>.
/// Background work and machine clients (<see cref="OperatorIdentity.IsSystem"/>) have no one to ask and are exempt.
/// </summary>
public static class RecentVerification
{
    /// <summary>The session claim: when the operator last confirmed it's them, in Unix seconds.</summary>
    public const string ClaimType = "sigyll:verified_at";

    /// <summary>How long one confirmation counts.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    /// <summary>The page that asks for the passkey or authenticator code.</summary>
    public const string ConfirmPath = "/Account/Confirm";

    /// <summary>The confirm page, coming back to <paramref name="returnUrl"/> (a path in Sigyll) afterwards.</summary>
    public static string ConfirmUrl(string? returnUrl) =>
        $"{ConfirmPath}?ReturnUrl={Uri.EscapeDataString(string.IsNullOrEmpty(returnUrl) ? "/" : returnUrl)}";

    public static Claim CreateClaim(DateTimeOffset at) =>
        new(ClaimType, at.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));

    public static DateTimeOffset? ReadClaim(ClaimsPrincipal? principal) =>
        long.TryParse(principal?.FindFirst(ClaimType)?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    /// <summary>Whether <paramref name="identity"/> confirmed it's them within <see cref="Window"/> of <paramref name="now"/>.</summary>
    public static bool IsRecent(OperatorIdentity identity, DateTimeOffset now) =>
        identity.IsSystem
        || identity.VerifiedAt is { } at && at <= now + TimeSpan.FromMinutes(1) && now - at <= Window;

    /// <summary>
    /// Returns the current operator if they confirmed it's them within <see cref="Window"/>; otherwise throws
    /// <see cref="OperatorVerificationRequiredException"/>. Call it after the permission check, before a private key
    /// leaves Sigyll or is destroyed.
    /// </summary>
    public static async ValueTask<OperatorIdentity> DemandRecentVerificationAsync(this IOperatorContext context)
    {
        var identity = await context.GetCurrentAsync();
        if (!IsRecent(identity, DateTimeOffset.UtcNow))
            throw new OperatorVerificationRequiredException(identity.Name);
        return identity;
    }
}

/// <summary>
/// The operator may do this, but must first confirm it's them (<see cref="RecentVerification"/>). A page shows it by
/// sending them to the confirm page.
/// </summary>
public sealed class OperatorVerificationRequiredException(string actor)
    : OperatorAccessDeniedException(actor, [],
        $"Confirm it's you first: exporting or destroying a private key needs your passkey, or your authenticator code, " +
        $"within the last {RecentVerification.Window.TotalMinutes:0} minutes. Then try again.");
