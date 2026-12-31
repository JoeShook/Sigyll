#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Data;

namespace Sigyll.Components.Account;

/// <summary>What confirming came to: done, or refused with a reason the page shows.</summary>
public sealed record ConfirmationResult(bool Succeeded, string? Error = null, bool LockedOut = false);

/// <summary>
/// A signed-in operator confirms it's them before a private key is exported or destroyed, or one of their own second
/// factors is changed (<see cref="RecentVerification"/>): with their passkey if they have one, otherwise with a fresh
/// authenticator code. On success the session cookie is
/// issued again with <see cref="RecentVerification.ClaimType"/> set to now; the session keeps its start, so this
/// doesn't stretch its maximum length. Every attempt is in the audit trail, and wrong codes count towards lockout.
/// </summary>
public sealed class OperatorConfirmation(
    UserManager<SigyllUser> users,
    SignInManager<SigyllUser> signIn,
    AuditTrail audit,
    ILogger<OperatorConfirmation> logger)
{
    /// <summary>Whether the operator confirms with a passkey (they have one) rather than an authenticator code.</summary>
    public async Task<bool> UsesPasskeyAsync(SigyllUser user) => (await users.GetPasskeysAsync(user)).Count > 0;

    /// <summary>
    /// Whether the operator must confirm it's them before changing their second factors: they have one, and have not
    /// confirmed with it recently. A session alone could otherwise add a factor of its own and confirm with that.
    /// With none yet there is nothing to confirm with, and they set up their first.
    /// </summary>
    public async Task<bool> NeededToChangeFactorsAsync(HttpContext http, SigyllUser user) =>
        await OperatorMfa.HasSecondFactorAsync(users, user)
        && !RecentVerification.IsRecent(OperatorIdentity.FromPrincipal(http.User), DateTimeOffset.UtcNow);

    /// <summary>
    /// Issues this session again after the operator changed their own account, which gave it a new security stamp:
    /// their other sessions end, and the one they are using goes on, confirmed for as long as it was.
    /// </summary>
    public Task KeepSessionAsync(HttpContext http, SigyllUser user) => ReissueAsync(http, user, verifiedAt: null);

    public async Task<ConfirmationResult> PasskeyAsync(HttpContext http, SigyllUser user, string credentialJson)
    {
        PasskeyAssertionResult<SigyllUser> result;
        try
        {
            result = await signIn.PerformPasskeyAssertionAsync(credentialJson);
        }
        catch (InvalidOperationException)
        {
            return await RefuseAsync(http, user, "The passkey prompt expired. Try again.");
        }

        if (!result.Succeeded)
            return await RefuseAsync(http, user, $"Passkey refused: {result.Failure.Message}");
        if (result.User.Id != user.Id)
            return await RefuseAsync(http, user, "That passkey belongs to another account.");

        // Identity's own copy of the operator, which the assertion loaded in this request.
        await users.AddOrUpdatePasskeyAsync(result.User, result.Passkey);   // its new signature count
        return await StampAsync(http, result.User, "passkey");
    }

    public async Task<ConfirmationResult> AuthenticatorCodeAsync(HttpContext http, SigyllUser user, string code)
    {
        if (await UsesPasskeyAsync(user))
            return await RefuseAsync(http, user, "This account has a passkey: confirm with it.");
        if (!await users.GetTwoFactorEnabledAsync(user))
            return await RefuseAsync(http, user, "This account has no authenticator app. Add a passkey or an authenticator app first.");
        if (await users.IsLockedOutAsync(user))
            return await RefuseAsync(http, user, "The account is locked.", lockedOut: true);

        code = code.Replace(" ", "").Replace("-", "");
        if (!await users.VerifyTwoFactorTokenAsync(user, users.Options.Tokens.AuthenticatorTokenProvider, code))
        {
            await users.AccessFailedAsync(user);
            var locked = await users.IsLockedOutAsync(user);
            return await RefuseAsync(http, user, locked ? "Wrong code. The account is now locked." : "Wrong code.", locked);
        }

        await users.ResetAccessFailedCountAsync(user);
        return await StampAsync(http, user, "authenticator code");
    }

    private async Task<ConfirmationResult> StampAsync(HttpContext http, SigyllUser user, string method)
    {
        await ReissueAsync(http, user, DateTimeOffset.UtcNow);
        logger.LogInformation("{Account} confirmed it's them with their {Method}", user.UserName, method);
        await audit.RecordAsync(Actor(http, user), AuditActions.OperatorVerified, AuditTarget.Operator(Account(user)),
            $"Confirmed with their {method}.");
        return new ConfirmationResult(true);
    }

    /// <summary>The session cookie again, for the account as it is now; without a new confirmation the last one stays.</summary>
    private async Task ReissueAsync(HttpContext http, SigyllUser user, DateTimeOffset? verifiedAt)
    {
        var current = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var properties = current.Properties ?? new AuthenticationProperties();
        properties.IssuedUtc = null;   // a fresh idle window; the session's start stays in its items
        properties.ExpiresUtc = null;

        var claims = new List<Claim>();
        if ((verifiedAt ?? RecentVerification.ReadClaim(current.Principal)) is { } at)
            claims.Add(RecentVerification.CreateClaim(at));
        claims.AddRange(current.Principal?.FindAll("amr") ?? []);
        await signIn.SignInWithClaimsAsync(user, properties, claims);
    }

    private async Task<ConfirmationResult> RefuseAsync(HttpContext http, SigyllUser user, string reason, bool lockedOut = false)
    {
        logger.LogWarning("{Account} could not confirm it's them: {Reason}", user.UserName, reason);
        await audit.RecordAsync(Actor(http, user), AuditActions.OperatorVerified, AuditTarget.Operator(Account(user)),
            reason, succeeded: false);
        return new ConfirmationResult(false, reason, lockedOut);
    }

    private static OperatorIdentity Actor(HttpContext http, SigyllUser user) =>
        http.User.Identity?.IsAuthenticated == true
            ? OperatorIdentity.FromPrincipal(http.User)
            : new OperatorIdentity(Account(user), new HashSet<Permission>());

    private static string Account(SigyllUser user) => user.Email ?? user.UserName ?? user.Id;
}
