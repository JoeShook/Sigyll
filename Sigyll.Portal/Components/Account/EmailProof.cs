#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.SignIn;
using Sigyll.ServiceDefaults;

namespace Sigyll.Portal.Components.Account;

public enum EmailProofResult
{
    /// <summary>The link is not a valid one for this account (any more). Nothing changed.</summary>
    Refused,

    /// <summary>The account signs in through a provider, and this browser has not just signed in there as it. Nothing changed.</summary>
    NeedsProviderSignIn,

    /// <summary>Confirmed, and the account has no way to sign in yet: its owner chooses a password now.</summary>
    NeedsPassword,

    /// <summary>Confirmed.</summary>
    Confirmed,
}

/// <summary>
/// What happens to an account when someone proves they read the mail at its address. Anyone can register any
/// address, so nothing put on an account before that proof may outlive it.
/// </summary>
/// <remarks>
/// "Before the proof" is the same as "has never signed in": an account with an unconfirmed address can't sign in, by
/// any route, and nothing makes a confirmed address unconfirmed again (changing it takes a link sent to the new one).
/// So the unconfirmed state itself says whether there is anything to distrust, and no record of sign-ins is needed.
/// </remarks>
public sealed class EmailProof(
    UserManager<PortalUser> users,
    SignInManager<PortalUser> signIn,
    PortalAuditTrail audit,
    IOptions<ProviderOptions> provider,
    TimeProvider clock,
    IHttpContextAccessor contextAccessor)
{
    private HttpContext Http => contextAccessor.HttpContext ?? throw new InvalidOperationException("There is no request.");

    /// <summary>The code from a mailed link, or null when it is not one.</summary>
    public static string? Decode(string code)
    {
        try
        {
            return Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(code));
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Confirms the address of <paramref name="user"/> with the code mailed to it.</summary>
    public async Task<EmailProofResult> ConfirmAsync(PortalUser user, string? code)
    {
        if (code is null || !await users.VerifyUserTokenAsync(
                user, users.Options.Tokens.EmailConfirmationTokenProvider, UserManager<PortalUser>.ConfirmEmailTokenPurpose, code))
            return EmailProofResult.Refused;

        var logins = await users.GetLoginsAsync(user);
        if (!await users.IsEmailConfirmedAsync(user))
        {
            // A sign-in at a provider can't be handed over the way a password can: the account is that person's
            // there. So the one who reads the mail and the one who signs in there have to be the same.
            if (logins.Count > 0 && !await JustSignedInAsAsync(logins))
                return EmailProofResult.NeedsProviderSignIn;

            // Cleared first: a failure in between leaves an unconfirmed account that a new link still confirms.
            var removed = await ClearAsync(user);
            // Clearing ended every code given out for the account, the one just checked included.
            Check(await users.ConfirmEmailAsync(user, await users.GenerateEmailConfirmationTokenAsync(user)));
            await RecordAsync(user, removed.Count == 0
                ? "Email address confirmed"
                : $"Email address confirmed; removed what was set up before: {string.Join(", ", removed)}");
            if (logins.Count > 0)
                await Http.SignOutAsync(IdentityConstants.ExternalScheme);
        }

        return logins.Count > 0 || await users.HasPasswordAsync(user) || (await users.GetPasskeysAsync(user)).Count > 0
            ? EmailProofResult.Confirmed
            : EmailProofResult.NeedsPassword;
    }

    /// <summary>
    /// After a password reset by mailed link: removes a requester's passkeys, which would go on signing in whoever
    /// added them. Staff keep theirs, returned for the person to look over: a passkey is their second factor, and
    /// without it reading their mail would be enough to act as staff.
    /// </summary>
    public async Task<(int Removed, IReadOnlyList<UserPasskeyInfo> Kept)> AfterPasswordResetAsync(PortalUser user)
    {
        var passkeys = await users.GetPasskeysAsync(user);
        if (passkeys.Count == 0)
            return (0, []);
        if (await StaffMfa.IsStaffAsync(users, user))
            return (0, [.. passkeys]);
        await RemoveAsync(user, passkeys);
        await RecordAsync(user, $"{Passkeys(passkeys.Count)} removed with the password reset");
        return (passkeys.Count, []);
    }

    /// <summary>"1 passkey", "2 passkeys".</summary>
    public static string Passkeys(int count) => count == 1 ? "1 passkey" : $"{count} passkeys";

    private async Task<List<string>> ClearAsync(PortalUser user)
    {
        var removed = new List<string>();
        if (await users.HasPasswordAsync(user))
        {
            Check(await users.RemovePasswordAsync(user));
            removed.Add("password");
        }
        var passkeys = await users.GetPasskeysAsync(user);
        if (passkeys.Count > 0)
        {
            await RemoveAsync(user, passkeys);
            removed.Add(Passkeys(passkeys.Count));
        }
        var secondFactor = await users.GetTwoFactorEnabledAsync(user);
        var recoveryCodes = await users.CountRecoveryCodesAsync(user);
        if (secondFactor || recoveryCodes > 0)
            await StaffMfa.TurnOffAuthenticatorAsync(users, user);
        if (await users.GetAuthenticatorKeyAsync(user) is not null)
        {
            // A new key, which nobody has seen, in place of the one somebody may have in an app.
            Check(await users.ResetAuthenticatorKeyAsync(user));
            removed.Add("authenticator app");
        }
        if (recoveryCodes > 0)
            removed.Add("recovery codes");
        return removed;
    }

    private async Task RemoveAsync(PortalUser user, IEnumerable<UserPasskeyInfo> passkeys)
    {
        foreach (var passkey in passkeys)
            Check(await users.RemovePasskeyAsync(user, passkey.CredentialId));
    }

    /// <summary>Whether this browser has just come from signing in, at a provider, as one of <paramref name="logins"/>.</summary>
    private async Task<bool> JustSignedInAsAsync(IList<UserLoginInfo> logins)
    {
        if (await signIn.GetExternalLoginInfoAsync() is not { } info)
            return false;
        UserLoginInfo who = info;
        if (info.LoginProvider == ProviderSignIn.Scheme)
        {
            if (ProviderSignIn.Read(info, provider.Value, clock.GetUtcNow()).Identity is not { } identity)
                return false;
            who = identity.ToLogin(provider.Value.DisplayName);
        }
        return logins.Any(login => login.LoginProvider == who.LoginProvider && login.ProviderKey == who.ProviderKey);
    }

    private Task RecordAsync(PortalUser user, string detail)
    {
        var account = user.Email ?? user.UserName ?? user.Id;
        return audit.RecordAsync(account, PortalAuditActions.SecurityChanged, account, AuditedSignInManager<PortalUser>.From(Http, detail));
    }

    private static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException("Could not save the account: " + string.Join("; ", result.Errors.Select(e => e.Description)));
    }
}
