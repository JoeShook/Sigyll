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
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.SignIn;
using Sigyll.ServiceDefaults;

namespace Sigyll.Portal.Components.Account;

/// <summary>
/// Portal sign-in, with every attempt, lockout and sign-out in the portal's audit trail
/// (<see cref="AuditedSignInManager{TUser}"/>), under the user.* actions.
/// </summary>
public enum ProviderSignInOutcome
{
    SignedIn,
    /// <summary>The account's authenticator code is asked for next.</summary>
    NeedsCode,
    /// <summary>A staff account whose second factor is a passkey: it signs in with the passkey.</summary>
    NeedsPasskey,
    LockedOut,
    NotAllowed,
}

public sealed class PortalSignInManager(
    UserManager<PortalUser> userManager,
    IHttpContextAccessor contextAccessor,
    IUserClaimsPrincipalFactory<PortalUser> claimsFactory,
    IOptions<IdentityOptions> optionsAccessor,
    ILogger<SignInManager<PortalUser>> logger,
    IAuthenticationSchemeProvider schemes,
    IUserConfirmation<PortalUser> confirmation,
    PortalAuditTrail audit)
    : AuditedSignInManager<PortalUser>(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
{
    /// <summary>
    /// Signs in the account linked to what the sign-in provider said. The provider stands for the password; it
    /// stands for the second factor too only when it reported one (<see cref="ProviderIdentity.SecondFactor"/>).
    /// Otherwise an account with an authenticator app is asked for its code, and staff whose second factor is a
    /// passkey must sign in with that passkey.
    /// </summary>
    public async Task<ProviderSignInOutcome> ProviderSignInAsync(PortalUser user, ProviderIdentity identity)
    {
        var account = await UserManager.GetUserNameAsync(user);
        var through = $"through the sign-in provider {identity.Issuer}";
        if (!await CanSignInAsync(user))
        {
            await RecordAsync(SignInEvent.SignInFailed, account, From($"not allowed to sign in, {through}"), false);
            return ProviderSignInOutcome.NotAllowed;
        }
        if (await UserManager.IsLockedOutAsync(user))
        {
            await RecordAsync(SignInEvent.LockedOut, account, From($"locked out, {through}"), false);
            return ProviderSignInOutcome.LockedOut;
        }

        if (!identity.SecondFactor)
        {
            if (await StaffMfa.NeedsPasskeyAfterPasswordAsync(UserManager, user))
            {
                await RecordAsync(SignInEvent.SignInFailed, account, From($"the provider reported no second factor and the account needs its passkey, {through}"), false);
                return ProviderSignInOutcome.NeedsPasskey;
            }
            if (await UserManager.GetTwoFactorEnabledAsync(user))
            {
                // Identity keeps who is half signed in and asks for the code on its own page.
                var result = await ExternalLoginSignInAsync(identity.Issuer, identity.ProviderKey, isPersistent: false, bypassTwoFactor: false);
                if (result.RequiresTwoFactor)
                    return ProviderSignInOutcome.NeedsCode;
                if (!result.Succeeded)
                    return result.IsLockedOut ? ProviderSignInOutcome.LockedOut : ProviderSignInOutcome.NotAllowed;
                await RecordAsync(SignInEvent.SignedIn, account, From(through), true);
                return ProviderSignInOutcome.SignedIn;
            }
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.AuthenticationMethod, identity.Issuer),
            new(ProviderSignIn.SessionClaim, identity.Issuer),
        };
        if (identity.SecondFactor)
        {
            claims.Add(new Claim(ProviderSignIn.SecondFactorClaim, identity.Issuer));
            claims.Add(new Claim("amr", "mfa"));
        }
        var properties = new AuthenticationProperties();
        if (identity.IdToken is { Length: > 0 } idToken)
            properties.StoreTokens([new AuthenticationToken { Name = "id_token", Value = idToken }]);
        await SignInWithClaimsAsync(user, properties, claims);
        await Context.SignOutAsync(IdentityConstants.ExternalScheme);
        await RecordAsync(SignInEvent.SignedIn, account,
            From(identity.SecondFactor ? $"{through}, which reported a second factor" : through), true);
        return ProviderSignInOutcome.SignedIn;
    }

    protected override Task RecordAsync(SignInEvent signInEvent, string? account, string detail, bool succeeded) =>
        audit.RecordAsync(account ?? "(unknown account)", signInEvent switch
        {
            SignInEvent.SignedIn => PortalAuditActions.SignedIn,
            SignInEvent.SignInFailed => PortalAuditActions.SignInFailed,
            SignInEvent.LockedOut => PortalAuditActions.LockedOut,
            SignInEvent.SignedOut => PortalAuditActions.SignedOut,
            _ => throw new ArgumentOutOfRangeException(nameof(signInEvent)),
        }, account, detail, succeeded);
}
