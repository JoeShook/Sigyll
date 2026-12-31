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
    PortalAuditTrail audit,
    IOptions<ProviderOptions> provider)
    : AuditedSignInManager<PortalUser>(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
{
    /// <summary>
    /// Signs in the account linked to what the sign-in provider said. The provider stands for the password; it
    /// stands for the second factor too only when it reported one (<see cref="ProviderIdentity.SecondFactor"/>).
    /// The portal's own factors play no part: staff the provider reported none for are held at the door until it
    /// does (<see cref="StaffMfa"/>).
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

    // Set when a sign-in got as far as being made and was then not allowed here (the passkey path names its
    // account only at the end).
    private bool _refusedHere;

    /// <summary>
    /// Whether this account may sign in with the portal's own sign-in. Anyone, when there is no provider. With a
    /// provider: only a portal administrator, and only while the emergency sign-in is on.
    /// </summary>
    private async Task<bool> MaySignInHereAsync(PortalUser user) =>
        !provider.Value.IsEnabled
        || (provider.Value.EmergencyAdminSignIn && await UserManager.IsInRoleAsync(user, "PortalAdmin"));

    protected override async Task<SignInResult?> PreSignInCheck(PortalUser user)
    {
        if (!await MaySignInHereAsync(user))
        {
            await RecordAsync(SignInEvent.SignInFailed, await UserManager.GetUserNameAsync(user),
                From("the portal's own sign-in is closed to this account: it signs in through the sign-in provider"), false);
            return SignInResult.NotAllowed;
        }
        return await base.PreSignInCheck(user);
    }

    /// <summary>
    /// An emailed code finishes a sign-in only for an account that uses them (<see cref="EmailCodes.MaySignInAsync"/>):
    /// Identity itself takes a code from any provider for any account, whichever factor the account set up.
    /// </summary>
    public override async Task<SignInResult> TwoFactorSignInAsync(string provider, string code, bool isPersistent, bool rememberClient)
    {
        if (provider == EmailCodes.Provider
            && await GetTwoFactorAuthenticationUserAsync() is { } user
            && !await EmailCodes.MaySignInAsync(UserManager, user))
        {
            await RecordAsync(SignInEvent.SignInFailed, await UserManager.GetUserNameAsync(user),
                From("Emailed code refused: this account doesn't sign in with one"), false);
            return SignInResult.NotAllowed;
        }
        return await base.TwoFactorSignInAsync(provider, code, isPersistent, rememberClient);
    }

    public override async Task<SignInResult> PasskeySignInAsync(string credentialJson)
    {
        _refusedHere = false;
        var result = await base.PasskeySignInAsync(credentialJson);
        return _refusedHere ? SignInResult.NotAllowed : result;
    }

    /// <summary>
    /// Every sign-in ends here, so this is where the rule holds whatever page it came from: with a provider, a
    /// session is made only for a sign-in that came through it, or for one <see cref="MaySignInHereAsync"/> allows.
    /// </summary>
    public override async Task SignInWithClaimsAsync(PortalUser user, AuthenticationProperties? authenticationProperties, IEnumerable<Claim> additionalClaims)
    {
        var claims = additionalClaims.ToList();
        if (provider.Value.IsEnabled)
        {
            var issuer = provider.Value.Issuer;
            if (claims.Any(c => c.Value == issuer && c.Type is ProviderSignIn.SessionClaim or ClaimTypes.AuthenticationMethod))
            {
                // A session being renewed carries only its method and amr: say again what it is.
                if (!claims.Any(c => c.Type == ProviderSignIn.SessionClaim))
                    claims.Add(new Claim(ProviderSignIn.SessionClaim, issuer!));
                if (claims.Any(c => c is { Type: "amr", Value: "mfa" }) && !claims.Any(c => c.Type == ProviderSignIn.SecondFactorClaim))
                    claims.Add(new Claim(ProviderSignIn.SecondFactorClaim, issuer!));
            }
            else if (!await MaySignInHereAsync(user))
            {
                _refusedHere = true;
                await RecordAsync(SignInEvent.SignInFailed, await UserManager.GetUserNameAsync(user),
                    From("the portal's own sign-in is closed to this account: it signs in through the sign-in provider"), false);
                return;
            }
        }
        await base.SignInWithClaimsAsync(user, authenticationProperties, claims);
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
