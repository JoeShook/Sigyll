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
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Security;
using Sigyll.Data;

namespace Sigyll.Components.Account;

/// <summary>
/// The first sign-in on a new install, modelled on an HSM's default credential: the account made from
/// <c>Auth:BootstrapAdmin</c> can only create the first real operator, and is retired as it does. A retired setup
/// account never signs in again, so its password can stay in the deployment's secrets without granting anything.
///
/// The account holds no roles, so it has no permissions anywhere; while it is signed in, every page sends it to
/// <see cref="SetupPath"/>. Its state is a user claim (<see cref="ClaimType"/>): <see cref="Pending"/> until the
/// first operator exists, then <see cref="Retired"/>, with its lockout set to never end as well.
/// </summary>
public static class BootstrapSetup
{
    public const string ClaimType = "sigyll:setup-account";
    public const string Pending = "pending";
    public const string Retired = "retired";
    public const string SetupPath = "/Account/Setup";

    /// <summary>Roles of the first operator: Admin to add operators, KeyCustodian because nobody grants roles to themselves.</summary>
    public static readonly string[] FirstOperatorRoles = [SigyllRoles.Admin, SigyllRoles.KeyCustodian];

    public static bool IsSetupAccount(ClaimsPrincipal principal) => principal.HasClaim(ClaimType, Pending);

    /// <summary><see cref="Pending"/>, <see cref="Retired"/>, or null for any other account.</summary>
    public static async Task<string?> StateAsync(UserManager<SigyllUser> users, SigyllUser user) =>
        (await users.GetClaimsAsync(user)).FirstOrDefault(c => c.Type == ClaimType)?.Value;

    public static async Task<IdentityResult> CreateSetupAccountAsync(UserManager<SigyllUser> users, string email, string password)
    {
        var account = new SigyllUser { UserName = email, Email = email, EmailConfirmed = true, DisplayName = "Setup account" };
        var result = await users.CreateAsync(account, password);
        return result.Succeeded ? await users.AddClaimAsync(account, new Claim(ClaimType, Pending)) : result;
    }

    /// <summary>
    /// Retires <paramref name="setupAccount"/> and creates the first operator (<see cref="FirstOperatorRoles"/>), both
    /// or neither. Retiring it comes first and is one conditional update, so of two forms posted at the same moment one
    /// creates an operator and the other is told that setup is done: PostgreSQL holds the second update until the first
    /// form's transaction ends, and then it finds nothing pending. A form that is refused, or a crash, undoes the
    /// update and leaves setup open.
    /// </summary>
    /// <param name="db">The context <paramref name="users"/> stores accounts in.</param>
    public static async Task<(IdentityResult Result, SigyllUser? Operator)> CompleteAsync(
        UserManager<SigyllUser> users, SigyllAuthDbContext db, SigyllUser setupAccount, string email, string? displayName, string password)
    {
        if (string.Equals(email, setupAccount.Email, StringComparison.OrdinalIgnoreCase))
            return (Failed("Use a different email from the setup account's: the setup account is retired once this is done."), null);

        var first = new SigyllUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = true,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim(),
        };

        // Left without a commit, the transaction is undone, whatever the reason.
        await using var transaction = await db.Database.BeginTransactionAsync();
        var claimed = await db.UserClaims
            .Where(c => c.UserId == setupAccount.Id && c.ClaimType == ClaimType && c.ClaimValue == Pending)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.ClaimValue, Retired));
        if (claimed != 1)
            return (Failed("Setup is already complete: this account has been retired."), null);

        // The page read the account before the transaction began.
        await db.Entry(setupAccount).ReloadAsync();
        foreach (var step in new Func<Task<IdentityResult>>[]
        {
            () => users.CreateAsync(first, password),
            () => users.AddToRolesAsync(first, FirstOperatorRoles),
            () => users.SetLockoutEnabledAsync(setupAccount, true),
            () => users.SetLockoutEndDateAsync(setupAccount, DateTimeOffset.MaxValue),
            // Ends the setup account's session everywhere.
            () => users.UpdateSecurityStampAsync(setupAccount),
        })
        {
            if (await step() is { Succeeded: false } refused)
                return (refused, null);
        }
        await transaction.CommitAsync();
        return (IdentityResult.Success, first);
    }

    private static IdentityResult Failed(string description) =>
        IdentityResult.Failed(new IdentityError { Code = "SetupAccount", Description = description });

    /// <summary>While the setup account is signed in, every page but setup and sign-out sends it to <see cref="SetupPath"/>.</summary>
    public static WebApplication UseBootstrapSetup(this WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            if (context.User.Identity?.IsAuthenticated == true && IsSetupAccount(context.User) && !IsAllowed(context.Request.Path))
            {
                if (context.Request.Path.StartsWithSegments("/api"))
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                else
                    context.Response.Redirect(SetupPath);
                return;
            }
            await next();
        });
        return app;
    }

    private static bool IsAllowed(PathString path) =>
        path.StartsWithSegments(SetupPath)
        || path.StartsWithSegments("/Account/Logout")
        || path.StartsWithSegments("/_framework")
        || path.StartsWithSegments("/_content")
        || path.StartsWithSegments("/health")
        || path.StartsWithSegments("/alive")
        || path.StartsWithSegments(Sigyll.ServiceDefaults.SecurityHeaders.CspReportPath)
        || path.StartsWithSegments("/Error")
        || Path.HasExtension(path.Value);
}
