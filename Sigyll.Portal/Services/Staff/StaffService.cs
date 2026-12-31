#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Data;

namespace Sigyll.Portal.Services.Staff;

/// <summary>One staff account as the Staff page lists it.</summary>
public sealed record StaffMember(string UserId, string Account, bool IsRa, bool IsPortalAdmin, bool HasSecondFactor, bool IsSelf);

/// <summary>A staff change the portal refuses, with the reason to show.</summary>
public sealed class StaffException(string message) : Exception(message);

/// <summary>
/// Who is portal staff. A portal admin gives the RA or PortalAdmin role to an account that already exists (the
/// person registers and confirms their address first, like anyone) and takes it away again. Every change is in the audit trail and ends the
/// account's open sessions, so the next sign-in carries the new roles; staff must then have a second factor before
/// they can do anything (<see cref="StaffMfa"/>). An admin can't take their own admin role, and the last admin
/// can't be removed, so the portal is never left with nobody to manage it.
/// </summary>
public class StaffService(IServiceScopeFactory scopes, StaffAuthority authority)
{
    public const string Ra = "RA";
    public const string PortalAdmin = "PortalAdmin";

    /// <summary>Every account holding a staff role, by name.</summary>
    public async Task<List<StaffMember>> ListAsync(ClaimsPrincipal admin)
    {
        DemandAdmin(admin);
        var me = admin.FindFirstValue(ClaimTypes.NameIdentifier);
        await using var scope = scopes.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();

        var staff = new Dictionary<string, (PortalUser User, bool Ra, bool Admin)>();
        foreach (var user in await users.GetUsersInRoleAsync(Ra))
            staff[user.Id] = (user, true, false);
        foreach (var user in await users.GetUsersInRoleAsync(PortalAdmin))
            staff[user.Id] = (user, staff.ContainsKey(user.Id), true);

        var members = new List<StaffMember>();
        foreach (var (user, ra, isAdmin) in staff.Values)
            members.Add(new StaffMember(user.Id, Name(user), ra, isAdmin,
                await StaffMfa.HasSecondFactorAsync(users, user), user.Id == me));
        return [.. members.OrderBy(m => m.Account, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Gives <paramref name="role"/> to the account registered as <paramref name="email"/>.</summary>
    public async Task<StaffMember> GrantAsync(ClaimsPrincipal admin, string? email, string role)
    {
        var actor = await DemandAdminAsync(admin);
        DemandStaffRole(role);
        email = email?.Trim();
        if (string.IsNullOrEmpty(email))
            throw new StaffException("Enter the email address of the account.");

        await using var scope = scopes.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();
        var user = await users.FindByEmailAsync(email) ?? await users.FindByNameAsync(email)
            ?? throw new StaffException($"No account is registered as '{email}'. The person registers first; then give them the role.");
        // Until then the account belongs to whoever registered the address, which may not be the person who reads its mail.
        if (!await users.IsEmailConfirmedAsync(user))
            throw new StaffException($"'{Name(user)}' has not confirmed their email address yet. They follow the link in the portal's mail first; then give them the role.");
        if (await users.IsInRoleAsync(user, role))
            throw new StaffException($"'{Name(user)}' already has the {role} role.");

        Demand(await users.AddToRoleAsync(user, role));
        // Staff can't sign in with a code by email, so an account that did would be shut out. Without it they are
        // like any staff with no second factor: the next sign-in only sets one up.
        var detail = $"Given the {role} role.";
        if (await EmailCodes.IsOnAsync(users, user))
        {
            await StaffMfa.TurnOffAuthenticatorAsync(users, user);
            detail += " Its sign-in codes by email were turned off: staff need an authenticator app or a passkey.";
        }
        Demand(await users.UpdateSecurityStampAsync(user));
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.StaffRoleGranted, Name(user), detail);
        return await MemberAsync(users, user, admin);
    }

    /// <summary>Takes <paramref name="role"/> from the account <paramref name="userId"/>.</summary>
    public async Task RemoveAsync(ClaimsPrincipal admin, string userId, string role)
    {
        var actor = await DemandAdminAsync(admin);
        DemandStaffRole(role);

        await using var scope = scopes.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();
        var user = await users.FindByIdAsync(userId) ?? throw new StaffException("That account no longer exists.");
        if (!await users.IsInRoleAsync(user, role))
            throw new StaffException($"'{Name(user)}' does not have the {role} role.");
        if (role == PortalAdmin)
        {
            if (user.Id == admin.FindFirstValue(ClaimTypes.NameIdentifier))
                throw new StaffException("You can't take the PortalAdmin role from yourself. Another admin can.");
            if ((await users.GetUsersInRoleAsync(PortalAdmin)).Count <= 1)
                throw new StaffException("This is the only portal admin. Make another account an admin first.");
        }

        Demand(await users.RemoveFromRoleAsync(user, role));
        Demand(await users.UpdateSecurityStampAsync(user));
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>()
            .RecordAsync(actor, PortalAuditActions.StaffRoleRemoved, Name(user), $"The {role} role was taken away.");
    }

    private static async Task<StaffMember> MemberAsync(UserManager<PortalUser> users, PortalUser user, ClaimsPrincipal admin) =>
        new(user.Id, Name(user), await users.IsInRoleAsync(user, Ra), await users.IsInRoleAsync(user, PortalAdmin),
            await StaffMfa.HasSecondFactorAsync(users, user), user.Id == admin.FindFirstValue(ClaimTypes.NameIdentifier));

    private static string Name(PortalUser user) => user.Email ?? user.UserName ?? user.Id;

    private static void Demand(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new StaffException(string.Join(" ", result.Errors.Select(e => e.Description)));
    }

    private static void DemandStaffRole(string role)
    {
        if (role is not (Ra or PortalAdmin))
            throw new StaffException($"'{role}' is not a staff role.");
    }

    private const string OnlyAdmin = "Only portal admins decide who is staff.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandAdminAsync(ClaimsPrincipal actor) => (await authority.DemandAdminAsync(actor, OnlyAdmin)).Name;

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandAdmin(ClaimsPrincipal actor) => StaffAuthority.DemandAdminSession(actor, OnlyAdmin);
}
