#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;

namespace Sigyll.Portal.Services.Staff;

/// <summary>Someone the portal has checked is staff now: the account's id, and its name for the audit trail.</summary>
public sealed record StaffActor(string UserId, string Name);

/// <summary>
/// Whether someone is staff, asked in one place by every service that acts for staff.
/// <para>
/// An open page goes on under the roles it was opened with until the session is looked at again, up to a minute
/// after a role is taken away. So whatever changes something (a decision on a request, a grant, a revocation, a
/// setting) asks <see cref="DemandStaffAsync"/> or <see cref="DemandAdminAsync"/>, which read the account's roles from
/// the database at that moment. What only shows something goes by the session (<see cref="DemandStaffSession"/>,
/// <see cref="DemandAdminSession"/>). Each needs the session to carry the role as well: a session signed in
/// without a second factor does not, whatever the account holds.
/// </para>
/// </summary>
public class StaffAuthority(DbContextOptions<PortalDbContext> options)
{
    /// <summary>Refuses unless <paramref name="actor"/> holds a staff role in the database now.</summary>
    public Task<StaffActor> DemandStaffAsync(ClaimsPrincipal actor, string refusal, CancellationToken ct = default) =>
        DemandAsync(DemandStaffSession(actor, refusal), actor, db => StaffIds(db), "a staff role", ct);

    /// <summary>Refuses unless <paramref name="actor"/> is a portal admin in the database now.</summary>
    public Task<StaffActor> DemandAdminAsync(ClaimsPrincipal actor, string refusal, CancellationToken ct = default) =>
        DemandAsync(DemandAdminSession(actor, refusal), actor, db => HolderIds(db, StaffService.PortalAdmin), "the PortalAdmin role", ct);

    /// <summary>Refuses unless the session of <paramref name="actor"/> carries a staff role; returns the account's name.</summary>
    public static string DemandStaffSession(ClaimsPrincipal actor, string refusal) =>
        DemandSession(actor, refusal, StaffService.Ra, StaffService.PortalAdmin);

    /// <summary>Refuses unless the session of <paramref name="actor"/> carries the PortalAdmin role; returns the account's name.</summary>
    public static string DemandAdminSession(ClaimsPrincipal actor, string refusal) =>
        DemandSession(actor, refusal, StaffService.PortalAdmin);

    /// <summary>The accounts that hold a staff role, to put in the very statement that carries a decision out.</summary>
    public static IQueryable<string> StaffIds(PortalDbContext db) => HolderIds(db, StaffService.Ra, StaffService.PortalAdmin);

    private static IQueryable<string> HolderIds(PortalDbContext db, params string[] roles) =>
        from held in db.UserRoles
        join role in db.Roles on held.RoleId equals role.Id
        where roles.Contains(role.Name)
        select held.UserId;

    private async Task<StaffActor> DemandAsync(
        string name, ClaimsPrincipal actor, Func<PortalDbContext, IQueryable<string>> holders, string what, CancellationToken ct)
    {
        var userId = actor.FindFirstValue(ClaimTypes.NameIdentifier) ?? "";
        // A context of its own: a page's has what it read when it was opened.
        await using var db = new PortalDbContext(options);
        if (!await holders(db).ContainsAsync(userId, ct))
            throw new UnauthorizedAccessException($"Your account no longer has {what}, so nothing was done. If it has been given back to you, sign in again.");
        return new StaffActor(userId, name);
    }

    private static string DemandSession(ClaimsPrincipal actor, string refusal, params string[] roles)
    {
        if (actor.Identity?.IsAuthenticated != true || !roles.Any(actor.IsInRole))
            throw new UnauthorizedAccessException(refusal);
        return actor.Identity.Name ?? actor.FindFirstValue(ClaimTypes.NameIdentifier) ?? "(unknown account)";
    }
}
