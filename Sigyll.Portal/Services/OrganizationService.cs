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
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services;

/// <summary>One person in an organization, as the Organizations page lists them.</summary>
public sealed record OrganizationMember(int MembershipId, string UserId, string Account);

/// <summary>An organization with its trust domains and domains, and its people by account name.</summary>
public sealed record OrganizationListing(Organization Organization, List<OrganizationMember> Members, List<OrganizationApp> Apps);

/// <summary>
/// An app registered for an organization: what it is called, the account that owns it, and whether that account is
/// still one of the organization's people. An app whose owner is not is given no certificate.
/// </summary>
public sealed record OrganizationApp(int Id, string Name, string ClientId, string Owner, bool OwnerIsMember);

/// <summary>A change to an organization the portal refuses, with the reason to show.</summary>
public sealed class OrganizationException(string message) : Exception(message);

/// <summary>
/// The organizations people request certificates for, as staff keep them: which exist, who belongs to each, and
/// which trust domains each may request from, and which DNS domains each controls. A trust domain is held by its
/// id, so the authorization stays with the trust domain whatever it is called later. Every change is in the audit
/// trail.
/// </summary>
public class OrganizationService(IServiceScopeFactory scopes, StaffAuthority authority)
{
    public const int MaxNameLength = 200;

    /// <summary>Every organization, by name, with its trust domains and people.</summary>
    public async Task<List<OrganizationListing>> ListAsync(ClaimsPrincipal staff)
    {
        DemandStaff(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();

        var organizations = await db.Organizations.AsNoTracking()
            .Include(o => o.TrustDomains).Include(o => o.Memberships).Include(o => o.ExchangePurposes).Include(o => o.Domains)
            .AsSplitQuery().OrderBy(o => o.Name).ToListAsync();
        var apps = await db.ApiClients.AsNoTracking().Where(c => c.OrganizationId != null)
            .Select(c => new { c.Id, c.Name, c.ClientId, c.OwnerUserId, OrganizationId = c.OrganizationId!.Value })
            .ToListAsync();
        var userIds = organizations.SelectMany(o => o.Memberships).Select(m => m.UserId)
            .Concat(apps.Select(a => a.OwnerUserId)).Distinct().ToList();
        var accounts = await db.Users.AsNoTracking().Where(u => userIds.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => u.Email ?? u.UserName ?? u.Id);

        return [.. organizations.Select(o => new OrganizationListing(o,
            [.. o.Memberships
                .Select(m => new OrganizationMember(m.Id, m.UserId, accounts.GetValueOrDefault(m.UserId) ?? "An account that no longer exists"))
                .OrderBy(m => m.Account, StringComparer.OrdinalIgnoreCase)],
            [.. apps.Where(a => a.OrganizationId == o.Id)
                .Select(a => new OrganizationApp(a.Id, a.Name, a.ClientId, accounts.GetValueOrDefault(a.OwnerUserId) ?? "An account that no longer exists",
                    o.Memberships.Any(m => m.UserId == a.OwnerUserId)))
                .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)]))];
    }

    /// <summary>Adds an organization called <paramref name="name"/>. It starts enabled, with nobody in it and no trust domains.</summary>
    public async Task<Organization> CreateAsync(ClaimsPrincipal staff, string? name)
    {
        var actor = await DemandStaffAsync(staff);
        name = name?.Trim();
        if (string.IsNullOrEmpty(name))
            throw new OrganizationException("Give the organization a name.");
        if (name.Length > MaxNameLength)
            throw new OrganizationException($"A name can be at most {MaxNameLength} characters.");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var lower = name.ToLowerInvariant();
        if (await db.Organizations.AnyAsync(o => o.Name.ToLower() == lower))
            throw new OrganizationException($"There is already an organization called '{name}'.");

        var organization = new Organization { Name = name };
        db.Organizations.Add(organization);
        await db.SaveChangesAsync();
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationCreated, null, $"{Describe(organization)} added.");
        return organization;
    }

    /// <summary>Enables or disables an organization. A disabled one authorizes nobody.</summary>
    public async Task SetEnabledAsync(ClaimsPrincipal staff, int organizationId, bool enabled)
    {
        var actor = await DemandStaffAsync(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);
        if (organization.Enabled == enabled)
            return;

        organization.Enabled = enabled;
        await db.SaveChangesAsync();
        await Audit(scope).RecordAsync(actor,
            enabled ? PortalAuditActions.OrganizationEnabled : PortalAuditActions.OrganizationDisabled, null,
            $"{Describe(organization)} {(enabled ? "enabled" : "disabled")}.");
    }

    /// <summary>
    /// Lets the organization request from the trust domain with that id. The trust domain must be one the CA
    /// offers now; giving one the organization already holds changes nothing.
    /// </summary>
    public async Task<OrganizationTrustDomain> AuthorizeTrustDomainAsync(ClaimsPrincipal staff, int organizationId, string? trustDomainId)
    {
        var actor = await DemandStaffAsync(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);

        var catalog = await scope.ServiceProvider.GetRequiredService<CatalogService>().GetCatalogAsync();
        if (catalog.IsEmpty)
            throw new OrganizationException("The portal could not read what the CA offers. Try again in a few minutes.");
        var trustDomain = catalog.TrustDomainById(trustDomainId)
            ?? throw new OrganizationException("The CA does not offer that trust domain. Choose one from the list.");

        var held = await db.OrganizationTrustDomains
            .FirstOrDefaultAsync(t => t.OrganizationId == organizationId && t.TrustDomainId == trustDomain.Id);
        if (held is not null)
            return held;

        held = new OrganizationTrustDomain { OrganizationId = organizationId, TrustDomainId = trustDomain.Id, TrustDomainName = trustDomain.Name };
        db.OrganizationTrustDomains.Add(held);
        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            // Someone else gave it the same trust domain a moment ago; an organization holds one once.
            db.Entry(held).State = EntityState.Detached;
            if (await db.OrganizationTrustDomains.FirstOrDefaultAsync(
                    t => t.OrganizationId == organizationId && t.TrustDomainId == trustDomain.Id) is { } theirs)
                return theirs;
            throw;
        }
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationTrustDomainAuthorized, null,
            $"{Describe(organization)} may request from trust domain '{trustDomain.Name}' ({trustDomain.Id}).");
        return held;
    }

    /// <summary>Takes a trust domain from the organization, by the row that gives it.</summary>
    public async Task WithdrawTrustDomainAsync(ClaimsPrincipal staff, int organizationId, int organizationTrustDomainId)
    {
        var actor = await DemandStaffAsync(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);
        var held = await db.OrganizationTrustDomains
            .FirstOrDefaultAsync(t => t.Id == organizationTrustDomainId && t.OrganizationId == organizationId)
            ?? throw new OrganizationException("The organization no longer has that trust domain.");

        db.OrganizationTrustDomains.Remove(held);
        await db.SaveChangesAsync();
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationTrustDomainWithdrawn, null,
            $"{Describe(organization)} may no longer request from trust domain '{held.TrustDomainName}' ({held.TrustDomainId ?? "no id"}).");
    }

    /// <summary>Puts the account registered as <paramref name="email"/> in the organization.</summary>
    public async Task<OrganizationMember> AddMemberAsync(ClaimsPrincipal staff, int organizationId, string? email)
    {
        var actor = await DemandStaffAsync(staff);
        email = email?.Trim();
        if (string.IsNullOrEmpty(email))
            throw new OrganizationException("Enter the email address of the account.");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);
        var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();
        var user = await users.FindByEmailAsync(email) ?? await users.FindByNameAsync(email)
            ?? throw new OrganizationException($"No account is registered as '{email}'. The person registers first; then add them.");
        var account = user.Email ?? user.UserName ?? user.Id;
        if (await db.OrganizationMemberships.AnyAsync(m => m.OrganizationId == organizationId && m.UserId == user.Id))
            throw new OrganizationException($"'{account}' is already in {organization.Name}.");

        var membership = new OrganizationMembership { OrganizationId = organizationId, UserId = user.Id };
        db.OrganizationMemberships.Add(membership);
        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            throw new OrganizationException($"'{account}' is already in {organization.Name}.");
        }
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationMemberAdded, account, $"Added to {Describe(organization)}.");
        return new OrganizationMember(membership.Id, user.Id, account);
    }

    /// <summary>Takes a person out of the organization, by their membership.</summary>
    public async Task RemoveMemberAsync(ClaimsPrincipal staff, int organizationId, int membershipId)
    {
        var actor = await DemandStaffAsync(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);
        var membership = await db.OrganizationMemberships
            .FirstOrDefaultAsync(m => m.Id == membershipId && m.OrganizationId == organizationId)
            ?? throw new OrganizationException("That person is no longer in the organization.");
        var account = await db.Users.Where(u => u.Id == membership.UserId).Select(u => u.Email ?? u.UserName).FirstOrDefaultAsync();

        db.OrganizationMemberships.Remove(membership);
        await db.SaveChangesAsync();
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationMemberRemoved, account ?? membership.UserId,
            $"Removed from {Describe(organization)}.");
    }

    /// <summary>
    /// Records that the organization controls a DNS domain. Staff confirm the control themselves; the portal does
    /// not look the domain up. Its ACME credentials then order only names in its domains.
    /// </summary>
    public async Task<OrganizationDomain> AddDomainAsync(ClaimsPrincipal staff, int organizationId, string? domain)
    {
        var actor = await DemandStaffAsync(staff);
        if (!DnsDomain.TryNormalize(domain, out var name, out var problem))
            throw new OrganizationException(problem);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);
        if (await db.OrganizationDomains.AnyAsync(d => d.OrganizationId == organizationId && d.Domain == name))
            throw new OrganizationException($"{organization.Name} already has '{name}'.");

        var added = new OrganizationDomain { OrganizationId = organizationId, Domain = name, AddedBy = actor };
        db.OrganizationDomains.Add(added);
        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            throw new OrganizationException($"{organization.Name} already has '{name}'.");
        }
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationDomainAdded, null,
            $"{Describe(organization)} controls the domain '{name}'.");
        return added;
    }

    /// <summary>Takes a domain from the organization, by the row that holds it.</summary>
    public async Task<OrganizationDomain> RemoveDomainAsync(ClaimsPrincipal staff, int organizationId, int organizationDomainId)
    {
        var actor = await DemandStaffAsync(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var organization = await FindAsync(db, organizationId);
        var held = await db.OrganizationDomains
            .FirstOrDefaultAsync(d => d.Id == organizationDomainId && d.OrganizationId == organizationId)
            ?? throw new OrganizationException("The organization no longer has that domain.");

        db.OrganizationDomains.Remove(held);
        await db.SaveChangesAsync();
        await Audit(scope).RecordAsync(actor, PortalAuditActions.OrganizationDomainRemoved, null,
            $"{Describe(organization)} no longer has the domain '{held.Domain}'.");
        return held;
    }

    private static async Task<Organization> FindAsync(PortalDbContext db, int organizationId) =>
        await db.Organizations.FirstOrDefaultAsync(o => o.Id == organizationId)
        ?? throw new OrganizationException("That organization no longer exists.");

    private static PortalAuditTrail Audit(AsyncServiceScope scope) => scope.ServiceProvider.GetRequiredService<PortalAuditTrail>();

    /// <summary>The organization as the audit trail names it: what it is called now, and the id that says which it is.</summary>
    private static string Describe(Organization organization) => $"{organization.Name} (organization {organization.Id})";

    private const string OnlyStaff = "Only portal staff manage organizations.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandStaffAsync(ClaimsPrincipal actor) => (await authority.DemandStaffAsync(actor, OnlyStaff)).Name;

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandStaff(ClaimsPrincipal actor) => StaffAuthority.DemandStaffSession(actor, OnlyStaff);
}
