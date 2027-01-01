#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// What an app's organization must be for the app to be given a certificate. The organization is chosen when the
/// app is registered and never changes, so the rule is asked again on every order, renewal and recipe run: what
/// was true at registration can have stopped being true.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>The organization is enabled.</item>
/// <item>The account that owns the app is still a member of it.</item>
/// <item>In a trust domain that follows TEFCA the app has an organization, and staff have authorized that
/// organization for the trust domain.</item>
/// </list>
/// An app registered for no organization is held to none of this outside a trust domain that follows TEFCA.
/// </remarks>
public static class ApiClientOrganizationRule
{
    public const string Required = "organization-required";
    public const string Disabled = "organization-disabled";
    public const string OwnerNotMember = "owner-not-member";
    public const string NotAuthorized = "organization-not-authorized";

    /// <summary>
    /// Refuses with a problem that says which part of the rule does not hold. <paramref name="trustDomain"/> is the
    /// one the certificate is asked for in, as the CA describes it now; null when the CA no longer describes it.
    /// </summary>
    public static async Task DemandAsync(PortalDbContext db, ApiClient client, CatalogTrustDomain? trustDomain, CancellationToken ct = default)
    {
        var followsTefca = trustDomain?.TefcaSettings() is not null;
        if (client.OrganizationId is not { } organizationId)
        {
            if (followsTefca)
                throw new ApiProblemException(403, Required, "The client acts for no organization.",
                    $"Trust domain '{trustDomain!.Name}' follows TEFCA, and there a certificate is issued only to an app that acts for an organization. " +
                    "An app's organization is chosen when it is registered and cannot be added afterwards: register a new app for the organization. Nothing was issued.");
            return;
        }

        var organization = await db.Organizations.AsNoTracking()
            .Where(o => o.Id == organizationId)
            .Select(o => new
            {
                o.Name,
                o.Enabled,
                OwnerIsMember = o.Memberships.Any(m => m.UserId == client.OwnerUserId),
                HoldsTrustDomain = trustDomain != null && o.TrustDomains.Any(t => t.TrustDomainId == trustDomain.Id),
            })
            .SingleAsync(ct);
        if (!organization.Enabled)
            throw new ApiProblemException(403, Disabled, "The client's organization is disabled.",
                $"The client acts for organization '{organization.Name}', which the portal's staff have disabled. Nothing was issued.");
        if (!organization.OwnerIsMember)
            throw new ApiProblemException(403, OwnerNotMember, "The client's owner is no longer a member of its organization.",
                $"The client acts for organization '{organization.Name}', and the account that registered it is not one of that organization's members. " +
                "The portal's staff add members to an organization. Nothing was issued.");
        if (followsTefca && !organization.HoldsTrustDomain)
            throw new ApiProblemException(403, NotAuthorized, "The client's organization is not authorized for this trust domain.",
                $"Trust domain '{trustDomain!.Name}' follows TEFCA, and the portal's staff have not authorized organization '{organization.Name}' for it. Nothing was issued.");
    }
}
