#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Contracts;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// What a grant's trust domain, profile or recipe is called, for a page to show. A grant goes by ids; the name is
/// read from the CA's catalog as it is now, and only when the catalog does not have the id is it the name kept
/// with the grant when it was made.
/// </summary>
public static class GrantNames
{
    public static (string TrustDomain, string Profile) NameOf(this CatalogResponse catalog, ApiClientGrant grant) =>
        (catalog.AnyTrustDomainById(grant.TrustDomainId)?.Name ?? grant.TrustDomainName,
         catalog.ProfileById(grant.ProfileId)?.Name ?? grant.ProfileName);

    public static (string TrustDomain, string Recipe) NameOf(this CatalogResponse catalog, ApiClientRecipeGrant grant) =>
        (catalog.AnyTrustDomainById(grant.TrustDomainId)?.Name ?? grant.TrustDomainName,
         catalog.RecipeById(grant.RecipeId)?.Name ?? grant.RecipeName);

    /// <summary>What groups a client's grants by trust domain: its id, or for a grant without one the name kept with it.</summary>
    public static string TrustDomainKey(ApiClientGrant grant) => grant.TrustDomainId ?? "name:" + grant.TrustDomainName;

    /// <inheritdoc cref="TrustDomainKey(ApiClientGrant)"/>
    public static string TrustDomainKey(ApiClientRecipeGrant grant) => grant.TrustDomainId ?? "name:" + grant.TrustDomainName;
}
