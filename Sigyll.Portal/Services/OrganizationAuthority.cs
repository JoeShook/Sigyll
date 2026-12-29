#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>
/// Whether an organization may request from a trust domain. The request pages and the ACME server both ask here,
/// and both ask by the trust domain's id.
/// </summary>
public static class OrganizationAuthority
{
    /// <summary>
    /// Whether any of <paramref name="organizations"/> is enabled and authorized to request from the trust domain
    /// with that id.
    /// </summary>
    public static Task<bool> AnyAuthorizedForAsync(
        this IQueryable<Organization> organizations, string trustDomainId, CancellationToken ct = default) =>
        organizations.AnyAsync(o => o.Enabled && o.TrustDomains.Any(t => t.TrustDomainId == trustDomainId), ct);
}
