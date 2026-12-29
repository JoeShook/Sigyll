#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Portal.Data.Entities;

/// <summary>
/// A trust domain an organization is authorized to request certificates from. The row goes by the trust domain's
/// id, so it holds whatever the trust domain is called later.
/// </summary>
public class OrganizationTrustDomain
{
    public int Id { get; set; }

    public int OrganizationId { get; set; }
    public Organization Organization { get; set; } = null!;

    /// <summary>The trust domain, by the id the CA gives it (<c>td_...</c>). Null only on a row carried over from
    /// the old list of names whose name the CA no longer has; such a row authorizes nothing.</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>What the trust domain was called when the row was written. For people to read; nothing is looked up by it.</summary>
    public string TrustDomainName { get; set; } = string.Empty;

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
