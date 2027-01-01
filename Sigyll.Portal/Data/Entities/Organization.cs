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
/// An organization a requester can act on behalf of. Org vetting (domain control + business
/// validation) is what authorizes members to request under specific trust domains; the policy
/// engine uses membership to decide auto-issue vs. RA approval.
/// </summary>
public class Organization
{
    public int Id { get; set; }

    /// <summary>
    /// What the CA knows this organization by: <c>org_</c> and 32 hex digits. Set when the row is made, never changed
    /// and never given to another. The CA keeps it with every certificate it issues for the organization.
    /// </summary>
    public string PublicId { get; set; } = $"org_{Guid.NewGuid():N}";

    public string Name { get; set; } = string.Empty;

    /// <summary>The DNS domains staff have confirmed this org controls.</summary>
    public ICollection<OrganizationDomain> Domains { get; set; } = new List<OrganizationDomain>();

    /// <summary>The trust domains this org is authorized to request under.</summary>
    public ICollection<OrganizationTrustDomain> TrustDomains { get; set; } = new List<OrganizationTrustDomain>();

    public bool Enabled { get; set; } = true;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public ICollection<OrganizationMembership> Memberships { get; set; } = new List<OrganizationMembership>();

    /// <summary>Exchange purposes this org's certificates may carry in their SANs.</summary>
    public ICollection<OrganizationExchangePurpose> ExchangePurposes { get; set; } = new List<OrganizationExchangePurpose>();
}
