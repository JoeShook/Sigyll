#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services.Issuance;

/// <summary>
/// The organization of the portal an order is for, which the CA keeps with the certificate
/// (<see cref="IssuedCertificate.RaOrganizationId"/>) by the portal's permanent id for it.
/// </summary>
public static class RaOrganization
{
    /// <summary>The id as it is kept: null when the order is for no organization.</summary>
    public static string? Of(string? organizationId) => string.IsNullOrWhiteSpace(organizationId) ? null : organizationId.Trim();

    /// <summary>
    /// Why an order cannot be taken as it is, or null. An exchange purpose is authorized for an organization, and
    /// withdrawing it revokes that organization's certificates, so an order that has any must say whose they are.
    /// </summary>
    public static string? Problem(string? organizationId, IReadOnlyCollection<string> authorizedExchangePurposes) => Of(organizationId) switch
    {
        { Length: > PublicIds.MaxLength } => $"The organization's id (organizationId) is longer than {PublicIds.MaxLength} characters.",
        null when authorizedExchangePurposes.Count > 0 =>
            "The order names exchange purposes and does not say which organization they are authorized for (organizationId).",
        _ => null,
    };
}
