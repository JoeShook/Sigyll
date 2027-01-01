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
/// A DNS domain staff have confirmed an organization controls. An ACME credential that acts for the organization
/// orders only names that are one of its domains or fall under one.
/// </summary>
public class OrganizationDomain
{
    public int Id { get; set; }

    public int OrganizationId { get; set; }
    public Organization Organization { get; set; } = null!;

    /// <summary>The domain as DNS carries it: lower case, no wildcard, no dot at either end (<c>example.org</c>).</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>The RA or portal admin who recorded it. Null on a domain carried over from the list kept before.</summary>
    public string? AddedBy { get; set; }

    public DateTime AddedAt { get; set; } = DateTime.UtcNow;
}
