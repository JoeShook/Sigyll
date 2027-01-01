#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Data.Entities;

/// <summary>What a <see cref="RaParty"/> is in the portal.</summary>
public enum RaPartyKind
{
    /// <summary>An organization, by its permanent id (<c>org_...</c>).</summary>
    Organization = 1,

    /// <summary>An API client (an app), by its client id.</summary>
    ApiClient = 2,

    /// <summary>A person with an account in the portal, by the account's id.</summary>
    Person = 3,
}

/// <summary>
/// An organization, an app or a person of the portal, as the portal last named it. A certificate refers to each by
/// its id (<see cref="IssuedCertificate.RaOrganizationId"/>, <see cref="IssuedCertificate.ApiClientId"/>,
/// <see cref="IssuedCertificate.RaRequesterId"/>); this row is where the CA finds what to call it. The portal sends
/// the name with every order and in its list of all of them, so a rename there arrives here. No certificate needs
/// a row to exist: one without is shown by its id.
/// </summary>
public class RaParty
{
    public int Id { get; set; }

    public RaPartyKind Kind { get; set; }

    /// <summary>The portal's id for it; unique within its <see cref="Kind"/>.</summary>
    public string PartyId { get; set; } = string.Empty;

    /// <summary>What the portal calls it: the organization's or the app's name, a person's sign-in name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>For an app: the <see cref="PartyId"/> of the person who owns it. Null for the other kinds.</summary>
    public string? OwnerPartyId { get; set; }

    /// <summary>When the portal last named it (UTC).</summary>
    public DateTime UpdatedAt { get; set; }
}
