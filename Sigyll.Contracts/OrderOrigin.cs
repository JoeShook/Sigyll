#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Contracts;

/// <summary>
/// Who stands behind an order, as the portal knows them. The CA keeps the person's id with the certificate beside
/// the organization's and the app's, which the order carries itself, and keeps each name once, under its id, to show
/// with every certificate of theirs. The ids are the references; a name is only what to call one now.
/// </summary>
public class OrderOrigin
{
    /// <summary>The id of the portal account answerable for the order: the person who made the request, or the
    /// owner of the app that ordered. Null when there is none (an ACME account bound to no person).</summary>
    public string? RequesterId { get; set; }

    /// <summary>That account's sign-in name.</summary>
    public string? RequesterName { get; set; }

    /// <summary>What the organization the order names is called.</summary>
    public string? OrganizationName { get; set; }

    /// <summary>What the app the order names is called.</summary>
    public string? ClientName { get; set; }
}

/// <summary>
/// Every organization, app and person of the portal that a certificate may name, with what each is called now. The
/// portal sends it when it starts and from time to time after, so a rename reaches certificates issued before it.
/// </summary>
public class RaPartiesApiRequest
{
    public List<RaPartyName> Organizations { get; set; } = [];
    public List<RaPartyName> Clients { get; set; } = [];
    public List<RaPartyName> People { get; set; } = [];
}

/// <summary>One organization, app or person: its id in the portal and its name.</summary>
public class RaPartyName
{
    /// <summary><c>org_...</c> for an organization, the client id for an app, the account id for a person.</summary>
    public string Id { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    /// <summary>For an app: the account id of its owner.</summary>
    public string? OwnerId { get; set; }
}

/// <summary>What the CA did with a <see cref="RaPartiesApiRequest"/>.</summary>
public class RaPartiesApiResult
{
    /// <summary>How many names were new to the CA or had changed.</summary>
    public int Changed { get; set; }
}
