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
/// Sent by the portal to the CA core (<c>POST /api/ra/run-recipe-for-client</c>) when an approved API client runs
/// a recipe. The CA makes every certificate the recipe lists, each with a new key, and returns each as a P12 under
/// the client's password. The portal has already checked that the client may run this recipe in this trust
/// domain; the CA checks that the trust domain offers the recipe and makes keys for API clients.
/// </summary>
public class RecipeRunApiRequest
{
    /// <summary>The trust domain's id from the catalog (<c>td_...</c>).</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>The recipe's id from the catalog (<c>rcp_...</c>).</summary>
    public string? RecipeId { get; set; }

    /// <summary>
    /// The API client's client id. Required: the CA keeps it with each certificate, and revokes a certificate only
    /// for that client.
    /// </summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>The API client as the CA's audit trail names it.</summary>
    public string ClientRef { get; set; } = string.Empty;

    /// <summary>Who the client says asked (free text from the client), for the audit trail.</summary>
    public string? RequesterRef { get; set; }

    /// <summary>
    /// The exchange purpose codes the client is authorized for; an empty list for none. Required: the CA refuses
    /// a run that leaves it out, and refuses a URI name that carries any other code.
    /// </summary>
    public List<string>? AuthorizedExchangePurposes { get; set; }

    /// <summary>
    /// The portal's permanent id (<c>org_...</c>) of the organization the client acts for, which the CA keeps with
    /// every certificate it makes; null when it acts for none. Required with any <see cref="AuthorizedExchangePurposes"/>:
    /// withdrawing one of them revokes only certificates of the organization it was authorized for.
    /// </summary>
    public string? OrganizationId { get; set; }

    /// <summary>Who stands behind the run, for the CA to keep and show with each certificate. Null from a portal
    /// that does not say; the certificates are then kept without a person.</summary>
    public OrderOrigin? Origin { get; set; }

    /// <summary>The password for every returned P12. Always the client's own; the CA never makes one up or keeps it.</summary>
    public string? P12Password { get; set; }

    /// <summary>The subject to give each certificate. Null: CN = the certificate's first SAN.</summary>
    public ClientSubject? Subject { get; set; }

    /// <summary>
    /// The Subject Alternative Names. Each certificate gets those of the types its profile names, in this order;
    /// a profile that names no type gets them all.
    /// </summary>
    public List<ApiSanEntry> RequestedSans { get; set; } = [];

    /// <summary>
    /// When set, only the entry of this id (<c>rce_...</c>) is made: one certificate of a set is renewed, from
    /// the entry as it is now. <see cref="RequestedSans"/> are then the names of the certificate being replaced
    /// and are used as they are, so a certificate that is wrong on purpose keeps the names it had.
    /// </summary>
    public string? OnlyEntryId { get; set; }

    /// <summary>
    /// When set, only the entries of these ids are made, in the recipe's order: a set gains the certificates
    /// that were added to the recipe after it was made. <see cref="RequestedSans"/> are the names the set was
    /// made with, and each certificate's own names come from them as in a full run. Not with <see cref="OnlyEntryId"/>.
    /// </summary>
    public List<string>? EntryIds { get; set; }

    /// <summary>
    /// How a portal older than entry ids asks for one certificate to be renewed. The CA refuses it: it would
    /// otherwise not see the field and make the whole recipe.
    /// </summary>
    public string? OnlyLabel { get; set; }
}

/// <summary>The codes of recipe faults that the portal treats in a way of its own. The CA holds the full list.</summary>
public static class RecipeFaultCodes
{
    /// <summary>
    /// The certificate is signed by a CA made for it and thrown away. The CA keeps no record of it as one of its
    /// own, so it cannot be revoked.
    /// </summary>
    public const string Untrusted = "untrusted";
}

/// <summary>Result of <see cref="RecipeRunApiRequest"/>.</summary>
public class RecipeRunApiResult
{
    /// <summary>
    /// True when the recipe was run. Each of <see cref="Entries"/> then says what came of its certificate: a run
    /// can succeed with an entry that failed. False when nothing was attempted; <see cref="Error"/> says why.
    /// </summary>
    public bool Success { get; set; }

    public string? Error { get; set; }

    /// <summary>True when the failure is a refusal by policy (the trust domain does not offer the recipe, or makes no keys for API clients).</summary>
    public bool Refused { get; set; }

    /// <summary>With <see cref="Refused"/>: it is the names the client may not have, for the exchange purpose one carries.</summary>
    public bool NamesRefused { get; set; }

    /// <summary>The version of the recipe that was run; null from a CA too old to say.</summary>
    public int? RecipeVersion { get; set; }

    /// <summary>One for every entry that was asked for (all of the recipe's, unless the request named some), in the recipe's order.</summary>
    public List<RecipeRunEntryResult> Entries { get; set; } = [];

    public static RecipeRunApiResult Failure(string error, bool refused = false) =>
        new() { Success = false, Error = error, Refused = refused };
}

/// <summary>What came of one entry of a recipe.</summary>
public class RecipeRunEntryResult
{
    /// <summary>The entry's id (<see cref="CatalogRecipeEntry.Id"/>): what the portal keeps with the certificate. Null from a CA that predates entry ids.</summary>
    public string? EntryId { get; set; }

    public string Label { get; set; } = string.Empty;
    public string? Description { get; set; }

    /// <summary>The id of the profile the certificate was issued under: what the portal keeps with it.</summary>
    public string? ProfileId { get; set; }

    /// <summary>What that profile is called now; for people to read.</summary>
    public string ProfileName { get; set; } = string.Empty;

    /// <summary>The fault the entry asked for, by name; null for none.</summary>
    public string? Fault { get; set; }

    /// <summary>The entry's fingerprint when it was made (<see cref="CatalogRecipeEntry.Fingerprint"/>); null from a CA too old to say.</summary>
    public string? Fingerprint { get; set; }

    /// <summary>The Subject Alternative Names asked of the CA for this certificate, after the profile's types and the fault were applied.</summary>
    public List<ApiSanEntry> SubjectAltNames { get; set; } = [];

    /// <summary>The certificate and its P12, or why it was not issued.</summary>
    public ClientIssuanceApiResult Certificate { get; set; } = new();

    /// <summary>Set when the entry's fault had the certificate revoked straight after it was issued.</summary>
    public DateTime? RevokedAt { get; set; }

    /// <summary>The RFC 5280 reason code it was revoked with.</summary>
    public int? RevocationReason { get; set; }

    /// <summary>
    /// A problem with the entry that did not stop its certificate being issued: the revocation its fault asks for
    /// did not happen, or the new CRL was not published.
    /// </summary>
    public string? Warning { get; set; }
}

/// <summary>
/// The names a recipe's certificates get. A certificate that is expected to work carries the names the client
/// sent. One that is wrong on purpose carries those names with its entry's label added, so the name itself says
/// which certificate it is and nobody mistakes it for a good one. A URI gains a path segment and a DNS name
/// a first label, so the name stays inside whatever the client is allowed to ask for. The CA makes the names and
/// the portal describes them from this one place.
/// <para>
/// In a URI the label goes at the end of the path: before a query or fragment, and before a last path segment
/// that is an exchange purpose code. An exchange purpose the name carries is then still read from it, so a
/// certificate that is wrong on purpose is held to the same exchange purpose rules as a good one.
/// </para>
/// </summary>
public static class RecipeEntryNames
{
    /// <summary>The name a faulted entry labelled <paramref name="label"/> gets in place of <paramref name="value"/>.</summary>
    public static string Faulted(string type, string value, string label) => type.Trim().ToLowerInvariant() switch
    {
        "uri" => FaultedUri(value, label),
        "dns" => label + "." + value.TrimStart('*', '.'),
        "email" when value.IndexOf('@') is > 0 and var at => value[..at] + "+" + label + value[at..],
        _ => value,
    };

    private static string FaultedUri(string value, string label)
    {
        // Split by hand, as ExchangePurposeSan reads a name: nothing is decoded or normalized.
        var cut = value.IndexOfAny(['?', '#']);
        var path = cut >= 0 ? value[..cut] : value;
        var rest = cut >= 0 ? value[cut..] : "";

        var slash = path.LastIndexOf('/');
        // A '/' of the "//" before the authority starts no path segment.
        if (slash > 0 && path[slash - 1] != '/' && ExchangePurposeSan.IsCode(path[(slash + 1)..]))
            return path[..slash].TrimEnd('/') + "/" + label + path[slash..] + rest;
        return path.TrimEnd('/') + "/" + label + rest;
    }

    /// <summary>
    /// How a faulted entry's name is made from the one sent, by type, for showing before a run:
    /// <c>{name}</c> stands for the name sent. Types not listed are used as sent. For a URI, <c>{name}</c> is its
    /// path: a query, a fragment, or a last path segment that is an exchange purpose code stays after the label.
    /// </summary>
    public static IReadOnlyDictionary<string, string> FaultedPatterns(string label) => new Dictionary<string, string>
    {
        ["uri"] = "{name}/" + label,
        ["dns"] = label + ".{name}",
        ["email"] = "{local}+" + label + "@{domain}",
    };
}
