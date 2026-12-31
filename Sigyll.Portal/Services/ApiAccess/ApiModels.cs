#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

// The answers of the certificate API (/api/v1), as an app reads them. The OpenAPI document is made from these
// types and their comments, so a field added here is a field in the document.

/// <summary>The limits that hold for the app now. Each is a number, or null for no limit.</summary>
public sealed record ApiLimits
{
    /// <summary>Requests for certificates the app may make in any hour. A certificate asked for on its own counts as one, and so do a run of a recipe and a renewal.</summary>
    public int? CertificatesPerHour { get; init; }

    /// <summary>The same in any 24 hours.</summary>
    public int? CertificatesPerDay { get; init; }

    /// <summary>Calls of any kind the app may make in a minute.</summary>
    public int? RequestsPerMinute { get; init; }
}

/// <summary>One trust domain and certificate profile the app may ask for certificates from.</summary>
public sealed record ApiProfile
{
    /// <summary>The trust domain's id (<c>td_...</c>). With <c>profileId</c>, the pair to send in an order. It never changes; keep it, not the name.</summary>
    public required string TrustDomainId { get; init; }

    /// <summary>What the trust domain is called now. For people to read: it can be renamed.</summary>
    public required string TrustDomain { get; init; }

    /// <summary>The certificate profile's id (<c>prof_...</c>). It never changes; keep it, not the name.</summary>
    public required string ProfileId { get; init; }

    /// <summary>What the certificate profile is called now. For people to read: it can be renamed.</summary>
    public required string Profile { get; init; }

    /// <summary>The profile's description at the CA.</summary>
    public string? Description { get; init; }

    /// <summary><c>EndEntityClient</c> or <c>EndEntityServer</c>.</summary>
    public string? CertificateType { get; init; }

    /// <summary>
    /// The types of name the profile lists, lowercase: <c>uri</c>, <c>dns</c>, <c>email</c>, <c>ip</c>, <c>npi</c>. An
    /// order must carry at least one name of each, and a name of a type not listed is refused with
    /// <c>name-type-not-allowed</c>; in a trust domain that follows TEFCA an <c>npi</c> is taken without being listed.
    /// Empty when the profile takes any type.
    /// </summary>
    public required IReadOnlyList<string> SanTypes { get; init; }

    /// <summary>The longest <c>validityDays</c> an order may ask for, and what an order gets when it asks for none.</summary>
    public int MaxValidityDays { get; init; }

    /// <summary>Whether this trust domain lets the CA make the key and return a P12. When false, send a CSR.</summary>
    public bool ServerMadeKey { get; init; }

    /// <summary>Whether a P12 made here holds the root certificate as well as the issuing CAs.</summary>
    public bool P12IncludesRoot { get; init; }

    /// <summary>The keys the CA will make from this profile. Empty when <c>serverMadeKey</c> is false.</summary>
    public required IReadOnlyList<string> KeyAlgorithms { get; init; }

    /// <summary>Every key the profile allows, which is what a CSR may carry; the default first. Null when the CA is too old to say.</summary>
    public IReadOnlyList<string>? AllowedKeys { get; init; }

    /// <summary>The profile's default key. Null when the CA is too old to say.</summary>
    public string? DefaultKey { get; init; }

    /// <summary>The certificate policy OIDs the CA writes into every certificate from this profile. Empty when the profile names none.</summary>
    public required IReadOnlyList<string> PolicyOids { get; init; }

    /// <summary>The app's name rule, the same in every entry: every name it asks for must be a URI starting with one of these. Empty when it has no such rule.</summary>
    public required IReadOnlyList<string> UriPrefixes { get; init; }
}

/// <summary>The answer to <c>GET /api/v1/profiles</c>.</summary>
/// <param name="Profiles">Every trust domain and certificate profile the app has been granted. Empty when it has none.</param>
/// <param name="Limits">The limits that hold for the app now.</param>
public sealed record ApiProfilesAnswer(IReadOnlyList<ApiProfile> Profiles, ApiLimits? Limits);

/// <summary>Which run of a recipe a certificate belongs to, and what it was made from.</summary>
public sealed record ApiCertificateRecipe
{
    /// <summary>The run's number. A renewed certificate keeps the run of the one it replaces.</summary>
    public required string RunId { get; init; }

    /// <summary>
    /// The id of the recipe's entry it was made from (<c>rce_...</c>), as <c>GET /api/v1/recipes</c> gives it.
    /// Null for a certificate made before entries had ids.
    /// </summary>
    public string? EntryId { get; init; }

    /// <summary>What the entry was labelled when the certificate was made.</summary>
    public string? Label { get; init; }

    /// <summary>The code of the fault it was made with; null for one that is expected to work.</summary>
    public string? Fault { get; init; }

    /// <summary>The version of the recipe it was made from. Null for one made before recipes had versions.</summary>
    public int? Version { get; init; }

    /// <summary>The fingerprint of its entry when it was made. Compare with the entry's fingerprint in <c>GET /api/v1/recipes</c>: where they differ, a certificate made now would not be like this one.</summary>
    public string? Fingerprint { get; init; }
}

/// <summary>One of the app's certificates, as a list gives it.</summary>
public record ApiCertificateSummary
{
    /// <summary>The portal's number for the record. Address a certificate by <c>serialNumber</c>.</summary>
    public required string Id { get; init; }

    /// <summary>Uppercase hex. The certificate's address: <c>/api/v1/certificates/{serialNumber}</c>.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>The certificate's SHA-1 thumbprint, hex.</summary>
    public string? Thumbprint { get; init; }

    /// <summary>The id of the trust domain it was issued in. Null only for a certificate from before ids whose trust domain the CA no longer has.</summary>
    public string? TrustDomainId { get; init; }

    /// <summary>What that trust domain was called when the certificate was asked for.</summary>
    public required string TrustDomain { get; init; }

    /// <summary>The id of the certificate profile it was issued from. Null as <c>trustDomainId</c> is.</summary>
    public string? ProfileId { get; init; }

    /// <summary>What that profile was called when the certificate was asked for.</summary>
    public required string Profile { get; init; }

    /// <summary>The distinguished name in the certificate.</summary>
    public string? Subject { get; init; }

    /// <summary>The names in the certificate, in order.</summary>
    public required IReadOnlyList<CertificateOrderSan> SubjectAltNames { get; init; }

    /// <summary>For example <c>ECDSA-P256</c>.</summary>
    public string? KeyAlgorithm { get; init; }

    /// <summary>True when the CA made the key and returned a P12; false when the app sent a CSR.</summary>
    public bool ServerMadeKey { get; init; }

    /// <summary>The start of the certificate's validity.</summary>
    public DateTime? NotBefore { get; init; }

    /// <summary>The end of the certificate's validity.</summary>
    public DateTime? NotAfter { get; init; }

    /// <summary><c>issued</c> or <c>revoked</c>.</summary>
    public required string Status { get; init; }

    /// <summary>Who the app said it was asking for.</summary>
    public string? Requester { get; init; }

    /// <summary>When the app asked.</summary>
    public DateTime? CreatedAt { get; init; }

    /// <summary>When it was revoked; null while it is not.</summary>
    public DateTime? RevokedAt { get; init; }

    /// <summary>Set when revoked: <c>unspecified</c>, <c>keyCompromise</c>, <c>affiliationChanged</c>, <c>superseded</c>, <c>cessationOfOperation</c> or <c>privilegeWithdrawn</c>.</summary>
    public string? RevocationReason { get; init; }

    /// <summary>False only for a recipe's <c>untrusted</c> certificate: there is no CA that could revoke it.</summary>
    public bool Revocable { get; init; }

    /// <summary>The serial number of the certificate this one renewed; null when it renewed none.</summary>
    public string? Replaces { get; init; }

    /// <summary>Set for a certificate a recipe made; null for one asked for on its own.</summary>
    public ApiCertificateRecipe? Recipe { get; init; }
}

/// <summary>One of the app's certificates in full.</summary>
public sealed record ApiCertificateDetail : ApiCertificateSummary
{
    /// <summary>The certificate, PEM.</summary>
    public string? Certificate { get; init; }

    /// <summary>Its issuing CAs, PEM, the issuer first.</summary>
    public string? Chain { get; init; }

    /// <summary>The certificate with its key as a base64 PKCS #12 file. Only in the answer that issues a certificate whose key the CA made: it is not kept, so it is null everywhere else.</summary>
    public string? Pkcs12 { get; init; }

    /// <summary>Whether that P12 holds the root certificate as well as the issuing CAs. Null without a P12.</summary>
    public bool? Pkcs12IncludesRoot { get; init; }

    /// <summary>Only in the answer to a renewal of a recipe's certificate: the certificate as a run's manifest gives it.</summary>
    public RecipeManifestCertificate? RecipeEntry { get; init; }

    /// <summary>Only in the answer to a renewal: what went wrong after the certificate was issued, for example that the one it replaces was not revoked.</summary>
    public string? Warning { get; init; }
}

/// <summary>The answer to <c>GET /api/v1/certificates</c>: one page, newest first.</summary>
public sealed record ApiCertificatePage
{
    /// <summary>The page, newest first.</summary>
    public required IReadOnlyList<ApiCertificateSummary> Certificates { get; init; }

    /// <summary>Pass back as <c>before</c> for the next page. Null on the last page.</summary>
    public string? NextCursor { get; init; }
}

/// <summary>One certificate of a recipe, as <c>GET /api/v1/recipes</c> describes it before a run.</summary>
public sealed record ApiRecipeCertificate : RecipeCertificateView
{
    /// <summary>Its P12 in the zip a run answers with.</summary>
    public required string FileName { get; init; }
}

/// <summary>The names a run of a recipe takes.</summary>
public sealed record ApiRecipeNamesInput
{
    /// <summary>The fewest names a run takes.</summary>
    public int Min { get; init; }

    /// <summary>The most names a run takes.</summary>
    public int Max { get; init; }

    /// <summary>The types of name a run may include.</summary>
    public required IReadOnlyList<string> Types { get; init; }

    /// <summary>The types a run must include at least one name of.</summary>
    public required IReadOnlyList<string> RequiredTypes { get; init; }
}

/// <summary>Whether a run takes a field, and how long it may be.</summary>
public sealed record ApiRecipeFieldInput
{
    /// <summary>Whether a run must send it.</summary>
    public bool Required { get; init; }

    /// <summary>The most characters it may have; null for a field that is not text.</summary>
    public int? MaxLength { get; init; }
}

/// <summary>What a run of a recipe takes.</summary>
public sealed record ApiRecipeInputs
{
    /// <summary>The names a run takes.</summary>
    public required ApiRecipeNamesInput SubjectAltNames { get; init; }

    /// <summary>The password for the P12s.</summary>
    public required ApiRecipeFieldInput P12Password { get; init; }

    /// <summary>Who the app is asking for.</summary>
    public required ApiRecipeFieldInput Requester { get; init; }

    /// <summary>The subject for every certificate.</summary>
    public required ApiRecipeFieldInput Subject { get; init; }
}

/// <summary>A recipe the app may run in a trust domain: what a run takes and every certificate it makes.</summary>
public sealed record ApiRecipe
{
    /// <summary>The trust domain's id (<c>td_...</c>). With <c>recipeId</c>, the pair to send in a run. It never changes; keep it, not the name.</summary>
    public required string TrustDomainId { get; init; }

    /// <summary>What the trust domain is called now. For people to read: it can be renamed.</summary>
    public required string TrustDomain { get; init; }

    /// <summary>The recipe's id (<c>rcp_...</c>). It never changes; keep it, not the name.</summary>
    public required string RecipeId { get; init; }

    /// <summary>What the recipe is called now. For people to read: it can be renamed.</summary>
    public required string Recipe { get; init; }

    /// <summary>What the recipe is for, in the words of whoever wrote it.</summary>
    public string? Description { get; init; }

    /// <summary>Goes up by one each time the recipe is changed, from 1. A run's manifest says which version made it. Null when the CA is too old to say.</summary>
    public int? Version { get; init; }

    /// <summary>When the recipe was last changed. Null when the CA is too old to say.</summary>
    public DateTime? ChangedAt { get; init; }

    /// <summary>The SHA-1 thumbprint of the CA that signs in this trust domain. Another CA taking over changes every certificate without changing the recipe. Null when none is chosen or the CA is too old to say.</summary>
    public string? Issuer { get; init; }

    /// <summary>Whether each P12 holds the root certificate as well as the issuing CAs.</summary>
    public bool P12IncludesRoot { get; init; }

    /// <summary>The app's name rule; empty when it has none.</summary>
    public required IReadOnlyList<string> UriPrefixes { get; init; }

    /// <summary>What a run takes.</summary>
    public required ApiRecipeInputs Inputs { get; init; }

    /// <summary>The certificates a run makes, in the recipe's order.</summary>
    public required IReadOnlyList<ApiRecipeCertificate> Certificates { get; init; }
}

/// <summary>The answer to <c>GET /api/v1/recipes</c>.</summary>
/// <param name="Recipes">Every recipe the app has been granted, in each trust domain. Empty when it has none.</param>
/// <param name="Limits">The limits that hold for the app now.</param>
public sealed record ApiRecipesAnswer(IReadOnlyList<ApiRecipe> Recipes, ApiLimits? Limits);
