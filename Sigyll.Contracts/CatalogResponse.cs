#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Contracts;

/// <summary>
/// Sanitized catalog the CA core publishes to the RA portal (<c>GET /api/ra/catalog</c>) so the
/// portal can offer trust domains and profiles without holding any CA state. Contains no secrets,
/// key material, or internal storage hints — only what the request wizard and policy engine need.
/// </summary>
public class CatalogResponse
{
    public List<CatalogTrustDomain> TrustDomains { get; set; } = [];
    public List<CatalogProfile> Profiles { get; set; } = [];

    /// <summary>The recipes at least one enabled trust domain offers. Empty from a CA that predates recipes.</summary>
    public List<CatalogRecipe> Recipes { get; set; } = [];

    /// <summary>True when the catalog names nothing: the CA offers nothing, or could not be read.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsEmpty => TrustDomains.Count == 0 && Profiles.Count == 0;

    /// <summary>The enabled trust domain with that id; null when there is none.</summary>
    public CatalogTrustDomain? TrustDomainById(string? id) =>
        string.IsNullOrEmpty(id) ? null : TrustDomains.FirstOrDefault(t => t.Enabled && t.Id == id);

    /// <summary>The trust domain with that id, enabled or not: for showing what a record refers to, never for deciding what may be issued.</summary>
    public CatalogTrustDomain? AnyTrustDomainById(string? id) =>
        string.IsNullOrEmpty(id) ? null : TrustDomains.FirstOrDefault(t => t.Id == id);

    /// <summary>
    /// The profile with that id, or the one a profile with that id was merged into
    /// (<see cref="CatalogProfile.FormerIds"/>). Null when there is neither.
    /// </summary>
    public CatalogProfile? ProfileById(string? id) =>
        string.IsNullOrEmpty(id) ? null
            : Profiles.FirstOrDefault(p => p.Id == id) ?? Profiles.FirstOrDefault(p => p.FormerIds.Contains(id, StringComparer.Ordinal));

    /// <summary>The recipe with that id; null when there is none.</summary>
    public CatalogRecipe? RecipeById(string? id) =>
        string.IsNullOrEmpty(id) ? null : Recipes.FirstOrDefault(r => r.Id == id);

    /// <summary>
    /// The enabled trust domain and the profile with those ids, when the trust domain offers the profile; null
    /// otherwise. What refers to a trust domain and a profile by id asks "may this be issued" here.
    /// </summary>
    public (CatalogTrustDomain TrustDomain, CatalogProfile Profile)? FindById(string? trustDomainId, string? profileId) =>
        TrustDomainById(trustDomainId) is { } trustDomain && ProfileById(profileId) is { } profile && trustDomain.Offers(profile)
            ? (trustDomain, profile)
            : null;

    /// <summary>The enabled trust domain and the recipe with those ids, when the trust domain offers the recipe; null otherwise.</summary>
    public (CatalogTrustDomain TrustDomain, CatalogRecipe Recipe)? FindRecipeById(string? trustDomainId, string? recipeId) =>
        TrustDomainById(trustDomainId) is { } trustDomain && RecipeById(recipeId) is { } recipe && trustDomain.Offers(recipe)
            ? (trustDomain, recipe)
            : null;

    /// <summary>
    /// The enabled trust domain and the profile of those names, when the trust domain offers the profile; null
    /// when either is not in the catalog or the trust domain does not offer the profile. Everything that asks
    /// "may this profile be requested in this trust domain" asks here.
    /// </summary>
    public (CatalogTrustDomain TrustDomain, CatalogProfile Profile)? Find(
        string? trustDomainName, string? profileName, StringComparison comparison = StringComparison.Ordinal)
    {
        var trustDomain = TrustDomain(trustDomainName, comparison);
        var profile = Profile(profileName, comparison);
        return trustDomain is not null && profile is not null && trustDomain.Offers(profile) ? (trustDomain, profile) : null;
    }

    /// <summary>
    /// The profile of this name: the one called that, or else the one a profile called that was merged into
    /// (<see cref="CatalogProfile.FormerNames"/>). Null when there is neither.
    /// </summary>
    public CatalogProfile? Profile(string? profileName, StringComparison comparison = StringComparison.Ordinal) =>
        Profiles.FirstOrDefault(p => string.Equals(p.Name, profileName, comparison))
        ?? Profiles.FirstOrDefault(p => p.FormerNames.Any(former => string.Equals(former, profileName, comparison)));

    /// <summary>
    /// Whether two profile names mean the same profile: the same name, or one is the name of a profile that was
    /// merged into the other. A grant made under a profile's old name covers an order under its new one.
    /// </summary>
    public bool SameProfile(string? one, string? other) =>
        string.Equals(one, other, StringComparison.Ordinal)
        || (Profile(one) is { } profile && ReferenceEquals(profile, Profile(other)));

    /// <summary>
    /// The enabled trust domain and the recipe of those names, when the trust domain offers the recipe; null
    /// otherwise. Everything that asks "may this recipe be run in this trust domain" asks here.
    /// </summary>
    public (CatalogTrustDomain TrustDomain, CatalogRecipe Recipe)? FindRecipe(string? trustDomainName, string? recipeName)
    {
        var trustDomain = TrustDomain(trustDomainName);
        var recipe = Recipe(recipeName);
        return trustDomain is not null && recipe is not null && trustDomain.Offers(recipe)
            ? (trustDomain, recipe)
            : null;
    }

    /// <summary>
    /// The enabled trust domain of that name, or the enabled one that had that name before it was renamed
    /// (<see cref="CatalogTrustDomain.FormerNames"/>). Null when there is neither.
    /// </summary>
    public CatalogTrustDomain? TrustDomain(string? trustDomainName, StringComparison comparison = StringComparison.Ordinal) =>
        TrustDomains.FirstOrDefault(t => t.Enabled && string.Equals(t.Name, trustDomainName, comparison))
        ?? TrustDomains.FirstOrDefault(t => t.Enabled && t.FormerNames.Any(former => string.Equals(former, trustDomainName, comparison)));

    /// <summary>
    /// Whether two trust domain names mean the same trust domain: the same name, or one is a name the other had.
    /// A grant made under a trust domain's old name covers an order under its new one.
    /// </summary>
    public bool SameTrustDomain(string? one, string? other, StringComparison comparison = StringComparison.Ordinal) =>
        string.Equals(one, other, comparison)
        || (TrustDomain(one, comparison) is { } trustDomain && ReferenceEquals(trustDomain, TrustDomain(other, comparison)));

    /// <summary>
    /// The recipe of that name, or the recipe that had that name before it was renamed
    /// (<see cref="CatalogRecipe.FormerNames"/>). Null when there is neither.
    /// </summary>
    public CatalogRecipe? Recipe(string? recipeName) =>
        Recipes.FirstOrDefault(r => string.Equals(r.Name, recipeName, StringComparison.Ordinal))
        ?? Recipes.FirstOrDefault(r => r.FormerNames.Contains(recipeName ?? string.Empty, StringComparer.Ordinal));

    /// <summary>
    /// Whether two recipe names mean the same recipe: the same name, or one is a name the other had. A grant made
    /// under a recipe's old name covers a run asked for under its new one.
    /// </summary>
    public bool SameRecipe(string? one, string? other) =>
        string.Equals(one, other, StringComparison.Ordinal)
        || (Recipe(one) is { } recipe && ReferenceEquals(recipe, Recipe(other)));

    /// <summary>The recipes <paramref name="trustDomain"/> offers, by name.</summary>
    public List<CatalogRecipe> RecipesOfferedIn(CatalogTrustDomain trustDomain) =>
        Recipes.Where(trustDomain.Offers)
            .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Whether <see cref="Find"/> finds the pair.</summary>
    public bool Offers(string? trustDomainName, string? profileName) => Find(trustDomainName, profileName) is not null;

    /// <summary>The enabled trust domains that offer <paramref name="profile"/>, by name.</summary>
    public List<CatalogTrustDomain> TrustDomainsOffering(CatalogProfile profile) =>
        TrustDomains.Where(t => t.Enabled && t.Offers(profile)).OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>The profiles <paramref name="trustDomain"/> offers, by name.</summary>
    public List<CatalogProfile> ProfilesOfferedIn(CatalogTrustDomain trustDomain) =>
        Profiles.Where(trustDomain.Offers).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
}

/// <summary>A trust domain offered to requesters.</summary>
public class CatalogTrustDomain
{
    /// <summary>
    /// The id that says which trust domain this is (<c>td_...</c>): it never changes and is never given to another, so
    /// keep this, not the name, to refer to it later. Null from a CA that predates ids.
    /// </summary>
    public string? Id { get; set; }

    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public bool Enabled { get; set; }

    /// <summary>Names the trust domain had before it was renamed. A grant, a request or an order that names one of them means this trust domain.</summary>
    public List<string> FormerNames { get; set; } = [];

    /// <summary>Whether the CA will make a key and return a P12 for an API client's request in this trust domain.</summary>
    public bool ApiSoftwareP12 { get; set; }

    /// <summary>Whether such a P12 holds the root certificate as well as the issuing CAs.</summary>
    public bool ApiP12IncludesRoot { get; set; }

    /// <summary>
    /// The names of the end-entity profiles this trust domain offers, each one also in
    /// <see cref="CatalogResponse.Profiles"/>. Null from a CA that predates per-trust-domain lists: the trust
    /// domain then offers every profile in the catalog.
    /// </summary>
    public List<string>? ProfileNames { get; set; }

    /// <summary>
    /// The names of the recipes this trust domain offers, each one also in <see cref="CatalogResponse.Recipes"/>.
    /// None unless an Admin of the CA offered one; none from a CA that predates recipes.
    /// </summary>
    public List<string> RecipeNames { get; set; } = [];

    /// <summary>The ids of the profiles in <see cref="ProfileNames"/>. Null from a CA that predates ids.</summary>
    public List<string>? ProfileIds { get; set; }

    /// <summary>The ids of the recipes in <see cref="RecipeNames"/>. Null from a CA that predates ids.</summary>
    public List<string>? RecipeIds { get; set; }

    /// <summary>
    /// The SHA-1 thumbprint of the CA that signs what is ordered here, or null when there is none to say. It
    /// changes when another CA takes over, which changes every certificate made from then on.
    /// </summary>
    public string? IssuerThumbprint { get; set; }

    /// <summary>Whether a certificate from <paramref name="profile"/> can be requested in this trust domain.</summary>
    public bool Offers(CatalogProfile profile) => ProfileIds is not null && profile.Id is not null
        ? ProfileIds.Contains(profile.Id, StringComparer.Ordinal)
        : ProfileNames is null || ProfileNames.Contains(profile.Name, StringComparer.Ordinal);

    /// <summary>Whether <paramref name="recipe"/> can be run in this trust domain.</summary>
    public bool Offers(CatalogRecipe recipe) => RecipeIds is not null && recipe.Id is not null
        ? RecipeIds.Contains(recipe.Id, StringComparer.Ordinal)
        : RecipeNames.Contains(recipe.Name, StringComparer.Ordinal);
}

/// <summary>
/// A certificate profile ("classification") offered to requesters, with the policy flags the
/// portal's <c>IssuancePolicyService</c> uses to decide auto-issue vs. RA approval. The CA remains
/// the single source of truth for these flags.
/// </summary>
public class CatalogProfile
{
    /// <summary>
    /// The id that says which profile this is (<c>prof_...</c>): it never changes and is never given to another, so
    /// keep this, not the name, to refer to it later. Null from a CA that predates ids.
    /// </summary>
    public string? Id { get; set; }

    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }

    /// <summary>One of: <c>RootCa</c>, <c>IntermediateCa</c>, <c>EndEntityClient</c>, <c>EndEntityServer</c>.</summary>
    public string CertificateType { get; set; } = string.Empty;

    /// <summary>Semicolon-delimited SAN type hints, e.g. "DNS" or "URI;DNS".</summary>
    public string? AllowedSanTypes { get; set; }

    /// <summary>When true, requests for this profile may be auto-issued after domain validation.</summary>
    public bool AllowAutoIssue { get; set; }

    /// <summary>When true, requests for this profile always require human RA approval.</summary>
    public bool RequiresRaApproval { get; set; }

    /// <summary>How long a certificate from this profile is valid, in days.</summary>
    public int ValidityDays { get; set; }

    /// <summary>
    /// The keys a certificate from this profile may have, by name (<c>RSA-2048</c>, <c>ECDSA-P384</c>,
    /// <c>ML-DSA-65</c>), the default first. Null from a CA that predates the list: the portal then leaves the
    /// question to the CA.
    /// </summary>
    public List<string>? AllowedKeys { get; set; }

    /// <summary>The key the CA makes when none is asked for: the first of <see cref="AllowedKeys"/>. Null from an older CA.</summary>
    public string? DefaultKey { get; set; }

    /// <summary>
    /// The names of profiles that were merged into this one. A request, grant or setting that names one of them
    /// means this profile. Empty from a CA that predates merging.
    /// </summary>
    public List<string> FormerNames { get; set; } = [];

    /// <summary>
    /// The ids of profiles that were merged into this one. What refers to one of them means this profile. Empty
    /// from a CA that predates ids.
    /// </summary>
    public List<string> FormerIds { get; set; } = [];

    /// <summary>Whether a certificate from this profile may have a key of that name. An older CA's profile says yes to all.</summary>
    public bool AllowsKey(string keyName) =>
        AllowedKeys is null || AllowedKeys.Contains(keyName.Trim(), StringComparer.OrdinalIgnoreCase);

    /// <summary>The keys the CA will make for an API client from this profile: <see cref="ClientKeyAlgorithms.All"/>, less what the profile does not allow.</summary>
    public IReadOnlyList<string> KeysTheCaMakes() => [.. ClientKeyAlgorithms.All.Where(AllowsKey)];
}

/// <summary>
/// A recipe: a named set of test certificates the CA makes in one go for an API client, keys included. Where a
/// trust domain offers it, the portal can describe it to a client before the client runs it.
/// </summary>
public class CatalogRecipe
{
    /// <summary>
    /// The id that says which recipe this is (<c>rcp_...</c>): it never changes and is never given to another, so
    /// keep this, not the name, to refer to it later. Null from a CA that predates ids.
    /// </summary>
    public string? Id { get; set; }

    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }

    /// <summary>Names the recipe had before it was renamed. A grant or a run that names one of them means this recipe.</summary>
    public List<string> FormerNames { get; set; } = [];

    /// <summary>Goes up by one each time the recipe is changed, from 1. 0 from a CA too old to say.</summary>
    public int Version { get; set; }

    /// <summary>When the recipe was last changed (UTC); null from a CA too old to say.</summary>
    public DateTime? ChangedAt { get; set; }

    /// <summary>The certificates the recipe makes, in order.</summary>
    public List<CatalogRecipeEntry> Entries { get; set; } = [];
}

/// <summary>One certificate a recipe makes.</summary>
public class CatalogRecipeEntry
{
    /// <summary>The certificate's name within the recipe, and its P12's file name without the extension.</summary>
    public string Label { get; set; } = string.Empty;

    public string? Description { get; set; }

    /// <summary>The end-entity profile it is issued from: one of <see cref="CatalogResponse.Profiles"/>.</summary>
    public string ProfileName { get; set; } = string.Empty;

    /// <summary>The id of that profile (<see cref="CatalogProfile.Id"/>). Null from a CA that predates ids.</summary>
    public string? ProfileId { get; set; }

    /// <summary>The key the CA makes: one of <see cref="ClientKeyAlgorithms.All"/>.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>How long the certificate is valid, in days: the entry's own, or its profile's.</summary>
    public int ValidityDays { get; set; }

    /// <summary>What is deliberately wrong with the certificate, by name (<c>expired</c>, <c>revoked</c>, ...); null for none.</summary>
    public string? Fault { get; set; }

    /// <summary>What the fault does, in a sentence; null without one.</summary>
    public string? FaultDescription { get; set; }

    /// <summary>
    /// Stands for everything that decides what the entry makes: the entry and what its profile puts in a
    /// certificate. It differs when a certificate made now would not be like one made before. Null from a CA too
    /// old to say.
    /// </summary>
    public string? Fingerprint { get; set; }
}
