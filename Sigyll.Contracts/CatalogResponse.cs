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

    /// <summary>True when the catalog names nothing: the CA offers nothing, or could not be read.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsEmpty => TrustDomains.Count == 0 && Profiles.Count == 0;

    /// <summary>
    /// The enabled trust domain and the profile of those names, when the trust domain offers the profile; null
    /// when either is not in the catalog or the trust domain does not offer the profile. Everything that asks
    /// "may this profile be requested in this trust domain" asks here.
    /// </summary>
    public (CatalogTrustDomain TrustDomain, CatalogProfile Profile)? Find(
        string? trustDomainName, string? profileName, StringComparison comparison = StringComparison.Ordinal)
    {
        var trustDomain = TrustDomains.FirstOrDefault(t => t.Enabled && string.Equals(t.Name, trustDomainName, comparison));
        var profile = Profiles.FirstOrDefault(p => string.Equals(p.Name, profileName, comparison));
        return trustDomain is not null && profile is not null && trustDomain.Offers(profile) ? (trustDomain, profile) : null;
    }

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
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public bool Enabled { get; set; }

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

    /// <summary>Whether a certificate from <paramref name="profile"/> can be requested in this trust domain.</summary>
    public bool Offers(CatalogProfile profile) => ProfileNames is null || ProfileNames.Contains(profile.Name, StringComparer.Ordinal);
}

/// <summary>
/// A certificate profile ("classification") offered to requesters, with the policy flags the
/// portal's <c>IssuancePolicyService</c> uses to decide auto-issue vs. RA approval. The CA remains
/// the single source of truth for these flags.
/// </summary>
public class CatalogProfile
{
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
}
