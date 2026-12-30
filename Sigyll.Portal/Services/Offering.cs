#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Contracts;

namespace Sigyll.Portal.Services;

/// <summary>
/// One kind of certificate this portal offers, in the words its request pages use: a Certificate Profile from
/// the CA's catalog, with what the issuance policy will do with a request for it.
/// </summary>
public sealed record Offering(CatalogProfile Profile)
{
    /// <summary>The profile's id: what a request for this kind of certificate says, and what the request page's address carries.</summary>
    public string Id => Profile.Id!;

    public string Name => Profile.Name;

    /// <summary>The trust domains a certificate of this kind can be requested in, ordered by name.</summary>
    public IReadOnlyList<CatalogTrustDomain> TrustDomains { get; init; } = [];

    public string? Description => string.IsNullOrWhiteSpace(Profile.Description) ? null : Profile.Description.Trim();

    public bool ForServer => string.Equals(Profile.CertificateType, "EndEntityServer", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True when a request can be issued without a person: the profile allows it and is not marked for review.
    /// <see cref="IssuancePolicyService"/> makes the decision for each request, and also wants every name in it
    /// to be a DNS name.
    /// </summary>
    public bool IssuedOnDomainProof => Profile.AllowAutoIssue && !Profile.RequiresRaApproval && ForServer;

    public string HowIssued => IssuedOnDomainProof ? "Issued on domain proof" : "A reviewer approves";

    public string HowIssuedDetail => IssuedOnDomainProof
        ? "Issued as soon as you show control of each DNS name in it. A request with any other kind of name waits for a reviewer."
        : "A reviewer looks at each request before the CA issues it.";

    /// <summary>The kinds of name the profile takes, as the request form calls them ("Dns", "Uri"); empty when it does not say.</summary>
    public IReadOnlyList<string> SanTypes { get; } = (Profile.AllowedSanTypes ?? "")
        .Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(hint => KnownSanTypes.FirstOrDefault(known => string.Equals(known, hint, StringComparison.OrdinalIgnoreCase)))
        .OfType<string>()
        .Distinct()
        .ToList();

    /// <summary>"Valid 90 days", "Valid 1 year"; null when the profile gives no length.</summary>
    public string? Validity => Profile.ValidityDays switch
    {
        <= 0 => null,
        1 => "Valid 1 day",
        365 => "Valid 1 year",
        var days when days % 365 == 0 => $"Valid {days / 365} years",
        var days => $"Valid {days} days",
    };

    /// <summary>The validity and the names it takes, as one line; empty when the profile gives neither.</summary>
    public string Facts
    {
        get
        {
            var names = SanTypes.Count == 0 ? null : "Names: " + string.Join(", ", SanTypes.Select(CsrParser.SanTypeDisplayName));
            return string.Join(". ", new[] { Validity, names }.OfType<string>()) is { Length: > 0 } facts ? facts + "." : "";
        }
    }

    /// <summary>The certificate policy OIDs the CA writes into a certificate of this kind; empty when the profile names none.</summary>
    public IReadOnlyList<string> PolicyOids => Profile.PolicyOids ?? [];

    /// <summary>The kinds of name the request form knows.</summary>
    public static readonly IReadOnlyList<string> KnownSanTypes = ["Dns", "Uri", "Email", "IpAddress", "Npi"];

    /// <summary>Every profile at least one trust domain offers; a profile no trust domain offers cannot be requested.</summary>
    public static IReadOnlyList<Offering> From(CatalogResponse catalog) =>
        catalog.Profiles.Where(p => p.Id is not null).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Select(p => new Offering(p) { TrustDomains = catalog.TrustDomainsOffering(p).Where(t => t.Id is not null).ToList() })
            .Where(o => o.TrustDomains.Count > 0)
            .ToList();
}
