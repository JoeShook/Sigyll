#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Validators;

namespace Sigyll.Common.Services;

/// <summary>
/// CRL and issuer addresses an operator typed in place of the ones the profile and trust domain give. Only the admin
/// issuance page sets it, and every use is written to the audit trail.
/// </summary>
public sealed class IssuanceAddressOverride
{
    public List<string> CdpUrls { get; set; } = [];
    public List<string> AiaUrls { get; set; } = [];
}

/// <summary>The CRL and issuer addresses one certificate is issued with, and whether an operator set them by hand.</summary>
public sealed record IssuanceAddresses(IReadOnlyList<string> Cdp, IReadOnlyList<string> Aia, bool SetByHand)
{
    public static readonly IssuanceAddresses None = new([], [], false);

    /// <summary>The semicolon-joined form stored beside a CA certificate, or null when there is none.</summary>
    public string? CdpColumn => Cdp.Count > 0 ? string.Join(";", Cdp) : null;

    /// <inheritdoc cref="CdpColumn"/>
    public string? AiaColumn => Aia.Count > 0 ? string.Join(";", Aia) : null;
}

/// <summary>
/// Decides the CRL Distribution Point and Authority Information Access addresses of a certificate. The issuance core
/// calls this for every certificate, so a caller cannot leave them out: they come from the certificate profile's
/// templates, the trust domain's base URLs and the issuing CA's name.
/// </summary>
public static class IssuanceAddressRules
{
    private const string BaseUrlToken = "{BaseUrl}";

    /// <summary>
    /// The addresses the profile's templates give over these base URLs. An address still holding
    /// <c>{BaseUrl}</c> could not be finished: the trust domain has no base URL.
    /// </summary>
    public static (List<string> Cdp, List<string> Aia) Expand(
        IssuanceValidator validator, CertificateProfile profile, List<string> baseUrls, string? issuingCaName) =>
        (validator.ExpandCdpTemplates(profile, baseUrls, issuingCaName),
         validator.ExpandAiaTemplates(profile, baseUrls, issuingCaName));

    /// <summary>Whether any address was left unfinished for want of a base URL.</summary>
    public static bool IsUnfinished(IEnumerable<string> urls) =>
        urls.Any(u => u.Contains(BaseUrlToken, StringComparison.OrdinalIgnoreCase));

    /// <summary>The trust domain's base URLs in the order addresses are written.</summary>
    public static Task<List<string>> BaseUrlsAsync(SigyllDbContext db, int trustDomainId, CancellationToken ct = default) =>
        db.TrustDomainBaseUrls
            .Where(u => u.TrustDomainId == trustDomainId)
            .OrderBy(u => u.SortOrder).ThenBy(u => u.Id)
            .Select(u => u.Url)
            .ToListAsync(ct);

    /// <summary>
    /// The addresses to issue with, or why there are none. A self-signed certificate has no issuer to point at and
    /// gets addresses only when an operator sets them. Otherwise a profile that includes an address always yields
    /// at least one, or an error: a certificate that should say where its CRL is never goes out without it.
    /// </summary>
    public static async Task<(IssuanceAddresses? Addresses, string? Error)> ResolveAsync(
        SigyllDbContext db, IssuanceValidator validator, CertificateProfile profile, TrustDomain trustDomain,
        CaCertificate? issuingCa, IssuanceAddressOverride? setByHand = null, CancellationToken ct = default)
    {
        if (setByHand != null)
            return ByHand(profile, issuingCa, setByHand);

        if (issuingCa == null || (!profile.IncludeCdp && !profile.IncludeAia))
            return (IssuanceAddresses.None, null);

        var (cdp, aia) = Expand(validator, profile, await BaseUrlsAsync(db, trustDomain.Id, ct), issuingCa.Name);
        if (IsUnfinished(cdp.Concat(aia)))
            return (null, $"Certificate Profile '{profile.Name}' writes a CRL or issuer address built from a base URL, and " +
                          $"trust domain '{trustDomain.Name}' has none. Add one in the trust domain's settings.");

        return Checked(profile, issuingCa, cdp, aia, setByHand: false);
    }

    private static (IssuanceAddresses?, string?) ByHand(
        CertificateProfile profile, CaCertificate? issuingCa, IssuanceAddressOverride setByHand)
    {
        var cdp = profile.IncludeCdp ? Clean(setByHand.CdpUrls) : [];
        var aia = profile.IncludeAia ? Clean(setByHand.AiaUrls) : [];
        if (IsUnfinished(cdp.Concat(aia)))
            return (null, "A CRL or issuer address still holds {BaseUrl}. Type the full address, or add a base URL in the trust domain's settings.");
        return Checked(profile, issuingCa, cdp, aia, setByHand: true);
    }

    private static (IssuanceAddresses?, string?) Checked(
        CertificateProfile profile, CaCertificate? issuingCa, List<string> cdp, List<string> aia, bool setByHand)
    {
        var bad = cdp.Concat(aia).FirstOrDefault(u =>
            !Uri.TryCreate(u, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host));
        if (bad != null)
            return (null, $"'{bad}' is not a full address. CRL and issuer addresses start with http:// or https://.");

        // Nothing to point at for a self-signed certificate; anything else must carry what its profile includes.
        if (issuingCa != null)
        {
            if (profile.IncludeCdp && cdp.Count == 0)
                return (null, $"Certificate Profile '{profile.Name}' includes a CRL address and none was given.");
            if (profile.IncludeAia && aia.Count == 0)
                return (null, $"Certificate Profile '{profile.Name}' includes an issuer address and none was given.");
        }

        return (new IssuanceAddresses(cdp, aia, setByHand), null);
    }

    private static List<string> Clean(IEnumerable<string> urls) =>
        urls.Where(u => !string.IsNullOrWhiteSpace(u)).Select(u => u.Trim()).ToList();
}
