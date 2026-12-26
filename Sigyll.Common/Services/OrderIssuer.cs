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
/// What an order from the portal or its API is issued with, where nobody picks by hand: the CA that signs it and
/// the CRL and issuer addresses written into the certificate. An operator issuing on the admin pages picks the CA
/// in the tree and sees the addresses before issuing; an order gets the same answers from here.
/// </summary>
public static class OrderIssuer
{
    /// <summary>A CA in the trust domain that can sign: enabled, not archived or revoked, and holding a key.</summary>
    public static IQueryable<CaCertificate> Candidates(SigyllDbContext db, int trustDomainId) =>
        db.CaCertificates.Where(c => c.TrustDomainId == trustDomainId && c.Enabled && !c.IsArchived && !c.IsRevoked
            && (c.EncryptedPfxBytes != null || c.StoreProviderHint != null));

    /// <summary>
    /// The CA that signs orders in the trust domain: the one chosen in its settings, or the only one that could.
    /// Where several could and none is chosen there is no answer, so that a trust domain holding more than one
    /// hierarchy never issues from whichever CA happens to be newest.
    /// </summary>
    public static async Task<(CaCertificate? Ca, string? Error)> ChooseAsync(
        SigyllDbContext db, TrustDomain trustDomain, CancellationToken ct = default)
    {
        var candidates = Candidates(db, trustDomain.Id);

        if (trustDomain.OrderIssuingCaId is { } chosenId)
        {
            var chosen = await candidates.FirstOrDefaultAsync(c => c.Id == chosenId, ct);
            return chosen != null
                ? (chosen, null)
                : (null, $"The CA chosen to sign orders in trust domain '{trustDomain.Name}' can no longer sign. " +
                         "Choose another in the trust domain's settings.");
        }

        // An intermediate before a root: a root that has an intermediate is not what end certificates come from.
        var intermediates = await candidates.Where(c => c.ParentId != null).OrderBy(c => c.Id).Take(2).ToListAsync(ct);
        var pool = intermediates.Count > 0
            ? intermediates
            : await candidates.OrderBy(c => c.Id).Take(2).ToListAsync(ct);

        return pool.Count switch
        {
            0 => (null, $"No issuing CA with signing capability found in trust domain '{trustDomain.Name}'."),
            1 => (pool[0], null),
            _ => (null, $"More than one CA in trust domain '{trustDomain.Name}' can sign and none is chosen to sign " +
                        "orders. Choose one in the trust domain's settings."),
        };
    }

    /// <summary>
    /// The CRL and issuer addresses the profile asks for, built from the trust domain's base URLs and the CA's
    /// name as the admin issuance page builds them. An address that can't be finished because the trust domain
    /// has no base URL is an error: a certificate that should say where its CRL is must not go out without it.
    /// </summary>
    public static async Task<(List<string> Cdp, List<string> Aia, string? Error)> AddressesAsync(
        SigyllDbContext db, IssuanceValidator validator, CertificateProfile profile, TrustDomain trustDomain,
        CaCertificate issuingCa, CancellationToken ct = default)
    {
        if (!profile.IncludeCdp && !profile.IncludeAia) return ([], [], null);

        var baseUrls = await db.TrustDomainBaseUrls
            .Where(u => u.TrustDomainId == trustDomain.Id)
            .OrderBy(u => u.SortOrder).ThenBy(u => u.Id)
            .Select(u => u.Url)
            .ToListAsync(ct);

        var cdp = validator.ExpandCdpTemplates(profile, baseUrls, issuingCa.Name);
        var aia = validator.ExpandAiaTemplates(profile, baseUrls, issuingCa.Name);

        return cdp.Concat(aia).Any(u => u.Contains("{BaseUrl}", StringComparison.OrdinalIgnoreCase))
            ? ([], [], $"Certificate Profile '{profile.Name}' writes a CRL or issuer address built from a base URL, and " +
                       $"trust domain '{trustDomain.Name}' has none. Add one in the trust domain's settings.")
            : (cdp, aia, null);
    }
}
