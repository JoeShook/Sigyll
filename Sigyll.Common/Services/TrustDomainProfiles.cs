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

namespace Sigyll.Common.Services;

/// <summary>
/// Which certificate profiles a trust domain offers. A certificate is issued in a trust domain only from a profile
/// the trust domain has a <see cref="TrustDomainCertificateProfile"/> row for. A new trust domain starts with every
/// profile and a new profile joins every trust domain (<see cref="SigyllDbContext"/> adds those rows when either
/// is saved), so a trust domain is narrowed by taking profiles away, never by having to add them first.
/// Everything that asks "does this trust domain offer this profile" asks here.
/// </summary>
public static class TrustDomainProfiles
{
    /// <summary>What an operator or the RA is told when a profile is not offered.</summary>
    public static string NotOffered(string profileName, string trustDomainName) =>
        $"Certificate Profile '{profileName}' is not offered in Trust Domain '{trustDomainName}'. Add it in the trust domain's settings.";

    /// <summary>The profiles a trust domain offers.</summary>
    public static IQueryable<CertificateProfile> OfferedIn(SigyllDbContext db, int trustDomainId) =>
        db.CertificateProfiles.Where(p => db.TrustDomainCertificateProfiles
            .Any(o => o.TrustDomainId == trustDomainId && o.CertificateProfileId == p.Id));

    public static Task<bool> OffersAsync(SigyllDbContext db, int trustDomainId, int profileId, CancellationToken ct = default) =>
        db.TrustDomainCertificateProfiles.AnyAsync(o => o.TrustDomainId == trustDomainId && o.CertificateProfileId == profileId, ct);

    /// <summary>
    /// Why a certificate can't be issued from <paramref name="profile"/> in <paramref name="trustDomain"/>, or null
    /// when it can. When the issuing CA belongs to another trust domain, that one must offer the profile too.
    /// </summary>
    public static async Task<string?> RefusalAsync(
        SigyllDbContext db, CertificateProfile profile, TrustDomain trustDomain, CaCertificate? issuingCa,
        CancellationToken ct = default)
    {
        if (!await OffersAsync(db, trustDomain.Id, profile.Id, ct))
            return NotOffered(profile.Name, trustDomain.Name);

        if (issuingCa != null && issuingCa.TrustDomainId != trustDomain.Id
            && !await OffersAsync(db, issuingCa.TrustDomainId, profile.Id, ct))
        {
            var issuerDomain = await db.TrustDomains.FindAsync([issuingCa.TrustDomainId], ct);
            return NotOffered(profile.Name, issuerDomain?.Name ?? $"#{issuingCa.TrustDomainId}");
        }

        return null;
    }

    /// <summary>
    /// Makes <paramref name="profileIds"/> the profiles the trust domain offers; ids of no profile are left out.
    /// The caller saves. Returns the names of the profiles added and of those taken away.
    /// </summary>
    public static async Task<(List<string> Added, List<string> Removed)> SetAsync(
        SigyllDbContext db, int trustDomainId, IEnumerable<int> profileIds, CancellationToken ct = default)
    {
        var wanted = profileIds.ToHashSet();
        var names = await db.CertificateProfiles.ToDictionaryAsync(p => p.Id, p => p.Name, ct);
        var current = await db.TrustDomainCertificateProfiles.Where(o => o.TrustDomainId == trustDomainId).ToListAsync(ct);

        var removed = current.Where(o => !wanted.Contains(o.CertificateProfileId)).ToList();
        db.TrustDomainCertificateProfiles.RemoveRange(removed);

        var held = current.Select(o => o.CertificateProfileId).ToHashSet();
        var added = wanted.Where(id => names.ContainsKey(id) && !held.Contains(id)).ToList();
        db.TrustDomainCertificateProfiles.AddRange(added.Select(id =>
            new TrustDomainCertificateProfile { TrustDomainId = trustDomainId, CertificateProfileId = id }));

        return (Named(added), Named(removed.Select(o => o.CertificateProfileId)));

        List<string> Named(IEnumerable<int> ids) =>
            ids.Select(id => names.GetValueOrDefault(id)).OfType<string>().Order(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
