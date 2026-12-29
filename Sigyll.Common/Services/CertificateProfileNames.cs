#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;

namespace Sigyll.Common.Services;

/// <summary>
/// Finds the certificate profile a caller outside means, and gives an install its preset profiles. The portal and
/// its API clients refer to a profile by its id (<see cref="CertificateProfile.PublicId"/>), which never changes;
/// its name is only what it is called.
/// </summary>
public static class CertificateProfileNames
{
    /// <summary>
    /// The profile with that id, or the profile one with that id was merged into
    /// (<see cref="CertificateProfileFormerName"/>); null when there is neither.
    /// </summary>
    public static async Task<CertificateProfile?> FindAsync(SigyllDbContext db, string? publicId, CancellationToken ct = default) =>
        string.IsNullOrWhiteSpace(publicId)
            ? null
            : await db.CertificateProfiles.FirstOrDefaultAsync(p => p.PublicId == publicId, ct)
                ?? await db.CertificateProfileFormerNames.Where(f => f.PublicId == publicId)
                    .Select(f => f.CertificateProfile).FirstOrDefaultAsync(ct);

    /// <summary>
    /// Adds those of <paramref name="presets"/> this install has not been given yet, and returns them. A preset is
    /// made once (<see cref="SeededProfilePreset"/>): one that was renamed, deleted or merged into another profile
    /// since is not made again. An install from before that was kept track of is taken to have been given every
    /// preset there is now, so nothing renamed there comes back.
    /// </summary>
    public static async Task<List<CertificateProfile>> SeedPresetsAsync(
        SigyllDbContext db, IEnumerable<CertificateProfile> presets, CancellationToken ct = default)
    {
        var catalogue = presets.ToList();
        var given = (await db.SeededProfilePresets.Select(s => s.Name).ToListAsync(ct)).ToHashSet(StringComparer.Ordinal);
        var here = (await db.CertificateProfiles.Select(p => p.Name).ToListAsync(ct))
            .Concat(await db.CertificateProfileFormerNames.Select(f => f.Name).ToListAsync(ct))
            .ToHashSet(StringComparer.Ordinal);

        var fromBefore = given.Count == 0 && here.Count > 0;
        List<CertificateProfile> missing = fromBefore
            ? []
            : [.. catalogue.Where(p => !given.Contains(p.Name) && !here.Contains(p.Name))];

        var now = DateTime.UtcNow;
        var toRecord = catalogue.Select(p => p.Name).Where(n => !given.Contains(n)).Distinct(StringComparer.Ordinal).ToList();
        if (missing.Count == 0 && toRecord.Count == 0)
            return missing;

        db.CertificateProfiles.AddRange(missing);
        db.SeededProfilePresets.AddRange(toRecord.Select(n => new SeededProfilePreset { Name = n, SeededAt = now }));
        await db.SaveChangesAsync(ct);
        return missing;
    }
}
