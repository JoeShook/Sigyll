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
/// Finds a certificate profile by the name someone outside knows it by. The portal, its API clients and their
/// grants name a profile; when that profile was merged into another, the one that stayed answers to the name
/// (<see cref="CertificateProfileFormerName"/>). Everything that is handed a profile name looks it up here.
/// </summary>
public static class CertificateProfileNames
{
    /// <summary>The profile of this name, or the profile the one of this name was merged into; null when there is neither.</summary>
    public static async Task<CertificateProfile?> FindAsync(SigyllDbContext db, string? name, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        return await db.CertificateProfiles.FirstOrDefaultAsync(p => p.Name == name, ct)
            ?? await db.CertificateProfileFormerNames.Where(f => f.Name == name)
                .Select(f => f.CertificateProfile).FirstOrDefaultAsync(ct);
    }

    /// <summary>
    /// The profile a caller outside means. Its id (<see cref="CertificateProfile.PublicId"/>) is the reference
    /// when the caller sends one, and the name is then only what the caller calls it; a caller that sends no id
    /// is found by name.
    /// </summary>
    public static async Task<CertificateProfile?> FindAsync(SigyllDbContext db, string? publicId, string? name, CancellationToken ct = default) =>
        string.IsNullOrWhiteSpace(publicId)
            ? await FindAsync(db, name, ct)
            : await db.CertificateProfiles.FirstOrDefaultAsync(p => p.PublicId == publicId, ct)
                // The id of a profile that was merged into another leads to the one that stayed.
                ?? await db.CertificateProfileFormerNames.Where(f => f.PublicId == publicId)
                    .Select(f => f.CertificateProfile).FirstOrDefaultAsync(ct);

    /// <summary>
    /// The profiles of these names, each under the name asked for: a name a merged profile had leads to the
    /// profile that stayed. A name nothing answers to is left out.
    /// </summary>
    public static async Task<Dictionary<string, CertificateProfile>> FindAllAsync(
        SigyllDbContext db, IReadOnlyCollection<string> names, CancellationToken ct = default)
    {
        var found = await db.CertificateProfiles.Where(p => names.Contains(p.Name)).ToDictionaryAsync(p => p.Name, ct);
        var missing = names.Where(n => !found.ContainsKey(n)).ToList();
        if (missing.Count > 0)
        {
            foreach (var former in await db.CertificateProfileFormerNames.Include(f => f.CertificateProfile)
                         .Where(f => missing.Contains(f.Name)).ToListAsync(ct))
                found[former.Name] = former.CertificateProfile;
        }

        return found;
    }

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

    /// <summary>
    /// Why a profile can't be called <paramref name="name"/>, or null when it can: the name belonged to a profile
    /// that was merged, and still leads to the one that stayed.
    /// </summary>
    public static async Task<string?> TakenAsync(SigyllDbContext db, string name, CancellationToken ct = default)
    {
        var former = await db.CertificateProfileFormerNames.AsNoTracking().Where(f => f.Name == name)
            .Select(f => new { Survivor = f.CertificateProfile.Name }).FirstOrDefaultAsync(ct);
        return former == null
            ? null
            : $"'{name}' was the name of a Certificate Profile merged into '{former.Survivor}', and requests that name it go to '{former.Survivor}'. Choose another name.";
    }
}
