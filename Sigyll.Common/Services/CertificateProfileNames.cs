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
    /// Those of <paramref name="presets"/> that are not here yet and should be added at start-up. A preset that was
    /// merged into another profile is not made again: its name leads to that profile.
    /// </summary>
    public static async Task<List<CertificateProfile>> NotYetHereAsync(
        SigyllDbContext db, IEnumerable<CertificateProfile> presets, CancellationToken ct = default)
    {
        var names = (await db.CertificateProfiles.Select(p => p.Name).ToListAsync(ct))
            .Concat(await db.CertificateProfileFormerNames.Select(f => f.Name).ToListAsync(ct))
            .ToHashSet(StringComparer.Ordinal);
        return [.. presets.Where(p => !names.Contains(p.Name))];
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
