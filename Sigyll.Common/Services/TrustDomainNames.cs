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
/// Finds a trust domain by the name someone outside knows it by. The portal, its API clients and their grants name
/// a trust domain; renamed, it answers to the names it had (<see cref="TrustDomainFormerName"/>). Everything that
/// is handed a trust domain name from outside looks it up here.
/// </summary>
public static class TrustDomainNames
{
    /// <summary>The enabled trust domain of this name, or the enabled one that had this name; null when there is neither.</summary>
    public static async Task<TrustDomain?> FindEnabledAsync(SigyllDbContext db, string? name, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        return await db.TrustDomains.FirstOrDefaultAsync(t => t.Name == name && t.Enabled, ct)
            ?? await db.TrustDomainFormerNames.Where(f => f.Name == name && f.TrustDomain.Enabled)
                .Select(f => f.TrustDomain).FirstOrDefaultAsync(ct);
    }

    /// <summary>
    /// The enabled trust domain a caller outside means. Its id (<see cref="TrustDomain.PublicId"/>) is the
    /// reference when the caller sends one, and the name is then only what the caller calls it; a caller that
    /// sends no id is found by name.
    /// </summary>
    public static async Task<TrustDomain?> FindEnabledAsync(SigyllDbContext db, string? publicId, string? name, CancellationToken ct = default) =>
        string.IsNullOrWhiteSpace(publicId)
            ? await FindEnabledAsync(db, name, ct)
            : await db.TrustDomains.FirstOrDefaultAsync(t => t.PublicId == publicId && t.Enabled, ct);

    /// <summary>
    /// Why a trust domain other than <paramref name="exceptId"/> can't be called <paramref name="name"/>, or null
    /// when it can: another has the name, or had it and still answers to it.
    /// </summary>
    public static async Task<string?> TakenAsync(SigyllDbContext db, string name, int exceptId, CancellationToken ct = default)
    {
        if (await db.TrustDomains.AnyAsync(t => t.Name == name && t.Id != exceptId, ct))
            return $"There is already a trust domain named '{name}'.";

        var answersTo = await db.TrustDomainFormerNames.Where(f => f.Name == name && f.TrustDomainId != exceptId)
            .Select(f => f.TrustDomain.Name).FirstOrDefaultAsync(ct);
        return answersTo is null
            ? null
            : $"'{name}' was the name of the trust domain now called '{answersTo}', and grants made under it still lead there. Choose another name.";
    }
}
