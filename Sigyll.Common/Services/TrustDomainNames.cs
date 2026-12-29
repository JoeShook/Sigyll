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
/// Finds the trust domain a caller outside means, and says whether a name is free. The portal and its API clients
/// refer to a trust domain by its id (<see cref="TrustDomain.PublicId"/>), which never changes; its name is only
/// what it is called.
/// </summary>
public static class TrustDomainNames
{
    /// <summary>The enabled trust domain with that id; null when there is none.</summary>
    public static async Task<TrustDomain?> FindEnabledAsync(SigyllDbContext db, string? publicId, CancellationToken ct = default) =>
        string.IsNullOrWhiteSpace(publicId)
            ? null
            : await db.TrustDomains.FirstOrDefaultAsync(t => t.PublicId == publicId && t.Enabled, ct);

    /// <summary>
    /// Why a trust domain other than <paramref name="exceptId"/> can't be called <paramref name="name"/>, or null
    /// when it can: another has the name.
    /// </summary>
    public static async Task<string?> TakenAsync(SigyllDbContext db, string name, int exceptId, CancellationToken ct = default) =>
        await db.TrustDomains.AnyAsync(t => t.Name == name && t.Id != exceptId, ct)
            ? $"There is already a trust domain named '{name}'."
            : null;
}
