#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// The hourly and daily limits on what one API client may ask for. A certificate asked for on its own counts as
/// one, and so does a run of a recipe, however many certificates it makes. Renewing a certificate counts as one,
/// whether or not a recipe made it. A request that failed does not count.
/// Everything that issues for an API client asks here before it goes to the CA.
/// </summary>
internal static class ApiLimitCheck
{
    /// <summary>The first half of the advisory lock this takes; the second is the client's row id.</summary>
    private const int LockClass = 0x4C494D54;

    /// <summary>
    /// Saves the record of a request, added to <paramref name="db"/> and not yet saved, if the client is under its
    /// limits; throws the <c>rate-limited</c> problem and saves nothing when it is at one. One client's requests take
    /// turns here, on every instance of the portal, so each counts the ones before it.
    /// </summary>
    public static async Task SaveWithinLimitsAsync(
        PortalDbContext db, ApiIssuanceLimits defaults, ApiClient client, DateTime now, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        // Held until the transaction ends, which is before the CA is asked for anything.
        await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({LockClass}, {client.Id})", ct);
        await DemandAsync(db, defaults, client, now, ct);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    private static async Task DemandAsync(
        PortalDbContext db, ApiIssuanceLimits defaults, ApiClient client, DateTime now, CancellationToken ct)
    {
        var limits = EffectiveApiLimits.Of(defaults, client);
        var apiClientId = client.Id;
        foreach (var (limit, window, name) in new[]
                 {
                     (limits.CertificatesPerHour, TimeSpan.FromHours(1), "hour"),
                     (limits.CertificatesPerDay, TimeSpan.FromHours(24), "24 hours"),
                 })
        {
            if (limit <= 0) continue;
            var since = now - window;
            // The newest `limit` of each kind are enough to know whether the limit is reached and when it lifts.
            var single = await db.ApiCertificates.AsNoTracking()
                .Where(c => c.ApiClientId == apiClientId && (c.RecipeRunId == null || c.ReplacesSerialNumber != null) && c.CreatedAt > since
                            && c.Status != ApiCertificateStatus.Failed)
                .OrderByDescending(c => c.CreatedAt).Select(c => c.CreatedAt).Take(limit).ToListAsync(ct);
            var runs = await db.ApiRecipeRuns.AsNoTracking()
                .Where(r => r.ApiClientId == apiClientId && r.CreatedAt > since && r.Status != ApiRecipeRunStatus.Failed)
                .OrderByDescending(r => r.CreatedAt).Select(r => r.CreatedAt).Take(limit).ToListAsync(ct);
            if (single.Count + runs.Count < limit) continue;

            // The oldest of the last `limit` requests leaves the window first.
            var oldest = single.Concat(runs).OrderByDescending(t => t).ElementAt(limit - 1);
            var wait = oldest + window - now;
            throw new ApiProblemException(429, "rate-limited", "The client has reached its limit.",
                $"At most {limit} requests for certificates in any {name}. A run of a recipe counts as one, and so does a renewal.",
                retryAfter: wait < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : wait);
        }
    }
}
