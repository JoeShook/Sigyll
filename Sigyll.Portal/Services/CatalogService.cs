#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Caching.Memory;
using Sigyll.Contracts;

namespace Sigyll.Portal.Services;

/// <summary>
/// Caches the CA's issuance catalog so the request wizard and policy engine don't hit the CA on
/// every render. The CA remains the source of truth; this is a short-lived read-through cache.
/// </summary>
public class CatalogService(CaApiClient ca, IMemoryCache cache, ILogger<CatalogService> logger)
{
    private const string CacheKey = "ra-catalog";
    private const string FollowsTefcaKey = "ra-catalog-follows-tefca";
    private const string NoAnswerKey = "ra-catalog-no-answer";
    private static readonly TimeSpan Ttl = TimeSpan.FromMinutes(2);

    public async Task<CatalogResponse> GetCatalogAsync(CancellationToken ct = default)
    {
        if (cache.TryGetValue(CacheKey, out CatalogResponse? cached) && cached is not null)
            return cached;

        try
        {
            var catalog = await ca.GetCatalogAsync(ct) ?? new CatalogResponse();
            cache.Set(CacheKey, catalog, Ttl);
            cache.Set(FollowsTefcaKey, catalog.AnyFollowsTefca);
            return catalog;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to fetch issuance catalog from the CA.");
            // Return an empty catalog rather than throwing so the UI can show a friendly message.
            return new CatalogResponse();
        }
    }

    /// <summary>
    /// Whether a trust domain follows TEFCA (<see cref="CatalogResponse.AnyFollowsTefca"/>), for the menu, which is
    /// drawn with every page: a CA that does not answer holds a page up for two seconds at most and is not asked
    /// again for the menu for half a minute. Meanwhile, and with no catalog to go by, the answer is what the CA last said.
    /// </summary>
    public async Task<bool> MenuShowsExchangePurposesAsync()
    {
        if (cache.TryGetValue(CacheKey, out CatalogResponse? cached) && cached is not null)
            return cached.AnyFollowsTefca;

        if (!cache.TryGetValue(NoAnswerKey, out _))
        {
            using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var catalog = await GetCatalogAsync(patience.Token);
            if (!catalog.IsEmpty) return catalog.AnyFollowsTefca;
            cache.Set(NoAnswerKey, true, TimeSpan.FromSeconds(30));
        }
        return cache.TryGetValue(FollowsTefcaKey, out bool last) && last;
    }

    public void Invalidate()
    {
        cache.Remove(CacheKey);
        cache.Remove(NoAnswerKey);
    }
}
