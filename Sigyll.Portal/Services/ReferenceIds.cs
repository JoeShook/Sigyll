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
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services;

/// <summary>
/// Gives the rows written before ids their ids. API clients' grants, certificates and runs, people's requests,
/// ACME orders and organizations' trust domains used to say which trust domain, profile and recipe they meant by
/// name; each such row is looked up in the CA's catalog once, by the name it has (or a name the thing had before),
/// and from then on goes by the id. A row whose name the CA no longer knows keeps no id: a grant or an
/// organization's trust domain like that gives nothing, and a record like that is history under the name it has.
/// This is the only place that reads those names to find something.
/// </summary>
public sealed class ReferenceIds(IServiceScopeFactory scopes, ILogger<ReferenceIds> logger) : BackgroundService
{
    private static readonly TimeSpan RetryEvery = TimeSpan.FromSeconds(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The CA may start after the portal: wait for a catalog that says something, then do it once.
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
                if (!await AnyWithoutAsync(db, stoppingToken))
                    return;
                var catalog = await scope.ServiceProvider.GetRequiredService<CatalogService>().GetCatalogAsync(stoppingToken);
                if (!catalog.IsEmpty && catalog.TrustDomains.All(t => t.Id is not null))
                {
                    var (filled, left) = await FillAsync(db, catalog, stoppingToken);
                    logger.LogInformation(
                        "References: {Filled} rows now go by the CA's ids; {Left} name something the CA no longer has and keep no id.", filled, left);
                    return;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "References: could not give older rows their ids yet; trying again.");
            }
            await Task.Delay(RetryEvery, stoppingToken).ContinueWith(_ => { }, CancellationToken.None);
        }
    }

    private static async Task<bool> AnyWithoutAsync(PortalDbContext db, CancellationToken ct) =>
        await db.ApiClientGrants.AnyAsync(g => g.TrustDomainId == null || g.ProfileId == null, ct)
        || await db.ApiClientRecipeGrants.AnyAsync(g => g.TrustDomainId == null || g.RecipeId == null, ct)
        || await db.ApiCertificates.AnyAsync(c => c.TrustDomainId == null || c.ProfileId == null, ct)
        || await db.ApiRecipeRuns.AnyAsync(r => r.TrustDomainId == null || r.RecipeId == null, ct)
        || await db.CertificateRequests.AnyAsync(r => r.TrustDomainId == null || r.ProfileId == null, ct)
        || await db.AcmeOrders.AnyAsync(o => o.TrustDomainId == null || o.ProfileId == null, ct)
        || await db.OrganizationTrustDomains.AnyAsync(t => t.TrustDomainId == null, ct);

    /// <summary>Fills what the catalog can answer. Returns how many rows got an id and how many are left with one missing.</summary>
    public static async Task<(int Filled, int Left)> FillAsync(PortalDbContext db, CatalogResponse catalog, CancellationToken ct = default)
    {
        // By the name it has now, else by a name it had. A disabled trust domain counts: the row still means it.
        string? TrustDomain(string name) =>
            (catalog.TrustDomains.FirstOrDefault(t => t.Name == name) ?? catalog.TrustDomains.FirstOrDefault(t => t.FormerNames.Contains(name)))?.Id;
        string? Profile(string name) => catalog.Profile(name)?.Id;
        string? Recipe(string name) => catalog.Recipe(name)?.Id;

        var (filled, left) = (0, 0);
        void Count(bool changed, bool complete)
        {
            if (changed) filled++;
            if (!complete) left++;
        }

        foreach (var grant in await db.ApiClientGrants.Where(g => g.TrustDomainId == null || g.ProfileId == null).ToListAsync(ct))
        {
            var before = (grant.TrustDomainId, grant.ProfileId);
            grant.TrustDomainId ??= TrustDomain(grant.TrustDomainName);
            grant.ProfileId ??= Profile(grant.ProfileName);
            Count(before != (grant.TrustDomainId, grant.ProfileId), grant is { TrustDomainId: not null, ProfileId: not null });
        }
        foreach (var grant in await db.ApiClientRecipeGrants.Where(g => g.TrustDomainId == null || g.RecipeId == null).ToListAsync(ct))
        {
            var before = (grant.TrustDomainId, grant.RecipeId);
            grant.TrustDomainId ??= TrustDomain(grant.TrustDomainName);
            grant.RecipeId ??= Recipe(grant.RecipeName);
            Count(before != (grant.TrustDomainId, grant.RecipeId), grant is { TrustDomainId: not null, RecipeId: not null });
        }
        foreach (var certificate in await db.ApiCertificates.Where(c => c.TrustDomainId == null || c.ProfileId == null).ToListAsync(ct))
        {
            var before = (certificate.TrustDomainId, certificate.ProfileId);
            certificate.TrustDomainId ??= TrustDomain(certificate.TrustDomainName);
            certificate.ProfileId ??= Profile(certificate.ProfileName);
            Count(before != (certificate.TrustDomainId, certificate.ProfileId), certificate is { TrustDomainId: not null, ProfileId: not null });
        }
        foreach (var run in await db.ApiRecipeRuns.Where(r => r.TrustDomainId == null || r.RecipeId == null).ToListAsync(ct))
        {
            var before = (run.TrustDomainId, run.RecipeId);
            run.TrustDomainId ??= TrustDomain(run.TrustDomainName);
            run.RecipeId ??= Recipe(run.RecipeName);
            Count(before != (run.TrustDomainId, run.RecipeId), run is { TrustDomainId: not null, RecipeId: not null });
        }
        foreach (var request in await db.CertificateRequests.Where(r => r.TrustDomainId == null || r.ProfileId == null).ToListAsync(ct))
        {
            var before = (request.TrustDomainId, request.ProfileId);
            request.TrustDomainId ??= TrustDomain(request.TrustDomainName);
            request.ProfileId ??= Profile(request.ProfileName);
            Count(before != (request.TrustDomainId, request.ProfileId), request is { TrustDomainId: not null, ProfileId: not null });
        }
        foreach (var order in await db.AcmeOrders.Where(o => o.TrustDomainId == null || o.ProfileId == null).ToListAsync(ct))
        {
            var before = (order.TrustDomainId, order.ProfileId);
            order.TrustDomainId ??= TrustDomain(order.TrustDomainName);
            order.ProfileId ??= Profile(order.ProfileName);
            Count(before != (order.TrustDomainId, order.ProfileId), order is { TrustDomainId: not null, ProfileId: not null });
        }

        // An organization's old list was typed by hand, so its names are matched whatever their case.
        string? TrustDomainAnyCase(string name) =>
            (catalog.TrustDomains.FirstOrDefault(t => string.Equals(t.Name, name, StringComparison.OrdinalIgnoreCase))
             ?? catalog.TrustDomains.FirstOrDefault(t => t.FormerNames.Contains(name, StringComparer.OrdinalIgnoreCase)))?.Id;
        var held = await db.OrganizationTrustDomains.Where(t => t.TrustDomainId == null).ToListAsync(ct);
        foreach (var one in held)
        {
            one.TrustDomainId = TrustDomainAnyCase(one.TrustDomainName);
            Count(one.TrustDomainId is not null, one.TrustDomainId is not null);
        }
        if (held.Count > 0)
        {
            // Two names in one organization's list can have meant the same trust domain; it holds it once.
            var organizationIds = held.Select(t => t.OrganizationId).Distinct().ToList();
            var all = await db.OrganizationTrustDomains.Where(t => organizationIds.Contains(t.OrganizationId)).ToListAsync(ct);
            db.OrganizationTrustDomains.RemoveRange(all.Where(t => t.TrustDomainId != null)
                .GroupBy(t => (t.OrganizationId, t.TrustDomainId)).SelectMany(g => g.OrderBy(x => x.Id).Skip(1)));
        }

        // Two grants of one client can come to mean the same pair (one made under a name the thing had before);
        // the later one says nothing the earlier does not, and the pair is unique by id.
        var grants = db.ChangeTracker.Entries<ApiClientGrant>().Select(e => e.Entity).ToList();
        if (grants.Count > 0)
        {
            var clientIds = grants.Select(g => g.ApiClientId).Distinct().ToList();
            var all = await db.ApiClientGrants.Where(g => clientIds.Contains(g.ApiClientId)).ToListAsync(ct);
            db.ApiClientGrants.RemoveRange(all.Where(g => g.TrustDomainId != null && g.ProfileId != null)
                .GroupBy(g => (g.ApiClientId, g.TrustDomainId, g.ProfileId)).SelectMany(g => g.OrderBy(x => x.Id).Skip(1)));
        }
        var recipeGrants = db.ChangeTracker.Entries<ApiClientRecipeGrant>().Select(e => e.Entity).ToList();
        if (recipeGrants.Count > 0)
        {
            var clientIds = recipeGrants.Select(g => g.ApiClientId).Distinct().ToList();
            var all = await db.ApiClientRecipeGrants.Where(g => clientIds.Contains(g.ApiClientId)).ToListAsync(ct);
            db.ApiClientRecipeGrants.RemoveRange(all.Where(g => g.TrustDomainId != null && g.RecipeId != null)
                .GroupBy(g => (g.ApiClientId, g.TrustDomainId, g.RecipeId)).SelectMany(g => g.OrderBy(x => x.Id).Skip(1)));
        }

        await db.SaveChangesAsync(ct);
        return (filled, left);
    }
}
