#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Contracts;
using Sigyll.Portal.Data;

namespace Sigyll.Portal.Services;

/// <summary>
/// Tells the CA what the portal's organizations, apps and people are called. The CA keeps each certificate with
/// the ids of who asked for it and shows these names beside them. Every order carries the names of its own
/// (<see cref="PortalDbContext.OrderOriginAsync"/>); this sends them all, shortly after the portal starts and from
/// time to time after, so a rename reaches certificates issued before it. Of people, only those a certificate can
/// name are sent: owners of apps, people who made a request, and holders of an ACME account.
/// </summary>
public sealed class PartyNames(IServiceScopeFactory scopes, ILogger<PartyNames> logger) : BackgroundService
{
    private static readonly TimeSpan FirstAfter = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan Every = TimeSpan.FromMinutes(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var wait = FirstAfter;
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(wait, stoppingToken).ContinueWith(_ => { }, CancellationToken.None);
            if (stoppingToken.IsCancellationRequested) return;
            wait = Every;
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                var names = await ReadAsync(scope.ServiceProvider.GetRequiredService<PortalDbContext>(), stoppingToken);
                var changed = await scope.ServiceProvider.GetRequiredService<CaApiClient>().SendPartyNamesAsync(names, stoppingToken);
                if (changed > 0)
                    logger.LogInformation("Names: the CA took {Changed} new or changed names of organizations, apps and people.", changed);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                // The CA may be down or older than this; orders still carry their own names.
                logger.LogWarning("Names: the CA did not take the portal's names this time ({Reason}); trying again later.", ex.Message);
            }
        }
    }

    /// <summary>Everything the CA is told, read from the portal's database.</summary>
    public static async Task<RaPartiesApiRequest> ReadAsync(PortalDbContext db, CancellationToken ct = default)
    {
        var organizations = await db.Organizations.AsNoTracking()
            .Select(o => new RaPartyName { Id = o.PublicId, Name = o.Name }).ToListAsync(ct);
        var clients = await db.ApiClients.AsNoTracking()
            .Select(c => new RaPartyName { Id = c.ClientId, Name = c.Name, OwnerId = c.OwnerUserId }).ToListAsync(ct);

        var accounts = (await db.ApiClients.Select(c => c.OwnerUserId).Distinct().ToListAsync(ct))
            .Concat(await db.CertificateRequests.Select(r => r.RequesterId).Distinct().ToListAsync(ct))
            .Concat(await db.AcmeAccounts.Where(a => a.UserId != null).Select(a => a.UserId!).Distinct().ToListAsync(ct))
            .Where(id => !string.IsNullOrEmpty(id)).Distinct().ToList();
        var people = await db.Users.AsNoTracking().Where(u => accounts.Contains(u.Id))
            .Select(u => new RaPartyName { Id = u.Id, Name = u.Email ?? u.UserName ?? "" }).ToListAsync(ct);

        return new RaPartiesApiRequest { Organizations = organizations, Clients = clients, People = people };
    }
}
