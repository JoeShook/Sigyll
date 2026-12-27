#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Downloads;
using Sigyll.Common.Services.Tefca;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The safe download URLs over PostgreSQL with the Flyway schema, in the CA as it starts in production: the table
/// takes what the service stores, and the downloader the host builds obeys the list.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class SafeDownloadPostgresTests(SigyllApp app)
{
    private Task<T> AsAdminAsync<T>(Func<IServiceProvider, Task<T>> work) => app.WithServicesAsync(async services =>
    {
        services.GetRequiredService<OperatorContext>().RunAs(OperatorIdentity.System("safe-download-tests", Permission.View, Permission.Administer));
        return await work(services);
    });

    [Fact]
    public async Task AListedUrl_IsStoredOnce_Recorded_AndRemoved()
    {
        // A host of this run's own, so runs sharing the database do not meet.
        var url = $"https://pki-{Guid.NewGuid():N}.example.test/files/";

        var added = await AsAdminAsync(s => s.GetRequiredService<SafeDownloadService>().AddAsync(url.ToUpperInvariant().Replace("/FILES/", "/files")));
        added.Error.ShouldBeNull();
        added.Listed!.Url.ShouldBe(url);
        (await AsAdminAsync(s => s.GetRequiredService<SafeDownloadService>().AddAsync(url))).Error.ShouldBe($"{url} is already listed.");

        // The schema itself keeps a URL from standing twice.
        await AsAdminAsync(async s =>
        {
            await using var db = await s.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
            db.SafeDownloadUrls.Add(new SafeDownloadUrl { Url = url, CreatedBy = "test", CreatedAt = DateTime.UtcNow });
            await Should.ThrowAsync<DbUpdateException>(() => db.SaveChangesAsync());
            return 0;
        });

        var listed = await AsAdminAsync(s => s.GetRequiredService<SafeDownloadService>().GetAllAsync());
        var stored = listed.Single(u => u.Url == url);
        stored.CreatedBy.ShouldBe("safe-download-tests");
        stored.CreatedAt.ShouldBeGreaterThan(DateTime.UtcNow.AddMinutes(-5));

        await AsAdminAsync(async s =>
        {
            await s.GetRequiredService<SafeDownloadService>().RemoveAsync(stored.Id);
            return 0;
        });
        (await AsAdminAsync(s => s.GetRequiredService<SafeDownloadService>().GetAllAsync())).ShouldNotContain(u => u.Url == url);

        var actions = await AsAdminAsync(async s =>
        {
            await using var db = await s.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
            return await db.AuditEvents.Where(e => e.EntityType == "SafeDownloadUrl" && e.EntityName == url)
                .OrderBy(e => e.Id).Select(e => e.Action).ToListAsync();
        });
        actions.ShouldBe([AuditActions.SafeDownloadUrlAdded, AuditActions.SafeDownloadUrlRemoved]);
    }

    [Fact]
    public async Task TheHostsDownloaderAndTefcaProbe_RefuseAnAddressThatIsNotListed()
    {
        var address = $"http://unlisted-{Guid.NewGuid():N}.example.test/crls/a.crl";

        var download = await AsAdminAsync(s => s.GetRequiredService<SafeDownloader>().GetAsync(address));
        download.Status.ShouldBe(SafeDownloadStatus.NotListed);
        download.Problem!.ShouldContain("not under a safe download URL");

        var probed = await AsAdminAsync(s => s.GetRequiredService<IUrlReachabilityProbe>().ProbeAsync(new Uri(address)));
        probed!.ShouldContain("not under a safe download URL");
    }
}
