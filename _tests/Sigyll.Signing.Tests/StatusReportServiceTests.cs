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
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;

namespace Sigyll.Signing.Tests;

public class StatusReportServiceTests
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory = new TestDbContextFactory();

    private StatusReportService CreateService() =>
        new(_dbFactory, new DashboardService(_dbFactory, TestOperators.Full, NullLogger<DashboardService>.Instance),
            TestOperators.Full);

    [Fact]
    public async Task AnEmptySigyll_ReportsItsBuildAndNothingElse()
    {
        var report = await CreateService().GetAsync();

        report.Version.ShouldBe(BuildInfo.Current.Version);
        report.TrustDomainCount.ShouldBe(0);
        report.TrustDomains.ShouldBeEmpty();
        report.Crls.ShouldBeEmpty();
        report.Jobs.ShouldBeEmpty();
    }

    [Fact]
    public async Task EachCa_ReportsItsNewestCrlOnly()
    {
        var caId = await SeedCaAsync();
        var now = DateTime.UtcNow;
        await AddCrlAsync(caId, 1, now.AddDays(-14), now.AddDays(-7));
        await AddCrlAsync(caId, 2, now.AddDays(-1), now.AddDays(6));

        var report = await CreateService().GetAsync();

        var crl = report.Crls.ShouldHaveSingleItem();
        crl.Number.ShouldBe(2);
        crl.CaName.ShouldBe("Status-CA");
        crl.TrustDomainName.ShouldBe("Status Domain");
        crl.Overdue.ShouldBeFalse();
    }

    [Fact]
    public async Task ANewestCrlPastItsNextUpdate_IsOverdue()
    {
        var caId = await SeedCaAsync();
        var now = DateTime.UtcNow;
        await AddCrlAsync(caId, 5, now.AddDays(-9), now.AddDays(-2));

        var report = await CreateService().GetAsync();

        report.Crls.ShouldHaveSingleItem().Overdue.ShouldBeTrue();
    }

    [Fact]
    public async Task Jobs_ReportTheirLastOutcome()
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.RecurringJobs.Add(new RecurringJob { Id = "crl-renewal", Cron = "0 * * * *", LastResult = "Renewed 2" });
            db.RecurringJobs.Add(new RecurringJob { Id = "broken", Cron = "0 0 * * *", LastError = "It failed" });
            await db.SaveChangesAsync();
        }

        var report = await CreateService().GetAsync();

        report.Jobs.Count.ShouldBe(2);
        report.Jobs.Single(j => j.Id == "crl-renewal").LastRunFailed.ShouldBeFalse();
        report.Jobs.Single(j => j.Id == "broken").LastRunFailed.ShouldBeTrue();
    }

    [Fact]
    public async Task AnOperatorWhoMayNotView_GetsNoReport()
    {
        var service = new StatusReportService(_dbFactory,
            new DashboardService(_dbFactory, TestOperators.Full, NullLogger<DashboardService>.Instance),
            TestOperators.Anonymous);

        await Should.ThrowAsync<Sigyll.Common.Security.OperatorAccessDeniedException>(() => service.GetAsync());
    }

    private async Task<int> SeedCaAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        var trustDomain = new TrustDomain { Name = "Status Domain", Enabled = true };
        db.TrustDomains.Add(trustDomain);
        await db.SaveChangesAsync();
        var ca = new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            Name = "Status-CA",
            Subject = "CN=Status CA",
            X509CertificatePem = "",
            Thumbprint = "00",
            NotBefore = DateTime.UtcNow.AddDays(-30),
            NotAfter = DateTime.UtcNow.AddYears(5),
        };
        db.CaCertificates.Add(ca);
        await db.SaveChangesAsync();
        return ca.Id;
    }

    private async Task AddCrlAsync(int caId, long number, DateTime thisUpdate, DateTime nextUpdate)
    {
        await using var db = _dbFactory.CreateDbContext();
        db.Crls.Add(new Crl
        {
            CaCertificateId = caId,
            CrlNumber = number,
            ThisUpdate = thisUpdate,
            NextUpdate = nextUpdate,
            SignatureAlgorithm = "sha256RSA",
            SignatureValid = true,
        });
        await db.SaveChangesAsync();
    }
}
