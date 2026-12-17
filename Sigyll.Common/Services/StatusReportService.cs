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
using Sigyll.Common.Security;
using Sigyll.Contracts;

namespace Sigyll.Common.Services;

/// <summary>
/// Builds the <see cref="StatusReport"/> a read-only client asks for. It reads what the dashboard
/// reads, so the two agree, and the caller needs the same permission (View).
/// </summary>
public class StatusReportService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly DashboardService _dashboard;
    private readonly IOperatorContext _operator;

    public StatusReportService(
        IDbContextFactory<SigyllDbContext> dbFactory, DashboardService dashboard, IOperatorContext operatorContext)
    {
        _dbFactory = dbFactory;
        _dashboard = dashboard;
        _operator = operatorContext;
    }

    public async Task<StatusReport> GetAsync(CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        var dashboard = await _dashboard.GetDashboardAsync(ct);
        var now = DateTime.UtcNow;
        var build = BuildInfo.Current;

        var report = new StatusReport
        {
            Version = build.Version,
            Revision = build.Revision,
            StartedUtc = build.StartedUtc,
            GeneratedUtc = now,
            TrustDomainCount = dashboard.TrustDomainCount,
            CaCertificateCount = dashboard.CaCertCount,
            IssuedCertificateCount = dashboard.IssuedCertCount,
            RevokedCertificateCount = dashboard.RevokedCertCount,
            TrustDomains = dashboard.TrustDomainSummaries.Select(t => new StatusTrustDomain
            {
                Id = t.Id,
                Name = t.Name,
                CaCount = t.CaCount,
                IssuedCount = t.IssuedCount,
                ExpiredCount = t.TotalExpired,
                ExpiringCount = t.TotalExpiring,
                OverdueCrlCount = t.OverdueCrlCount,
                Healthy = t.IsHealthy,
            }).ToList(),
            ExpiringCertificates = dashboard.ExpiringCerts.Select(ToCertificate).ToList(),
            ExpiredCertificates = dashboard.ExpiredCerts.Select(ToCertificate).ToList(),
        };

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        // The newest CRL of each CA, as the dashboard picks it: re-signing leaves the earlier ones behind.
        var crls = await db.Crls
            .Where(c => !c.IsArchived && !c.CaCertificate.IsArchived)
            .Where(c => !c.CaCertificate.Crls.Any(newer => !newer.IsArchived && newer.ThisUpdate > c.ThisUpdate))
            .Select(c => new StatusCrl
            {
                CaName = c.CaCertificate.Name,
                TrustDomainName = c.CaCertificate.TrustDomain.Name,
                Number = c.CrlNumber,
                ThisUpdateUtc = c.ThisUpdate,
                NextUpdateUtc = c.NextUpdate,
            })
            .ToListAsync(ct);
        foreach (var crl in crls)
            crl.Overdue = crl.NextUpdateUtc < now;
        report.Crls = crls.OrderBy(c => c.NextUpdateUtc).ToList();

        report.Jobs = (await db.RecurringJobs.OrderBy(j => j.Id).ToListAsync(ct))
            .Select(j => new StatusJob
            {
                Id = j.Id,
                Cron = j.Cron,
                Enabled = j.Enabled,
                LastRunUtc = j.LastRunAt,
                NextRunUtc = j.NextRunAt,
                LastResult = j.LastResult,
                LastRunFailed = !string.IsNullOrEmpty(j.LastError),
            }).ToList();

        return report;
    }

    private static StatusCertificate ToCertificate(Sigyll.Common.ViewModels.CertRow row) => new()
    {
        Name = row.Name,
        Subject = row.Subject,
        Kind = row.CertType,
        TrustDomainName = row.TrustDomainName,
        NotAfterUtc = row.NotAfter,
        DaysRemaining = row.DaysRemaining,
    };
}
