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
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Common.Services.Jobs;

/// <summary>
/// Scans all non-archived CA certificates and regenerates CRLs that are approaching
/// or past their NextUpdate. Runs on the schedule stored in the RecurringJobs table (default hourly).
/// </summary>
public class CrlAutoRenewalJob : IRecurringJobDefinition
{
    public const string Id = "crl-auto-renewal";

    public string JobId => Id;
    public string DefaultCron => "0 * * * *";

    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly CrlGenerationService _crlGenerationService;
    /// <summary>How long before a CRL's NextUpdate the job replaces it.</summary>
    public static readonly TimeSpan RenewalLead = TimeSpan.FromHours(24);

    private readonly ILogger<CrlAutoRenewalJob> _logger;
    private readonly PublishedFiles _publishedFiles;

    public CrlAutoRenewalJob(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        CrlGenerationService crlGenerationService,
        ILogger<CrlAutoRenewalJob> logger,
        PublishedFiles? publishedFiles = null)
    {
        _publishedFiles = publishedFiles ?? PublishedFiles.Unrestricted;
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _crlGenerationService = crlGenerationService;
        _logger = logger;
    }

    public async Task ExecuteAsync(CancellationToken ct)
    {
        await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var cas = await db.CaCertificates
            .Where(ca => !ca.IsArchived)
            .Include(ca => ca.Crls.Where(c => !c.IsArchived && c.SignatureValid))
            .ToListAsync(ct);

        foreach (var ca in cas)
        {
            await RestoreCertificateAsync(db, ca, ct);

            // Only generate CRLs for CAs that have a private key available
            if (ca.EncryptedPfxBytes == null && string.IsNullOrEmpty(ca.StoreProviderHint))
                continue;

            var latestCrl = ca.Crls
                .OrderByDescending(c => c.CrlNumber)
                .FirstOrDefault();

            // Renew if no CRL exists or NextUpdate is within 24 hours
            var needsRenewal = latestCrl == null
                || latestCrl.NextUpdate <= DateTime.UtcNow.Add(RenewalLead);

            if (!needsRenewal)
            {
                _logger.LogDebug("CRL for CA '{CaName}' (ID {CaId}) is current, republishing to filesystem", ca.Name, ca.Id);
                await RepublishAsync(ca, ct);
                continue;
            }

            _logger.LogInformation("CRL renewal needed for CA '{CaName}' (ID {CaId})", ca.Name, ca.Id);

            var result = await _crlGenerationService.GenerateCrlAsync(ca.Id, ct: ct);

            if (result.IsSuccess)
            {
                _logger.LogInformation(
                    "Auto-renewed CRL for CA '{CaName}', CRL #{CrlNumber}, {RevokedCount} revocations, next update {NextUpdate}",
                    ca.Name, result.CrlNumber, result.RevokedCount, result.NextUpdate);
            }
            else
            {
                _logger.LogWarning(
                    "CRL auto-renewal failed for CA '{CaName}': {Error}. Republishing existing CRL if available.", ca.Name, result.Error);
                await RepublishAsync(ca, ct);
            }
        }
    }

    /// <summary>Publishes the CA's current CRL again. When another instance has the CA's CRL in hand, that one publishes it
    /// and this job goes on with the other CAs.</summary>
    private async Task RepublishAsync(CaCertificate ca, CancellationToken ct)
    {
        try
        {
            await _crlGenerationService.PublishCrlAsync(ca.Id, ct);
        }
        catch (TimeoutException ex)
        {
            _logger.LogWarning(ex, "The CRL of CA '{CaName}' was not published again", ca.Name);
        }
    }

    /// <summary>
    /// Puts the CA's certificate back at each of its addresses where it is missing. Relying
    /// parties follow that address to build a chain, so it is kept up like the CRL.
    /// </summary>
    private async Task RestoreCertificateAsync(SigyllDbContext db, CaCertificate ca, CancellationToken ct)
    {
        try
        {
            await IssuerPublishing.EnsureAsync(db, _publishedFiles, ca, _logger, crl: false, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Could not check the published certificate of CA '{CaName}'", ca.Name);
        }
    }
}
