#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Publishing;

namespace Sigyll.Common.Services;

public record PublishResult(bool Success, int PublishedCount = 0, string? Error = null);

public class CertificatePublishingService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CertificatePublishingService> _logger;
    private readonly CrlGenerationService _crlGenService;
    private readonly PublishedFiles _publishedFiles;

    public CertificatePublishingService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CertificatePublishingService> logger,
        CrlGenerationService crlGenService,
        PublishedFiles? publishedFiles = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _crlGenService = crlGenService;
        _publishedFiles = publishedFiles ?? PublishedFiles.Unrestricted;
    }

    public async Task<PublishResult> PublishAiaCertificateAsync(int caId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.FindAsync([caId], ct);
        if (ca == null)
            return new PublishResult(false, Error: "CA certificate not found.");

        if (!await db.TrustDomainBaseUrls.AnyAsync(bu => bu.TrustDomainId == ca.TrustDomainId && bu.PublishingBasePath != null && bu.PublishingBasePath != "", ct))
            return new PublishResult(false, Error: "No publishing paths configured on this trust domain's base URLs.");

        // The CA's own certificate addresses say where it is looked for.
        var targets = await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Certificate, ct);
        if (targets.Count == 0)
            return new PublishResult(false, Error:
                $"CA '{ca.Name}' has no certificate address under a publishing location. Set one under Published addresses on the CA's page.");

        using var cert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
        var published = 0;
        foreach (var target in targets)
        {
            try
            {
                await _publishedFiles.WriteAsync(target.BasePath, target.Location.Folder, target.Location.FileName, cert.RawData, ct);
            }
            catch (PublishingPathException ex)
            {
                return new PublishResult(false, published, ex.Message);
            }
            published++;
        }

        return new PublishResult(true, published);
    }

    /// <summary>
    /// Puts the CA's certificate and current CRL wherever its addresses say and they are missing; a CA that has no
    /// CRL yet gets its first.
    /// </summary>
    public async Task EnsureIssuerPublishedAsync(int issuingCaId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.FindAsync([issuingCaId], ct);
        if (ca == null) return;

        var crlTargets = await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Crl, ct);
        if (crlTargets.Count > 0 && !await db.Crls.AnyAsync(c => c.CaCertificateId == issuingCaId && !c.IsArchived, ct))
            await _crlGenService.GenerateCrlAsync(issuingCaId);

        await IssuerPublishing.EnsureAsync(db, _publishedFiles, ca, _logger, ct: ct);
    }
}
