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

        using var cert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
        var baseUrls = await db.TrustDomainBaseUrls
            .Where(bu => bu.TrustDomainId == ca.TrustDomainId && bu.PublishingBasePath != null)
            .ToListAsync(ct);

        if (baseUrls.Count == 0)
            return new PublishResult(false, Error: "No publishing paths configured on this trust domain's base URLs.");

        var published = 0;
        foreach (var baseUrl in baseUrls)
        {
            if (string.IsNullOrEmpty(baseUrl.PublishingBasePath)) continue;

            try
            {
                await _publishedFiles.WriteAsync(baseUrl.PublishingBasePath, "certs", $"{ca.Name}.cer", cert.RawData, ct);
            }
            catch (PublishingPathException ex)
            {
                return new PublishResult(false, published, ex.Message);
            }
            published++;
        }

        return new PublishResult(true, published);
    }

    public async Task EnsureIssuerPublishedAsync(int issuingCaId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates.FindAsync([issuingCaId], ct);
        if (ca == null) return;

        var baseUrls = await db.TrustDomainBaseUrls
            .Where(bu => bu.TrustDomainId == ca.TrustDomainId && bu.PublishingBasePath != null)
            .ToListAsync(ct);

        if (baseUrls.Count == 0) return;

        using var cert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);

        foreach (var baseUrl in baseUrls)
        {
            if (string.IsNullOrEmpty(baseUrl.PublishingBasePath)) continue;

            if (!await _publishedFiles.ExistsAsync(baseUrl.PublishingBasePath, "certs", $"{ca.Name}.cer", ct))
                await _publishedFiles.WriteAsync(baseUrl.PublishingBasePath, "certs", $"{ca.Name}.cer", cert.RawData, ct);

            if (!await _publishedFiles.ExistsAsync(baseUrl.PublishingBasePath, "crls", $"{ca.Name}.crl", ct))
            {
                await _crlGenService.GenerateCrlAsync(issuingCaId);
            }
        }
    }
}
