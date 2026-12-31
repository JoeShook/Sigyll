#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Downloads;
using Sigyll.Common.Services.Pqc;
using BcX509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace Sigyll.Common.Services;

public class ChainValidationService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly SafeDownloader _downloader;
    private readonly ILogger<ChainValidationService> _logger;

    public ChainValidationService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        IHttpClientFactory httpClientFactory,
        ILogger<ChainValidationService> logger,
        SafeDownloader? downloader = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _downloader = downloader ?? new SafeDownloader(
            dbFactory, httpClientFactory, Microsoft.Extensions.Logging.Abstractions.NullLogger<SafeDownloader>.Instance);
        _logger = logger;
    }

    /// <summary>
    /// Classical verification first. When BouncyCastle does not know the OID, fall back to
    /// ML-DSA, SLH-DSA, or composite ML-DSA verification.
    /// </summary>
    private static bool SignatureVerifies(BcX509Certificate subject, BcX509Certificate issuer)
    {
        try
        {
            subject.Verify(issuer.GetPublicKey());
            return true;
        }
        catch
        {
            return PqcCertificateVerifier.TryVerify(subject.GetEncoded(), issuer.GetEncoded()) == true;
        }
    }

    /// <summary>How long a CRL download (or its failure) is reused before the URL is fetched again.</summary>
    private static readonly TimeSpan CrlReuse = TimeSpan.FromMinutes(5);

    /// <summary>Recent CRL downloads by URL, shared across validations and circuits.</summary>
    private static readonly ConcurrentDictionary<string, (DateTime At, Lazy<Task<SafeDownload>> Download)> RecentCrls = new();

    /// <summary>
    /// Validates all certificates in a trustDomain in one pass (parses CAs once).
    /// A CA without a current stored CRL is checked against the CRL its CDP points to; each URL is downloaded once
    /// and reused for a few minutes, so a tree of many certificates (rendered twice, prerendered then interactive)
    /// doesn't fetch it per certificate and chain link.
    /// Returns a dictionary keyed by thumbprint.
    /// </summary>
    public async Task<Dictionary<string, ChainValidationResult>> ValidateTrustDomainAsync(
        int trustDomainId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var allCas = await db.CaCertificates
            .Where(c => c.TrustDomainId == trustDomainId)
            .Include(c => c.IssuedCertificates)
            .ToListAsync(ct);

        var allCrls = await db.Crls
            .Where(c => c.CaCertificate.TrustDomainId == trustDomainId)
            .Include(c => c.Revocations)
            .ToListAsync(ct);

        // Parse all CA certs once — the expensive part
        var parser = new X509CertificateParser();
        var bcCas = new List<(CaCertificate entity, BcX509Certificate bcCert)>();
        foreach (var ca in allCas)
        {
            try
            {
                using var dotNetCa = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
                var bcCa = parser.ReadCertificate(dotNetCa.RawData);
                bcCas.Add((ca, bcCa));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Cannot parse CA certificate {Name}", ca.Name);
            }
        }

        // Build list of all certs to validate
        var validationTasks = new List<(string Thumbprint, Task<ChainValidationResult> Task)>();

        foreach (var ca in allCas)
        {
            validationTasks.Add((ca.Thumbprint, ValidateChainInternal(
                ca.X509CertificatePem, ca.Name, bcCas, allCrls, skipOnlineCrl: false, ct)));
        }

        foreach (var ca in allCas)
        {
            foreach (var issued in ca.IssuedCertificates)
            {
                validationTasks.Add((issued.Thumbprint, ValidateChainInternal(
                    issued.X509CertificatePem, issued.Name, bcCas, allCrls, skipOnlineCrl: false, ct)));
            }
        }

        // Run all validations in parallel (CRL downloads happen concurrently)
        await Task.WhenAll(validationTasks.Select(t => t.Task));

        var results = new Dictionary<string, ChainValidationResult>();
        foreach (var (thumbprint, task) in validationTasks)
        {
            results[thumbprint] = task.Result;
        }

        return results;
    }

    public async Task<ChainValidationResult> ValidateCaCertificateAsync(
        int caCertificateId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var caCert = await db.CaCertificates
            .Include(c => c.TrustDomain)
            .FirstOrDefaultAsync(c => c.Id == caCertificateId, ct);

        if (caCert == null)
            return ChainValidationResult.Failed("Certificate not found");

        var allCas = await db.CaCertificates
            .Where(c => c.TrustDomainId == caCert.TrustDomainId)
            .ToListAsync(ct);

        var allCrls = await db.Crls
            .Where(c => c.CaCertificate.TrustDomainId == caCert.TrustDomainId)
            .Include(c => c.Revocations)
            .ToListAsync(ct);

        return await ValidateChainAsync(caCert.X509CertificatePem, caCert.Name, allCas, allCrls, ct);
    }

    public async Task<ChainValidationResult> ValidateIssuedCertificateAsync(
        int issuedCertificateId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var issued = await db.IssuedCertificates
            .Include(i => i.IssuingCaCertificate)
                .ThenInclude(ca => ca.TrustDomain)
            .FirstOrDefaultAsync(i => i.Id == issuedCertificateId, ct);

        if (issued == null)
            return ChainValidationResult.Failed("Certificate not found");

        var trustDomainId = issued.IssuingCaCertificate.TrustDomainId;

        var allCas = await db.CaCertificates
            .Where(c => c.TrustDomainId == trustDomainId)
            .ToListAsync(ct);

        var allCrls = await db.Crls
            .Where(c => c.CaCertificate.TrustDomainId == trustDomainId)
            .Include(c => c.Revocations)
            .ToListAsync(ct);

        return await ValidateChainAsync(issued.X509CertificatePem, issued.Name, allCas, allCrls, ct);
    }

    /// <summary>
    /// Validates a certificate chain using only online resolution (CDP for CRLs, AIA for
    /// intermediate certs). The only data used from the database is the root CA trust anchor(s)
    /// for the trustDomain. This simulates how an external relying party would validate the chain.
    /// </summary>
    public async Task<ChainValidationResult> ValidateOnlineAsync(
        string leafPem, string leafName, int trustDomainId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        // Only load root CAs as trust anchors
        var rootCas = await db.CaCertificates
            .Where(c => c.TrustDomainId == trustDomainId && c.ParentId == null)
            .ToListAsync(ct);

        if (rootCas.Count == 0)
            return ChainValidationResult.Failed("No root CA trust anchors found in this trust domain");

        var parser = new X509CertificateParser();

        // Parse root CAs
        var trustedRoots = new List<(CaCertificate entity, BcX509Certificate bcCert)>();
        foreach (var root in rootCas)
        {
            try
            {
                using var dotNetCa = X509Certificate2.CreateFromPem(root.X509CertificatePem);
                var bcCa = parser.ReadCertificate(dotNetCa.RawData);
                trustedRoots.Add((root, bcCa));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Cannot parse root CA certificate {Name}", root.Name);
            }
        }

        // Parse the leaf
        BcX509Certificate bcLeaf;
        try
        {
            using var dotNetLeaf = X509Certificate2.CreateFromPem(leafPem);
            bcLeaf = parser.ReadCertificate(dotNetLeaf.RawData);
        }
        catch (Exception ex)
        {
            return ChainValidationResult.Failed($"Cannot parse certificate: {ex.Message}");
        }

        // Walk the chain, resolving intermediates via AIA and CRLs via CDP
        var chainLinks = new List<ChainLink>();
        var resolvedCas = new List<(CaCertificate entity, BcX509Certificate bcCert)>(trustedRoots);
        var current = bcLeaf;
        var currentName = leafName;
        var visited = new HashSet<string>();
        bool reachedRoot = false;
        const int maxDepth = 10;

        for (int depth = 0; depth < maxDepth; depth++)
        {
            var thumbprint = Convert.ToHexString(current.GetEncoded().Take(20).ToArray());
            if (!visited.Add(thumbprint))
            {
                chainLinks.Add(ChainLink.Problem(currentName, current, "Circular chain detected"));
                break;
            }

            var link = new ChainLink
            {
                Name = currentName,
                Subject = current.SubjectDN.ToString(),
                Issuer = current.IssuerDN.ToString()
            };
            DescribeKey(link, current);

            // Check time validity
            var now = DateTime.UtcNow;
            if (now < current.NotBefore.ToUniversalTime())
                link.Problems.Add("Not yet valid (NotBefore is in the future)");
            if (now > current.NotAfter.ToUniversalTime())
                link.Problems.Add($"Expired (NotAfter: {current.NotAfter:yyyy-MM-dd})");

            // Check basic constraints for non-leaf certs
            if (depth > 0)
            {
                var basicConstraints = current.GetBasicConstraints();
                if (basicConstraints < 0)
                    link.Problems.Add("Not a CA (BasicConstraints CA=false or missing)");
            }

            // Self-signed root
            if (current.IssuerDN.Equivalent(current.SubjectDN))
            {
                try
                {
                    if (!SignatureVerifies(current, current))
                        throw new InvalidOperationException("Self-signature verification failed");
                    link.SignatureValid = true;
                }
                catch
                {
                    link.Problems.Add("Self-signature verification failed");
                    link.SignatureValid = false;
                }

                var matchedRoot = trustedRoots.FirstOrDefault(ca => IsSameAnchor(ca.bcCert, current));
                if (matchedRoot.entity != null)
                {
                    link.IsTrustAnchor = true;
                    reachedRoot = true;
                }
                else
                {
                    link.Problems.Add("Root CA not found in trust domain trust store");
                }

                chainLinks.Add(link);
                break;
            }

            // Find issuer in already-resolved certs
            BcX509Certificate? issuerBc = null;
            string? issuerName = null;

            foreach (var (caEntity, caCert) in resolvedCas)
            {
                if (MatchesKeyIdentifiers(current, caCert) || caCert.SubjectDN.Equivalent(current.IssuerDN))
                {
                    try
                    {
                        if (!SignatureVerifies(current, caCert))
                            throw new InvalidOperationException();
                        issuerBc = caCert;
                        issuerName = caEntity.Name;
                        link.SignatureValid = true;
                        break;
                    }
                    catch { }
                }
            }

            // If issuer not found locally, try to resolve via AIA
            if (issuerBc == null)
            {
                var aiaResult = await ResolveIssuerViaAiaAsync(current, ct);
                if (aiaResult != null)
                {
                    issuerBc = aiaResult.Value.bcCert;
                    issuerName = aiaResult.Value.bcCert.SubjectDN.ToString();
                    link.AiaResolved = true;
                    link.AiaResolvedUrl = aiaResult.Value.url;

                    // Add to resolved set so deeper links can find it
                    resolvedCas.Add((new CaCertificate { Name = issuerName }, aiaResult.Value.bcCert));

                    try
                    {
                        if (!SignatureVerifies(current, issuerBc))
                            throw new InvalidOperationException();
                        link.SignatureValid = true;
                    }
                    catch
                    {
                        link.SignatureValid = false;
                        link.Problems.Add("Signature verification against AIA-resolved issuer failed");
                    }
                }
            }

            if (issuerBc == null)
            {
                link.SignatureValid = false;
                link.Problems.Add("Issuer not found — no AIA extension or AIA download failed");
                chainLinks.Add(link);
                break;
            }

            // Check CRL revocation online only — must happen after issuer resolution
            // because the CRL signature is verified against the issuer's public key
            await CheckCrlRevocationOnlineAsync(current, link, resolvedCas, ct);

            chainLinks.Add(link);
            current = issuerBc;
            currentName = issuerName ?? issuerBc.SubjectDN.ToString();
        }

        // A mixed post-quantum chain is still cryptographically valid, so it is a warning, not a problem.
        var isValid = reachedRoot && chainLinks.All(l => l.Problems.Count == 0);

        return new ChainValidationResult
        {
            IsValid = isValid,
            ReachedTrustAnchor = reachedRoot,
            ChainLinks = chainLinks,
            Warnings = MarkMixedPqcChain(chainLinks),
        };
    }

    /// <summary>
    /// Online-only validation entry point for a CA certificate by ID.
    /// </summary>
    public async Task<ChainValidationResult> ValidateCaCertificateOnlineAsync(
        int caCertificateId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var caCert = await db.CaCertificates.FindAsync(new object[] { caCertificateId }, ct);
        if (caCert == null) return ChainValidationResult.Failed("Certificate not found");
        return await ValidateOnlineAsync(caCert.X509CertificatePem, caCert.Name, caCert.TrustDomainId, ct);
    }

    /// <summary>
    /// Online-only validation entry point for an issued certificate by ID.
    /// </summary>
    public async Task<ChainValidationResult> ValidateIssuedCertificateOnlineAsync(
        int issuedCertificateId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var issued = await db.IssuedCertificates
            .Include(i => i.IssuingCaCertificate)
            .FirstOrDefaultAsync(i => i.Id == issuedCertificateId, ct);
        if (issued == null) return ChainValidationResult.Failed("Certificate not found");
        return await ValidateOnlineAsync(issued.X509CertificatePem, issued.Name,
            issued.IssuingCaCertificate.TrustDomainId, ct);
    }

    public async Task<ChainValidationResult> ValidateChainAsync(
        string leafPem,
        string leafName,
        List<CaCertificate> trustDomainCas,
        List<Crl> trustDomainCrls,
        CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        return await ValidateChainAsync(leafPem, leafName, trustDomainCas, trustDomainCrls,
            skipOnlineCrl: false, ct);
    }

    public async Task<ChainValidationResult> ValidateChainAsync(
        string leafPem,
        string leafName,
        List<CaCertificate> trustDomainCas,
        List<Crl> trustDomainCrls,
        bool skipOnlineCrl,
        CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        var parser = new X509CertificateParser();
        var bcCas = new List<(CaCertificate entity, BcX509Certificate bcCert)>();
        foreach (var ca in trustDomainCas)
        {
            try
            {
                using var dotNetCa = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
                var bcCa = parser.ReadCertificate(dotNetCa.RawData);
                bcCas.Add((ca, bcCa));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Cannot parse CA certificate {Name}", ca.Name);
            }
        }

        return await ValidateChainInternal(leafPem, leafName, bcCas, trustDomainCrls, skipOnlineCrl, ct);
    }

    private async Task<ChainValidationResult> ValidateChainInternal(
        string leafPem,
        string leafName,
        List<(CaCertificate entity, BcX509Certificate bcCert)> bcCas,
        List<Crl> trustDomainCrls,
        bool skipOnlineCrl,
        CancellationToken ct)
    {
        var parser = new X509CertificateParser();
        var chainLinks = new List<ChainLink>();

        BcX509Certificate bcLeaf;
        try
        {
            using var dotNetLeaf = X509Certificate2.CreateFromPem(leafPem);
            bcLeaf = parser.ReadCertificate(dotNetLeaf.RawData);
        }
        catch (Exception ex)
        {
            return ChainValidationResult.Failed($"Cannot parse certificate: {ex.Message}");
        }

        var current = bcLeaf;
        var currentName = leafName;
        var visited = new HashSet<string>();
        bool reachedRoot = false;
        const int maxDepth = 10;

        for (int depth = 0; depth < maxDepth; depth++)
        {
            var thumbprint = Convert.ToHexString(current.GetEncoded().Take(20).ToArray());
            if (!visited.Add(thumbprint))
            {
                chainLinks.Add(ChainLink.Problem(currentName, current, "Circular chain detected"));
                break;
            }

            var link = new ChainLink
            {
                Name = currentName,
                Subject = current.SubjectDN.ToString(),
                Issuer = current.IssuerDN.ToString()
            };
            DescribeKey(link, current);

            // Check time validity
            var now = DateTime.UtcNow;
            if (now < current.NotBefore.ToUniversalTime())
                link.Problems.Add("Not yet valid (NotBefore is in the future)");
            if (now > current.NotAfter.ToUniversalTime())
                link.Problems.Add($"Expired (NotAfter: {current.NotAfter:yyyy-MM-dd})");

            // Check basic constraints for non-leaf certs
            if (depth > 0)
            {
                var basicConstraints = current.GetBasicConstraints();
                if (basicConstraints < 0)
                    link.Problems.Add("Not a CA (BasicConstraints CA=false or missing)");
            }

            // Check CRL revocation (skip for self-signed roots)
            if (!current.IssuerDN.Equivalent(current.SubjectDN))
            {
                await CheckCrlRevocationAsync(current, link, bcCas, trustDomainCrls, skipOnlineCrl, ct);
            }

            // Self-signed root
            if (current.IssuerDN.Equivalent(current.SubjectDN))
            {
                try
                {
                    if (!SignatureVerifies(current, current))
                        throw new InvalidOperationException("Self-signature verification failed");
                    link.SignatureValid = true;
                }
                catch
                {
                    link.Problems.Add("Self-signature verification failed");
                    link.SignatureValid = false;
                }

                var matchedRoot = bcCas.FirstOrDefault(ca => IsSameAnchor(ca.bcCert, current));
                if (matchedRoot.entity != null)
                {
                    link.IsTrustAnchor = true;
                    reachedRoot = true;
                }
                else
                {
                    link.Problems.Add("Root CA not found in trust domain trust store");
                }

                chainLinks.Add(link);
                break;
            }

            // Find issuer by AKI/SKI
            BcX509Certificate? issuerBc = null;
            CaCertificate? issuerEntity = null;

            foreach (var (caEntity, caCert) in bcCas)
            {
                if (MatchesKeyIdentifiers(current, caCert))
                {
                    try
                    {
                        if (!SignatureVerifies(current, caCert))
                            throw new InvalidOperationException();
                        issuerBc = caCert;
                        issuerEntity = caEntity;
                        link.SignatureValid = true;
                        break;
                    }
                    catch { }
                }
            }

            // Fallback: DN match
            if (issuerBc == null)
            {
                foreach (var (caEntity, caCert) in bcCas)
                {
                    if (caCert.SubjectDN.Equivalent(current.IssuerDN))
                    {
                        try
                        {
                            if (!SignatureVerifies(current, caCert))
                                throw new InvalidOperationException();
                            issuerBc = caCert;
                            issuerEntity = caEntity;
                            link.SignatureValid = true;
                            break;
                        }
                        catch { }
                    }
                }
            }

            if (issuerBc == null)
            {
                link.SignatureValid = false;
                link.Problems.Add("Issuer not found in trust domain — chain is incomplete");
                chainLinks.Add(link);
                break;
            }

            chainLinks.Add(link);
            current = issuerBc;
            currentName = issuerEntity?.Name ?? issuerBc.SubjectDN.ToString();
        }

        // A mixed post-quantum chain is still cryptographically valid, so it is a warning, not a problem.
        var isValid = reachedRoot && chainLinks.All(l => l.Problems.Count == 0);

        return new ChainValidationResult
        {
            IsValid = isValid,
            ReachedTrustAnchor = reachedRoot,
            ChainLinks = chainLinks,
            Warnings = MarkMixedPqcChain(chainLinks),
        };
    }

    /// <summary>
    /// Whether the root a chain ends in is the stored one: a trust anchor is a name and a key (RFC 5280 section 6.1.1),
    /// and anyone can make a root with the name alone. A root signed again with the same key is still that anchor.
    /// </summary>
    private static bool IsSameAnchor(BcX509Certificate stored, BcX509Certificate root) =>
        stored.SubjectDN.Equivalent(root.SubjectDN)
        && stored.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded().AsSpan()
            .SequenceEqual(root.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded());

    private async Task CheckCrlRevocationAsync(
        BcX509Certificate cert,
        ChainLink link,
        List<(CaCertificate entity, BcX509Certificate bcCert)> bcCas,
        List<Crl> trustDomainCrls,
        bool skipOnlineCrl,
        CancellationToken ct)
    {
        // Find issuer
        (CaCertificate entity, BcX509Certificate bcCert)? issuerCa = null;
        foreach (var ca in bcCas)
        {
            if (MatchesKeyIdentifiers(cert, ca.bcCert) || ca.bcCert.SubjectDN.Equivalent(cert.IssuerDN))
            {
                try
                {
                    cert.Verify(ca.bcCert.GetPublicKey());
                    issuerCa = ca;
                    break;
                }
                catch { }
            }
        }

        if (issuerCa == null)
        {
            link.CrlStatus = CrlCheckStatus.IssuerNotFound;
            return;
        }

        // Try stored CRLs first
        var storedCrls = trustDomainCrls
            .Where(c => c.CaCertificateId == issuerCa.Value.entity.Id && c.SignatureValid)
            .OrderByDescending(c => c.CrlNumber)
            .ToList();

        if (storedCrls.Count > 0)
        {
            var latestCrl = storedCrls[0];
            var now = DateTime.UtcNow;

            if (now <= latestCrl.NextUpdate)
            {
                CheckRevocationInCrl(cert, link, latestCrl, CrlSource.Stored);
                return;
            }

            _logger.LogInformation("Stored CRL #{Number} expired, attempting online resolution", latestCrl.CrlNumber);
        }

        if (skipOnlineCrl)
        {
            if (storedCrls.Count > 0)
            {
                link.CrlStatus = CrlCheckStatus.CrlExpired;
                link.Problems.Add($"CRL #{storedCrls[0].CrlNumber} expired (online check skipped)");
            }
            else
            {
                link.CrlStatus = CrlCheckStatus.NoCrlAvailable;
            }
            return;
        }

        var cdpUrls = ExtractCdpUrls(cert);
        if (cdpUrls.Count == 0)
        {
            if (storedCrls.Count > 0)
            {
                link.CrlStatus = CrlCheckStatus.CrlExpired;
                link.Problems.Add($"CRL #{storedCrls[0].CrlNumber} expired (NextUpdate: {storedCrls[0].NextUpdate:yyyy-MM-dd}), no CDP URL to fetch fresh CRL");
            }
            else
            {
                link.CrlStatus = CrlCheckStatus.NoCrlAvailable;
                link.Problems.Add("No CRL available and no CDP extension for online resolution");
            }
            return;
        }

        var downloads = new List<SafeDownload>();
        foreach (var url in cdpUrls)
        {
            try
            {
                var download = await RecentCrlAsync(url, ct);
                downloads.Add(download);
                if (download.Bytes is not { } crlBytes) continue;

                var crlParser = new X509CrlParser();
                var downloadedCrl = crlParser.ReadCrl(crlBytes);

                try
                {
                    downloadedCrl.Verify(issuerCa.Value.bcCert.GetPublicKey());
                }
                catch
                {
                    _logger.LogWarning("Downloaded CRL from {Url} failed signature verification", url);
                    continue;
                }

                var now = DateTime.UtcNow;
                if (now < downloadedCrl.ThisUpdate.ToUniversalTime())
                {
                    _logger.LogWarning("Downloaded CRL from {Url} has ThisUpdate in the future", url);
                    continue;
                }

                if (downloadedCrl.NextUpdate.HasValue && now > downloadedCrl.NextUpdate.Value.ToUniversalTime())
                {
                    _logger.LogWarning("Downloaded CRL from {Url} is expired", url);
                }

                long crlNumber = 0;
                var crlNumExt = downloadedCrl.GetExtensionValue(X509Extensions.CrlNumber);
                if (crlNumExt != null)
                {
                    var asn1Num = Org.BouncyCastle.X509.Extension.X509ExtensionUtilities
                        .FromExtensionValue(crlNumExt);
                    crlNumber = DerInteger.GetInstance(asn1Num).LongValueExact;
                }

                var isRevoked = downloadedCrl.IsRevoked(cert);

                if (isRevoked)
                {
                    link.CrlStatus = CrlCheckStatus.Revoked;
                    link.CrlSource = CrlSource.Downloaded;
                    link.CrlSourceUrl = url;

                    var entry = downloadedCrl.GetRevokedCertificate(cert.SerialNumber);
                    var reason = GetRevocationReason(entry);
                    link.Problems.Add($"REVOKED on {entry?.RevocationDate:yyyy-MM-dd} — {reason} (CRL #{crlNumber} from {url})");
                }
                else
                {
                    link.CrlStatus = CrlCheckStatus.Good;
                    link.CrlSource = CrlSource.Downloaded;
                    link.CrlSourceUrl = url;
                }

                _logger.LogInformation("Resolved CRL #{Number} from {Url} for revocation check", crlNumber, url);
                return;
            }
            catch (Exception ex) when (IsUnreachable(ex))
            {
                _logger.LogWarning("Could not download the CRL from {Url}: {Reason}", url, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to download/parse CRL from {Url}", url);
            }
        }

        if (storedCrls.Count > 0)
        {
            var expiredCrl = storedCrls[0];
            link.CrlStatus = CrlCheckStatus.CrlExpired;
            link.Problems.Add(CrlNotDownloaded($"CRL #{expiredCrl.CrlNumber} expired, and no newer one came from", cdpUrls, downloads));
        }
        else
        {
            link.CrlStatus = CrlCheckStatus.CrlFetchFailed;
            link.Problems.Add(CrlNotDownloaded("CRL download failed from", cdpUrls, downloads));
        }
    }

    /// <summary>
    /// Checks CRL revocation using only online CDP URLs — does not consult stored CRLs.
    /// </summary>
    private async Task CheckCrlRevocationOnlineAsync(
        BcX509Certificate cert,
        ChainLink link,
        List<(CaCertificate entity, BcX509Certificate bcCert)> resolvedCas,
        CancellationToken ct)
    {
        if (cert.IssuerDN.Equivalent(cert.SubjectDN))
            return; // Self-signed root — no CRL check needed

        // Find issuer for signature verification of the CRL
        BcX509Certificate? issuerBcCert = null;
        foreach (var (_, caCert) in resolvedCas)
        {
            if (MatchesKeyIdentifiers(cert, caCert) || caCert.SubjectDN.Equivalent(cert.IssuerDN))
            {
                try
                {
                    cert.Verify(caCert.GetPublicKey());
                    issuerBcCert = caCert;
                    break;
                }
                catch { }
            }
        }

        if (issuerBcCert == null)
        {
            link.CrlStatus = CrlCheckStatus.IssuerNotFound;
            return;
        }

        var cdpUrls = ExtractCdpUrls(cert);
        if (cdpUrls.Count == 0)
        {
            link.CrlStatus = CrlCheckStatus.NoCrlAvailable;
            link.Problems.Add("No CDP extension — cannot verify revocation status online");
            return;
        }

        var downloads = new List<SafeDownload>();
        foreach (var url in cdpUrls)
        {
            try
            {
                var download = await DownloadCrlAsync(url, ct);
                downloads.Add(download);
                if (download.Bytes is not { } crlBytes) continue;

                var crlParser = new X509CrlParser();
                var downloadedCrl = crlParser.ReadCrl(crlBytes);

                try
                {
                    downloadedCrl.Verify(issuerBcCert.GetPublicKey());
                }
                catch
                {
                    _logger.LogWarning("Online CRL from {Url} failed signature verification", url);
                    continue;
                }

                var now = DateTime.UtcNow;
                if (downloadedCrl.NextUpdate.HasValue && now > downloadedCrl.NextUpdate.Value.ToUniversalTime())
                {
                    link.Problems.Add($"CRL from {url} is expired (NextUpdate: {downloadedCrl.NextUpdate.Value:yyyy-MM-dd})");
                }

                var isRevoked = downloadedCrl.IsRevoked(cert);
                if (isRevoked)
                {
                    link.CrlStatus = CrlCheckStatus.Revoked;
                    link.CrlSource = CrlSource.Downloaded;
                    link.CrlSourceUrl = url;
                    var entry = downloadedCrl.GetRevokedCertificate(cert.SerialNumber);
                    var reason = GetRevocationReason(entry);
                    long crlNumber = 0;
                    var crlNumExt = downloadedCrl.GetExtensionValue(X509Extensions.CrlNumber);
                    if (crlNumExt != null)
                    {
                        var asn1Num = Org.BouncyCastle.X509.Extension.X509ExtensionUtilities
                            .FromExtensionValue(crlNumExt);
                        crlNumber = DerInteger.GetInstance(asn1Num).LongValueExact;
                    }
                    link.Problems.Add($"REVOKED on {entry?.RevocationDate:yyyy-MM-dd} — {reason} (CRL #{crlNumber} from {url})");
                }
                else
                {
                    link.CrlStatus = CrlCheckStatus.Good;
                    link.CrlSource = CrlSource.Downloaded;
                    link.CrlSourceUrl = url;
                }

                _logger.LogInformation("Online validation: resolved CRL from {Url}", url);
                return;
            }
            catch (Exception ex) when (IsUnreachable(ex))
            {
                _logger.LogWarning("Online validation: could not download the CRL from {Url}: {Reason}", url, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Online validation: failed to download/parse CRL from {Url}", url);
            }
        }

        link.CrlStatus = CrlCheckStatus.CrlFetchFailed;
        link.Problems.Add(CrlNotDownloaded("CRL download failed from all CDP URLs:", cdpUrls, downloads));
    }

    /// <summary>
    /// Attempts to download the issuing CA certificate via the AIA extension (caIssuers method).
    /// </summary>
    private async Task<(CaCertificate entity, BcX509Certificate bcCert, string url)?> ResolveIssuerViaAiaAsync(
        BcX509Certificate cert, CancellationToken ct)
    {
        try
        {
            var aiaExt = cert.GetExtensionValue(X509Extensions.AuthorityInfoAccess);
            if (aiaExt == null) return null;

            var aiaObj = Asn1OctetString.GetInstance(aiaExt).GetOctets();
            var aiaSeq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(aiaObj));

            var caIssuersUrls = new List<string>();
            foreach (Asn1Encodable accessDesc in aiaSeq)
            {
                var seq = Asn1Sequence.GetInstance(accessDesc);
                var oid = DerObjectIdentifier.GetInstance(seq[0]);
                // 1.3.6.1.5.5.7.48.2 = caIssuers
                if (oid.Id == "1.3.6.1.5.5.7.48.2")
                {
                    var gn = GeneralName.GetInstance(seq[1]);
                    if (gn.TagNo == GeneralName.UniformResourceIdentifier)
                    {
                        var url = gn.Name.ToString();
                        if (url != null && (url.StartsWith("http://") || url.StartsWith("https://")))
                            caIssuersUrls.Add(url);
                    }
                }
            }

            foreach (var url in caIssuersUrls)
            {
                try
                {
                    var download = await _downloader.GetAsync(url, ct: ct);
                    if (!download.Succeeded)
                    {
                        _logger.LogWarning("Did not get the issuer certificate from AIA URL {Url}: {Reason}", url, download.Problem);
                        continue;
                    }

                    var parser = new X509CertificateParser();
                    var issuerBc = parser.ReadCertificate(download.Bytes);

                    if (issuerBc != null)
                    {
                        _logger.LogInformation("Resolved issuer via AIA from {Url}: {Subject}",
                            url, issuerBc.SubjectDN);
                        var placeholder = new CaCertificate { Name = issuerBc.SubjectDN.ToString() };
                        return (placeholder, issuerBc, url);
                    }
                }
                catch (Exception ex) when (IsUnreachable(ex))
                {
                    _logger.LogWarning("Could not download the issuer certificate from AIA URL {Url}: {Reason}", url, ex.Message);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to download issuer cert from AIA URL {Url}", url);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse AIA extension");
        }

        return null;
    }

    private void CheckRevocationInCrl(BcX509Certificate cert, ChainLink link, Crl storedCrl, CrlSource source)
    {
        var serialHex = cert.SerialNumber.ToString(16).ToUpperInvariant();
        var revocationEntry = storedCrl.Revocations
            .FirstOrDefault(r => r.RevokedCertSerialNumber.Equals(serialHex, StringComparison.OrdinalIgnoreCase));

        if (revocationEntry != null)
        {
            link.CrlStatus = CrlCheckStatus.Revoked;
            link.CrlSource = source;
            var reasonName = GetRevocationReasonName(revocationEntry.RevocationReason);
            link.Problems.Add($"REVOKED on {revocationEntry.RevocationDate:yyyy-MM-dd} — {reasonName}");
        }
        else
        {
            link.CrlStatus = CrlCheckStatus.Good;
            link.CrlSource = source;
        }
    }

    /// <summary>
    /// The CRL at <paramref name="url"/>, downloaded at most once every <see cref="CrlReuse"/>; a failed download is
    /// reused too, so an unreachable CDP costs one attempt rather than one per certificate.
    /// </summary>
    private Task<SafeDownload> RecentCrlAsync(string url, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var entry = RecentCrls.AddOrUpdate(url,
            _ => (now, new Lazy<Task<SafeDownload>>(() => DownloadCrlAsync(url, CancellationToken.None))),
            (_, existing) => now - existing.At < CrlReuse && !WasRefused(existing.Download)
                ? existing
                : (now, new Lazy<Task<SafeDownload>>(() => DownloadCrlAsync(url, CancellationToken.None))));
        return entry.Download.Value.WaitAsync(ct);

        // A refusal is asked again at once: an Admin who has just listed the URL should not wait out the reuse.
        static bool WasRefused(Lazy<Task<SafeDownload>> download) =>
            download.IsValueCreated && download.Value.IsCompletedSuccessfully && download.Value.Result.Status == SafeDownloadStatus.NotListed;
    }

    /// <summary>The current CRL at <paramref name="url"/>, when the address is under a safe download URL and answers.</summary>
    private async Task<SafeDownload> DownloadCrlAsync(string url, CancellationToken ct)
    {
        _logger.LogDebug("Downloading CRL from {Url}", url);
        var download = await _downloader.GetAsync(url, fresh: true, ct);
        if (!download.Succeeded)
            _logger.LogWarning("CRL not downloaded from {Url}: {Reason}", url, download.Problem);
        return download;
    }

    /// <summary>
    /// Why no CRL came from any of the addresses. When none of them may be downloaded, that is said, with where an
    /// Admin allows it: it is a setting to change, not a site that is down.
    /// </summary>
    private static string CrlNotDownloaded(string lead, List<string> cdpUrls, List<SafeDownload> downloads)
    {
        var listed = string.Join(", ", cdpUrls);
        return downloads.Count > 0 && downloads.All(d => d.Status == SafeDownloadStatus.NotListed)
            ? $"{lead} {listed}: not under a safe download URL, so not downloaded. {SafeDownloader.WhereToList}"
            : $"{lead} {listed}";
    }

    private static List<string> ExtractCdpUrls(BcX509Certificate cert)
    {
        var urls = new List<string>();
        try
        {
            var cdpExt = cert.GetExtensionValue(X509Extensions.CrlDistributionPoints);
            if (cdpExt == null) return urls;

            var cdpObj = Asn1OctetString.GetInstance(cdpExt).GetOctets();
            var cdpSeq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(cdpObj));

            foreach (Asn1Encodable dpEncodable in cdpSeq)
            {
                var dp = DistributionPoint.GetInstance(dpEncodable);
                var dpName = dp.DistributionPointName;
                if (dpName?.Type != DistributionPointName.FullName) continue;

                var generalNames = GeneralNames.GetInstance(dpName.Name);
                foreach (var gn in generalNames.GetNames())
                {
                    if (gn.TagNo == GeneralName.UniformResourceIdentifier)
                    {
                        var uri = gn.Name.ToString();
                        if (uri != null && (uri.StartsWith("http://") || uri.StartsWith("https://")))
                        {
                            urls.Add(uri);
                        }
                    }
                }
            }
        }
        catch (Exception)
        {
            // Malformed CDP extension — ignore
        }

        return urls;
    }

    private static string GetRevocationReason(X509CrlEntry? entry)
    {
        if (entry == null) return "Unknown";
        try
        {
            var reasonExt = entry.GetExtensionValue(X509Extensions.ReasonCode);
            if (reasonExt != null)
            {
                var asn1 = Org.BouncyCastle.X509.Extension.X509ExtensionUtilities.FromExtensionValue(reasonExt);
                var code = DerEnumerated.GetInstance(asn1).IntValueExact;
                return GetRevocationReasonName(code);
            }
        }
        catch { }
        return "Unspecified";
    }

    private static string GetRevocationReasonName(int code) => code switch
    {
        0 => "Unspecified",
        1 => "Key Compromise",
        2 => "CA Compromise",
        3 => "Affiliation Changed",
        4 => "Superseded",
        5 => "Cessation of Operation",
        6 => "Certificate Hold",
        9 => "Privilege Withdrawn",
        10 => "AA Compromise",
        _ => $"Unknown ({code})"
    };

    private static bool MatchesKeyIdentifiers(BcX509Certificate subject, BcX509Certificate issuer)
    {
        try
        {
            var akiValue = subject.GetExtensionValue(X509Extensions.AuthorityKeyIdentifier);
            var skiValue = issuer.GetExtensionValue(X509Extensions.SubjectKeyIdentifier);

            if (akiValue == null || skiValue == null) return false;

            var aki = AuthorityKeyIdentifier.GetInstance(
                Asn1OctetString.GetInstance(akiValue.GetOctets()));
            var ski = SubjectKeyIdentifier.GetInstance(
                Asn1OctetString.GetInstance(skiValue.GetOctets()));

            return aki.KeyIdentifier?.GetOctets() is { } akiKeyId && akiKeyId.SequenceEqual(ski.GetKeyIdentifier());
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Records the algorithm of a chain certificate's key on its link, for display and the post-quantum chain rule.</summary>
    private static void DescribeKey(ChainLink link, BcX509Certificate cert)
    {
        try
        {
            using var dotNetCert = X509CertificateLoader.LoadCertificate(cert.GetEncoded());
            (link.KeyAlgorithm, link.KeySize) = PqcAlgorithms.DescribeCertificate(dotNetCert);
            link.PublicKeyAlgorithm = PqcAlgorithms.FormatPublicKey(dotNetCert);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            // An unreadable key leaves the algorithm blank; the chain checks report what is wrong with the certificate.
        }
    }

    /// <summary>
    /// Applies the post-quantum chain rule (<see cref="PqcChainRule"/>) to a walked chain, leaf first: when the leaf
    /// is post-quantum and a CA above it is classical, marks those CAs and returns a warning. Links whose algorithm
    /// couldn't be read are skipped.
    /// </summary>
    internal static List<string> MarkMixedPqcChain(IReadOnlyList<ChainLink> chainLinks)
    {
        if (chainLinks.Count < 2)
            return [];

        var subject = chainLinks[0];
        var issuers = chainLinks.Skip(1).Where(l => l.KeyAlgorithm != null).ToList();
        var classical = PqcChainRule.FindClassicalIssuer(subject.KeyAlgorithm,
            issuers.Select(l => new PqcChainMember(l.Name, l.KeyAlgorithm, l.KeySize)), subject.KeySize);
        if (classical == null)
            return [];

        foreach (var link in issuers.Where(l => !PqcAlgorithms.IsQuantumResistantSigner(l.KeyAlgorithm, l.KeySize)))
            link.ClassicalAbovePostQuantum = true;
        return [PqcChainRule.Describe(subject.KeyAlgorithm, classical)];
    }

    /// <summary>
    /// A download that failed because the server couldn't be reached (an unknown host, a refused connection, a
    /// timeout). Common for CRLs and issuer certificates published on networks this machine can't see, so it is
    /// logged as one line, without a stack trace.
    /// </summary>
    private static bool IsUnreachable(Exception ex) =>
        ex is HttpRequestException or TaskCanceledException or TimeoutException;
}

public class ChainValidationResult
{
    public bool IsValid { get; init; }
    public bool ReachedTrustAnchor { get; init; }
    public string? Error { get; init; }
    public List<ChainLink> ChainLinks { get; init; } = new();

    /// <summary>
    /// Things worth knowing that don't make the chain invalid, such as a post-quantum certificate under a classical
    /// CA (see <see cref="PqcChainRule"/>).
    /// </summary>
    public List<string> Warnings { get; init; } = new();

    public static ChainValidationResult Failed(string error) => new()
    {
        IsValid = false,
        ReachedTrustAnchor = false,
        Error = error
    };
}

public class ChainLink
{
    public string Name { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public bool? SignatureValid { get; set; }
    public bool IsTrustAnchor { get; set; }
    public CrlCheckStatus CrlStatus { get; set; } = CrlCheckStatus.NotChecked;
    public CrlSource CrlSource { get; set; } = CrlSource.None;
    public string? CrlSourceUrl { get; set; }
    public bool AiaResolved { get; set; }
    public string? AiaResolvedUrl { get; set; }
    public List<string> Problems { get; set; } = new();

    /// <summary>The certificate's key algorithm as stored on certificates ("RSA", "ML-DSA-87"), or null if unreadable.</summary>
    public string? KeyAlgorithm { get; set; }
    public int KeySize { get; set; }

    /// <summary>The key for display, such as "RSA 2048-bit" or "ML-DSA-87".</summary>
    public string? PublicKeyAlgorithm { get; set; }

    /// <summary>A classical (RSA or ECDSA) CA above a post-quantum certificate: the weak link in a mixed chain.</summary>
    public bool ClassicalAbovePostQuantum { get; set; }

    public bool HasProblems => Problems.Count > 0;

    public static ChainLink Problem(string name, BcX509Certificate cert, string problem) => new()
    {
        Name = name,
        Subject = cert.SubjectDN.ToString(),
        Issuer = cert.IssuerDN.ToString(),
        Problems = { problem }
    };
}

public enum CrlCheckStatus
{
    NotChecked,
    Good,
    Revoked,
    NoCrlAvailable,
    CrlExpired,
    CrlFetchFailed,
    IssuerNotFound
}

public enum CrlSource
{
    None,
    Stored,
    Downloaded
}
