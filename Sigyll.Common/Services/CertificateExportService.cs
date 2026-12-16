#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Common.Services;

public class CertificateExportResult
{
    public bool Success { get; set; }
    public string? Pem { get; set; }
    public string? Error { get; set; }

    public static CertificateExportResult Ok(string pem) => new() { Success = true, Pem = pem };
    public static CertificateExportResult Failure(string error) => new() { Success = false, Error = error };
}

public class PfxExportResult
{
    public bool Success { get; set; }
    public byte[]? PfxBytes { get; set; }
    public string? FileName { get; set; }

    /// <summary>
    /// The password protecting <see cref="PfxBytes"/>: the one the operator gave for this file, or the certificate's
    /// stored key password when they gave none.
    /// </summary>
    public string? Password { get; set; }
    public string? Error { get; set; }

    public static PfxExportResult Ok(byte[] pfxBytes, string fileName, string password) =>
        new() { Success = true, PfxBytes = pfxBytes, FileName = fileName, Password = password };
    public static PfxExportResult Failure(string error) => new() { Success = false, Error = error };
}

public class CertificateExportService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CertificateExportService> _logger;
    private readonly AuditTrail _audit;

    public CertificateExportService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CertificateExportService> logger,
        AuditTrail? audit = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    }

    /// <summary>
    /// Exports an end-entity private key as unencrypted PKCS#8 PEM. CA keys are never exported
    /// this way; they leave Sigyll only as a password-protected PKCS#12.
    /// </summary>
    public async Task<CertificateExportResult> ExportPrivateKeyPemAsync(
        int certificateId,
        string entityType,
        CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.ExportKeys);
        await _operator.DemandRecentVerificationAsync();

        if (entityType == "CaCertificate")
            return CertificateExportResult.Failure(
                "CA private keys cannot be exported as PEM. Download the password-protected .p12 instead.");

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        byte[]? pfxBytes;
        string? pfxPassword;
        CertSecurityLevel securityLevel;

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([certificateId], ct);
            if (ca == null)
                return CertificateExportResult.Failure("Certificate not found.");
            pfxBytes = ca.EncryptedPfxBytes;
            pfxPassword = ca.PfxPassword;
            securityLevel = ca.CertSecurityLevel;
        }
        else
        {
            var issued = await db.IssuedCertificates.FindAsync([certificateId], ct);
            if (issued == null)
                return CertificateExportResult.Failure("Certificate not found.");
            pfxBytes = issued.EncryptedPfxBytes;
            pfxPassword = issued.PfxPassword;
            securityLevel = issued.CertSecurityLevel;
        }

        if (securityLevel != CertSecurityLevel.Software)
            return CertificateExportResult.Failure(
                "Private key export is not permitted for this security level. " +
                "Keys stored in HSM or cloud KMS cannot be extracted.");

        if (pfxBytes == null)
            return CertificateExportResult.Failure("No private key available for this certificate.");

        try
        {
            // Read the PKCS#8 straight from the file: works for every algorithm, ML-KEM included.
            var pkcs8 = Pkcs12Writer.ReadPkcs8(pfxBytes, pfxPassword ?? string.Empty);
            try
            {
                var pem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);
                // Recorded before the key is handed over: no record, no key.
                await _audit.RecordAsync(identity, AuditActions.KeyExported, entityType, certificateId,
                    "Unencrypted PKCS#8 PEM.", ct: ct);
                return CertificateExportResult.Ok(pem);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to export private key for {EntityType} ID {Id}", entityType, certificateId);
            return CertificateExportResult.Failure($"Failed to export private key: {ex.Message}");
        }
    }

    /// <summary>
    /// Exports the stored PKCS#12 for a certificate, optionally rebuilding it to include the
    /// issuing CA chain. Only the leaf certificate's private key is ever exported — chain
    /// certificates are added as public certs only. The result is protected with
    /// <paramref name="filePassword"/>, or with the same password as the stored PFX when that is
    /// empty. The stored PFX and its password are not changed.
    /// </summary>
    public async Task<PfxExportResult> ExportPfxAsync(
        int certificateId,
        string entityType,
        bool includeChain,
        CancellationToken ct = default,
        string? filePassword = null)
    {
        var identity = await _operator.DemandAsync(Permission.ExportKeys);
        await _operator.DemandRecentVerificationAsync();

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        byte[]? pfxBytes;
        string? pfxPassword;
        string name;
        int? issuerCaId;

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([certificateId], ct);
            if (ca == null)
                return PfxExportResult.Failure("Certificate not found.");
            pfxBytes = ca.EncryptedPfxBytes;
            pfxPassword = ca.PfxPassword;
            name = ca.Name;
            issuerCaId = ca.ParentId;
        }
        else
        {
            var issued = await db.IssuedCertificates.FindAsync([certificateId], ct);
            if (issued == null)
                return PfxExportResult.Failure("Certificate not found.");
            pfxBytes = issued.EncryptedPfxBytes;
            pfxPassword = issued.PfxPassword;
            name = issued.Name;
            issuerCaId = issued.IssuingCaCertificateId;
        }

        if (pfxBytes == null)
            return PfxExportResult.Failure("No private key available for this certificate.");

        var storedPassword = pfxPassword ?? string.Empty;
        var ownPassword = !string.IsNullOrEmpty(filePassword);
        var outPassword = ownPassword ? filePassword! : storedPassword;
        var protectedWith = ownPassword ? "a password given for this file" : "its stored password";

        var chainCerts = new List<X509Certificate2>();
        try
        {
            // Always re-encrypt: rows written before Pkcs12Writer hold 3DES/SHA-1 files.
            if (!includeChain || issuerCaId == null)
            {
                var single = Pkcs12Writer.Rewrap(pfxBytes, storedPassword, outPassword);
                await _audit.RecordAsync(identity, AuditActions.KeyExported, entityType, certificateId,
                    $"PKCS #12 with {protectedWith}.", ct: ct);
                return PfxExportResult.Ok(single, $"{name}.p12", outPassword);
            }

            var visited = new HashSet<int>();
            var nextId = issuerCaId;
            while (nextId is int caId && visited.Add(caId))
            {
                var issuer = await db.CaCertificates.FindAsync([caId], ct);
                if (issuer == null) break;
                chainCerts.Add(X509Certificate2.CreateFromPem(issuer.X509CertificatePem));
                nextId = issuer.ParentId;
            }

            var bytes = Pkcs12Writer.Rewrap(pfxBytes, storedPassword, outPassword, extraCerts: chainCerts);
            await _audit.RecordAsync(identity, AuditActions.KeyExported, entityType, certificateId,
                $"PKCS #12 with {protectedWith} and the CA chain.", ct: ct);
            return PfxExportResult.Ok(bytes, $"{name}-chain.p12", outPassword);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to export PKCS#12 with chain for {EntityType} ID {Id}", entityType, certificateId);
            return PfxExportResult.Failure($"Failed to export PKCS#12: {ex.Message}");
        }
        finally
        {
            foreach (var c in chainCerts) c.Dispose();
        }
    }

    public async Task<CertificateExportResult> ExportCertificateDerBase64Async(
        int certificateId,
        string entityType,
        CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        string? pem;

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([certificateId], ct);
            if (ca == null)
                return CertificateExportResult.Failure("Certificate not found.");
            pem = ca.X509CertificatePem;
        }
        else
        {
            var issued = await db.IssuedCertificates.FindAsync([certificateId], ct);
            if (issued == null)
                return CertificateExportResult.Failure("Certificate not found.");
            pem = issued.X509CertificatePem;
        }

        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            var derBytes = cert.RawData;
            var base64 = Convert.ToBase64String(derBytes);
            return CertificateExportResult.Ok(base64);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to export certificate DER for {EntityType} ID {Id}", entityType, certificateId);
            return CertificateExportResult.Failure($"Failed to export certificate: {ex.Message}");
        }
    }
}
