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
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.Services.Signing;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

namespace Sigyll.Common.Services.Jobs;

public record CrlGenerationResult
{
    public bool IsSuccess { get; init; }
    public string? Error { get; init; }
    public int CrlEntityId { get; init; }
    public long CrlNumber { get; init; }
    public int RevokedCount { get; init; }
    public DateTime NextUpdate { get; init; }

    public static CrlGenerationResult Failed(string error) =>
        new() { IsSuccess = false, Error = error };

    public static CrlGenerationResult Success(int crlEntityId, long crlNumber, int revokedCount, DateTime nextUpdate) =>
        new() { IsSuccess = true, CrlEntityId = crlEntityId, CrlNumber = crlNumber, RevokedCount = revokedCount, NextUpdate = nextUpdate };
}

public class CrlGenerationService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CrlGenerationService> _logger;
    private readonly ISigningProvider _signingProvider;

    public CrlGenerationService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CrlGenerationService> logger,
        ISigningProvider signingProvider,
        AuditTrail? audit = null,
        PublishedFiles? publishedFiles = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _signingProvider = signingProvider;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
        _publishedFiles = publishedFiles ?? PublishedFiles.Unrestricted;
    }

    private readonly AuditTrail _audit;
    private readonly PublishedFiles _publishedFiles;

    /// <summary>
    /// Generates a new CRL for the specified CA certificate.
    /// Collects all revoked issued certificates and carries forward revocations from the latest existing CRL.
    /// Signs with local PFX key or remote signing provider based on StoreProviderHint.
    /// </summary>
    public async Task<CrlGenerationResult> GenerateCrlAsync(
        int caCertificateId,
        TimeSpan? validity = null,
        CancellationToken ct = default)
    {
        // The RA client may revoke (RevokeFromRa), and must then publish the CRL that carries those revocations.
        var identity = await _operator.DemandAsync(Permission.Operate, Permission.RevokeFromRa);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        // One CRL of a CA at a time, from reading what is revoked to publishing: two at once would take the same
        // number, and the one read first could replace the one that lists more.
        CrlTurn taken;
        try
        {
            taken = await CrlTurn.TakeAsync(db, caCertificateId, ct);
        }
        catch (TimeoutException ex)
        {
            return CrlGenerationResult.Failed(ex.Message);
        }
        await using var turn = taken;

        var ca = await db.CaCertificates.FirstOrDefaultAsync(c => c.Id == caCertificateId, ct);

        if (ca == null)
            return CrlGenerationResult.Failed($"CA certificate with ID {caCertificateId} not found.");

        if (validity == null)
        {
            var trustDomain = await db.TrustDomains.FindAsync([ca.TrustDomainId], ct);
            var days = trustDomain?.CrlValidityDays ?? 0;
            if (days <= 0) days = 7;
            validity = TimeSpan.FromDays(days);
        }

        // Collect revoked issued certificates for this CA. Archiving one only puts it out of sight here; it stays revoked.
        var revokedCerts = await db.IssuedCertificates
            .Where(c => c.IssuingCaCertificateId == caCertificateId && c.IsRevoked)
            .Select(c => new
            {
                c.SerialNumber,
                c.RevokedAt,
                c.RevocationReason
            })
            .ToListAsync(ct);

        // Collect revoked child CAs (intermediates signed by this CA)
        var revokedChildCas = await db.CaCertificates
            .Where(c => c.ParentId == caCertificateId && c.IsRevoked)
            .Select(c => new
            {
                c.SerialNumber,
                c.RevokedAt,
                c.RevocationReason
            })
            .ToListAsync(ct);

        // A revoked CA that was signed again has earlier certificates for the same key, valid until they expire.
        var today = DateTime.UtcNow;
        var supersededChildCas = await db.SupersededCaCertificates
            .Where(s => s.CaCertificate.ParentId == caCertificateId && s.CaCertificate.IsRevoked && s.NotAfter > today)
            .Select(s => new { s.SerialNumber, s.CaCertificate.RevokedAt, s.CaCertificate.RevocationReason })
            .ToListAsync(ct);

        // Carry forward revocations from the latest existing CRL (for certs revoked via CRL import). Archived ones
        // count, since relying parties may have them; one this CA did not sign says nothing about it.
        var latestCrl = await db.Crls
            .Where(c => c.CaCertificateId == caCertificateId && c.SignatureValid)
            .OrderByDescending(c => c.CrlNumber)
            .FirstOrDefaultAsync(ct);

        var carryForwardRevocations = new List<CertificateRevocation>();
        if (latestCrl != null)
        {
            carryForwardRevocations = await db.CertificateRevocations
                .Where(r => r.CrlId == latestCrl.Id)
                .ToListAsync(ct);
        }

        // The next CRL number follows the highest one relying parties may have seen. That is normally the latest CRL
        // stored here, but a CA brought in from elsewhere can have a later CRL already published, from whatever
        // published for it before. A CRL number must never go back (RFC 5280 section 5.2.3).
        var published = await LatestPublishedCrlAsync(db, ca, ct);
        var storedNumber = latestCrl?.CrlNumber ?? 0L;
        var continuesFromPublished = published != null && published.Number > storedNumber;
        if (Math.Max(storedNumber, published?.Number ?? 0L) == long.MaxValue)
            return CrlGenerationResult.Failed(
                $"The CRL {(continuesFromPublished ? "published" : "stored")} for '{ca.Name}' has a CRL number too large for Sigyll to continue from.");
        long nextCrlNumber = Math.Max(storedNumber, published?.Number ?? 0L) + 1;

        var now = DateTime.UtcNow;
        var nextUpdate = now.Add(validity.Value);

        // Build unified revocation list (dedup by serial number)
        var revocationEntries = new Dictionary<string, (DateTime RevokedAt, int Reason)>(StringComparer.OrdinalIgnoreCase);

        foreach (var cert in revokedCerts)
        {
            revocationEntries[cert.SerialNumber] = (cert.RevokedAt ?? now, cert.RevocationReason);
        }

        foreach (var childCa in revokedChildCas.Concat(supersededChildCas))
        {
            revocationEntries[childCa.SerialNumber] = (childCa.RevokedAt ?? now, childCa.RevocationReason);
        }

        foreach (var rev in carryForwardRevocations)
        {
            revocationEntries.TryAdd(rev.RevokedCertSerialNumber, (rev.RevocationDate, rev.RevocationReason));
        }

        // A published CRL that is ahead of the stored one may list revocations made where it came from. The CRL
        // that replaces it must keep them.
        if (continuesFromPublished)
        {
            foreach (var (serial, revokedAt, reason) in published!.Revocations)
                revocationEntries.TryAdd(serial, (revokedAt, reason));
        }

        byte[] crlBytes;
        string signatureAlgorithm;

        try
        {
            if (!string.IsNullOrEmpty(ca.StoreProviderHint))
            {
                // Remote signing path
                (crlBytes, signatureAlgorithm) = await GenerateCrlRemoteAsync(
                    ca, revocationEntries, nextCrlNumber, now, nextUpdate, ct);
            }
            else
            {
                // Local signing path (PFX key)
                (crlBytes, signatureAlgorithm) = GenerateCrlLocal(
                    ca, revocationEntries, nextCrlNumber, now, nextUpdate);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to generate CRL for CA '{CaName}' (ID {CaId})", ca.Name, ca.Id);
            return CrlGenerationResult.Failed($"CRL generation failed: {ex.Message}");
        }

        // Archive previous active CRL
        if (latestCrl is { IsArchived: false })
        {
            latestCrl.IsArchived = true;
            latestCrl.ArchivedAt = now;
        }

        // Store the new CRL together with what it lists: the next one carries that on.
        var crlEntity = new Crl
        {
            CaCertificateId = caCertificateId,
            CrlNumber = nextCrlNumber,
            ThisUpdate = now,
            NextUpdate = nextUpdate,
            SignatureAlgorithm = signatureAlgorithm,
            RawBytes = crlBytes,
            FileName = $"{ca.Name}-crl-{nextCrlNumber}.crl",
            SignatureValid = true,
            ImportedAt = now,
            Revocations = revocationEntries.Select(entry => new CertificateRevocation
            {
                RevokedCertSerialNumber = entry.Key,
                RevocationDate = entry.Value.RevokedAt,
                RevocationReason = entry.Value.Reason
            }).ToList()
        };

        db.Crls.Add(crlEntity);
        await db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Generated CRL #{CrlNumber} for CA '{CaName}' with {RevokedCount} revocations, next update {NextUpdate}",
            nextCrlNumber, ca.Name, revocationEntries.Count, nextUpdate);
        await _audit.RecordAsync(identity, AuditActions.CrlGenerated, AuditTarget.Of(crlEntity, ca.TrustDomainId)
                with { Subject = ca.Subject },
            $"Signed by {ca.Name}; {revocationEntries.Count} revoked; next update {nextUpdate:u}."
            + (continuesFromPublished ? $" Numbered after the published CRL #{published!.Number}." : ""), ct: ct);

        await PublishCrlToFileSystemAsync(db, ca, crlBytes, ct);

        return CrlGenerationResult.Success(crlEntity.Id, nextCrlNumber, revocationEntries.Count, nextUpdate);
    }

    /// <summary>
    /// Publishes the latest CRL for the specified CA to every publishing location of its trust domain.
    /// Safe to call even if the CRL was not just regenerated — ensures what is published stays in sync with the DB.
    /// </summary>
    /// <exception cref="TimeoutException">Another Sigyll instance is making a CRL for the CA, and publishes that one.</exception>
    public async Task PublishCrlAsync(int caCertificateId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        await using var turn = await CrlTurn.TakeAsync(db, caCertificateId, ct);

        var ca = await db.CaCertificates
            .Include(c => c.Crls.Where(crl => !crl.IsArchived && crl.SignatureValid))
            .FirstOrDefaultAsync(c => c.Id == caCertificateId, ct);

        if (ca == null) return;

        var latestCrl = ca.Crls
            .OrderByDescending(c => c.CrlNumber)
            .FirstOrDefault();

        if (latestCrl == null) return;

        await PublishCrlToFileSystemAsync(db, ca, latestCrl.RawBytes, ct);
    }

    private async Task PublishCrlToFileSystemAsync(
        SigyllDbContext db, CaCertificate ca, byte[] crlBytes, CancellationToken ct)
    {
        var number = PublishedCrl.NumberOf(crlBytes);

        foreach (var (basePath, location) in await CrlLocationsAsync(db, ca, ct))
        {
            try
            {
                // Never put an older CRL over a newer one from the same CA.
                var there = PublishedCrl.IssuedBy(ca, await _publishedFiles.ReadAsync(basePath, location.Folder, location.FileName, ct));
                if (there != null && number != null && there.Number > number)
                {
                    _logger.LogError(
                        "Did not publish CRL #{Number} for CA '{CaName}': CRL #{PublishedNumber} is already published at {Folder}/{File}. Generate a new CRL to continue from it.",
                        number, ca.Name, there.Number, location.Folder, location.FileName);
                    continue;
                }

                var crlPath = await _publishedFiles.WriteAsync(
                    basePath, location.Folder, location.FileName, crlBytes, ct);
                _logger.LogInformation("Published CRL to {Path} ({Bytes} bytes)", crlPath, crlBytes.Length);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Failed to publish CRL for CA '{CaName}'", ca.Name);
            }
        }
    }

    /// <summary>Every place this CA's CRL is published: each of the CA's CRL addresses under a publishing location
    /// of its trust domain.</summary>
    private static async Task<List<(string BasePath, PublishLocation Location)>> CrlLocationsAsync(
        SigyllDbContext db, CaCertificate ca, CancellationToken ct) =>
        (await CaAddresses.PublishTargetsAsync(db, ca, CaAddressKind.Crl, ct))
            .Select(target => (target.BasePath, target.Location))
            .ToList();

    /// <summary>The highest-numbered CRL of this CA among those published now, or null when none is. A location that
    /// can't be read is passed over here; publishing then leaves it alone too.</summary>
    private async Task<PublishedCrl?> LatestPublishedCrlAsync(SigyllDbContext db, CaCertificate ca, CancellationToken ct)
    {
        PublishedCrl? latest = null;
        foreach (var (basePath, location) in await CrlLocationsAsync(db, ca, ct))
        {
            try
            {
                var there = PublishedCrl.IssuedBy(ca, await _publishedFiles.ReadAsync(basePath, location.Folder, location.FileName, ct));
                if (there != null && (latest == null || there.Number > latest.Number))
                    latest = there;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Could not read the CRL published for CA '{CaName}' at {Folder}/{File}",
                    ca.Name, location.Folder, location.FileName);
            }
        }
        return latest;
    }

    /// <summary>What a CRL found where a CA publishes says: its number and whom it revokes.</summary>
    private sealed record PublishedCrl(long Number, List<(string Serial, DateTime RevokedAt, int Reason)> Revocations)
    {
        /// <summary>Reads <paramref name="bytes"/> as a CRL signed by <paramref name="ca"/>. Null for no file, a file
        /// that is not a CRL, a CRL without a number, and a CRL some other key signed: none of those can move this
        /// CA's CRL number.</summary>
        public static PublishedCrl? IssuedBy(CaCertificate ca, byte[]? bytes)
        {
            if (bytes == null || bytes.Length == 0) return null;
            try
            {
                var crl = new X509CrlParser().ReadCrl(bytes);
                if (!CrlSignature.IsBy(ca.X509CertificatePem, crl)) return null;

                var number = NumberOf(crl);
                if (number == null) return null;

                var revocations = new List<(string, DateTime, int)>();
                foreach (var entry in (IEnumerable<X509CrlEntry>?)crl.GetRevokedCertificates() ?? [])
                {
                    var reason = 0;
                    var reasonExt = entry.GetExtensionValue(X509Extensions.ReasonCode);
                    if (reasonExt != null)
                        reason = DerEnumerated.GetInstance(X509ExtensionUtilities.FromExtensionValue(reasonExt)).IntValueExact;
                    revocations.Add((entry.SerialNumber.ToString(16).ToUpperInvariant(),
                        entry.RevocationDate.ToUniversalTime(), reason));
                }
                return new PublishedCrl(number.Value, revocations);
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>The CRL number in <paramref name="crlBytes"/>, or null when it has none or is not a CRL.</summary>
        public static long? NumberOf(byte[] crlBytes)
        {
            try { return NumberOf(new X509CrlParser().ReadCrl(crlBytes)); }
            catch (Exception) { return null; }
        }

        private static long? NumberOf(X509Crl crl)
        {
            var ext = crl.GetExtensionValue(X509Extensions.CrlNumber);
            if (ext == null) return null;
            var value = DerInteger.GetInstance(X509ExtensionUtilities.FromExtensionValue(ext)).PositiveValue;
            // RFC 5280 allows up to 20 octets. Sigyll counts in a long; anything past that is reported as the top.
            return value.BitLength < 63 ? value.LongValue : long.MaxValue;
        }
    }

    private (byte[] CrlBytes, string SignatureAlgorithm) GenerateCrlLocal(
        CaCertificate ca,
        Dictionary<string, (DateTime RevokedAt, int Reason)> revocationEntries,
        long crlNumber,
        DateTime thisUpdate,
        DateTime nextUpdate)
    {
        if (ca.EncryptedPfxBytes == null)
            throw new InvalidOperationException($"CA '{ca.Name}' has no PFX key available for local signing.");

        using var x509Ca = X509CertificateLoader.LoadPkcs12(ca.EncryptedPfxBytes, ca.PfxPassword,
            Pkcs12KeyStorage.InMemoryExportable);

        using var pqcKey = PqcKeyPair.FromCertificate(x509Ca);
        if (pqcKey != null)
            return GeneratePqcCrl(x509Ca, pqcKey, revocationEntries, crlNumber, thisUpdate, nextUpdate);

        var bouncyCaCert = DotNetUtilities.FromX509Certificate(x509Ca);

        AsymmetricKeyParameter privateKey;
        if (x509Ca.GetRSAPrivateKey() is RSA rsa)
        {
            privateKey = DotNetUtilities.GetKeyPair(rsa).Private;
        }
        else if (x509Ca.GetECDsaPrivateKey() is ECDsa ecdsa)
        {
            privateKey = DotNetUtilities.GetKeyPair(ecdsa).Private;
        }
        else
        {
            throw new InvalidOperationException($"Unsupported key algorithm for CA '{ca.Name}'.");
        }

        var sigAlgName = GetLocalSignatureAlgorithmName(ca);

        var crlGen = new X509V2CrlGenerator();
        crlGen.SetIssuerDN(bouncyCaCert.SubjectDN);
        crlGen.SetThisUpdate(thisUpdate);
        crlGen.SetNextUpdate(nextUpdate);

        foreach (var (serial, (revokedAt, reason)) in revocationEntries)
        {
            crlGen.AddCrlEntry(
                new BigInteger(serial, 16),
                revokedAt,
                reason);
        }

        // CRL Number extension
        crlGen.AddExtension(X509Extensions.CrlNumber, false,
            new CrlNumber(new BigInteger(crlNumber.ToString())));

        // Authority Key Identifier — taken from the CA certificate's own SKI so the CRL
        // chains to the certificate as issued (matters for imported CAs whose issuer
        // computed the SKI with something other than SHA-1 over the public key).
        crlGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            BuildAuthorityKeyIdentifier(bouncyCaCert));

        var crl = crlGen.Generate(new Asn1SignatureFactory(sigAlgName, privateKey));

        return (crl.GetEncoded(), sigAlgName);
    }

    private static (byte[] CrlBytes, string SignatureAlgorithm) GeneratePqcCrl(
        X509Certificate2 x509Ca,
        PqcKeyPair key,
        Dictionary<string, (DateTime RevokedAt, int Reason)> revocationEntries,
        long crlNumber,
        DateTime thisUpdate,
        DateTime nextUpdate)
    {
        if (!key.CanSign)
            throw new InvalidOperationException($"CA key {key.AlgorithmId} cannot sign a CRL.");

        var oid = x509Ca.PublicKey.Oid.Value
            ?? throw new InvalidOperationException($"CA certificate has no public-key OID for {key.AlgorithmId}.");

        var bouncyCaCert = DotNetUtilities.FromX509Certificate(x509Ca);
        var crlGen = new X509V2CrlGenerator();
        crlGen.SetIssuerDN(bouncyCaCert.SubjectDN);
        crlGen.SetThisUpdate(thisUpdate);
        crlGen.SetNextUpdate(nextUpdate);

        foreach (var (serial, (revokedAt, reason)) in revocationEntries)
        {
            crlGen.AddCrlEntry(new BigInteger(serial, 16), revokedAt, reason);
        }

        crlGen.AddExtension(X509Extensions.CrlNumber, false, new CrlNumber(new BigInteger(crlNumber.ToString())));
        crlGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, BuildAuthorityKeyIdentifier(bouncyCaCert));

        var crl = crlGen.Generate(new PqcSignatureFactory(oid, key.SignData));
        return (crl.GetEncoded(), key.AlgorithmId);
    }

    private async Task<(byte[] CrlBytes, string SignatureAlgorithm)> GenerateCrlRemoteAsync(
        CaCertificate ca,
        Dictionary<string, (DateTime RevokedAt, int Reason)> revocationEntries,
        long crlNumber,
        DateTime thisUpdate,
        DateTime nextUpdate,
        CancellationToken ct)
    {
        // Parse StoreProviderHint to get the key reference (e.g., "vault-transit:keyId")
        var parts = ca.StoreProviderHint!.Split(':', 2);
        if (parts.Length != 2)
            throw new InvalidOperationException($"Invalid StoreProviderHint format: '{ca.StoreProviderHint}'");

        if (PqcAlgorithms.IsPqc(ca.KeyAlgorithm))
            throw new InvalidOperationException(PqcAlgorithms.RemoteBlockedMessage);

        var keyRef = new SigningKeyReference(parts[0], parts[1], ca.KeyAlgorithm, ca.KeySize);

        var hashAlgorithm = CaSignatureHash.Of(ca);
        var sigAlgId = RemoteCertificateBuilder.GetSignatureAlgorithmIdentifier(ca.KeyAlgorithm, hashAlgorithm);

        // Build TBS CRL using BouncyCastle. Issuer DN and AKI come from the CA's actual
        // certificate (not re-parsed from the subject string) so the encoding matches
        // byte-for-byte what relying parties see in the certificate.
        var issuerCert = LoadIssuerCertificate(ca);
        var tbsGen = new V2TbsCertListGenerator();
        var issuerDn = issuerCert?.SubjectDN ?? new Org.BouncyCastle.Asn1.X509.X509Name(ca.Subject);

        tbsGen.SetIssuer(issuerDn);
        tbsGen.SetThisUpdate(new Org.BouncyCastle.Asn1.X509.Time(thisUpdate));
        tbsGen.SetNextUpdate(new Org.BouncyCastle.Asn1.X509.Time(nextUpdate));
        tbsGen.SetSignature(sigAlgId);

        // Add revocation entries
        foreach (var (serial, (revokedAt, reason)) in revocationEntries)
        {
            var serialNumber = new BigInteger(serial, 16);
            var reasonExt = new X509Extensions(
                new DerObjectIdentifier[] { X509Extensions.ReasonCode },
                new Org.BouncyCastle.Asn1.X509.X509Extension[] {
                    new(false, new DerOctetString(new CrlReason(reason).GetDerEncoded()))
                });
            tbsGen.AddCrlEntry(new DerInteger(serialNumber),
                new Org.BouncyCastle.Asn1.X509.Time(revokedAt), reasonExt);
        }

        // Extensions
        var extGen = new X509ExtensionsGenerator();

        // CRL Number
        extGen.AddExtension(X509Extensions.CrlNumber, false,
            new CrlNumber(new BigInteger(crlNumber.ToString())));

        // Authority Key Identifier — prefer the CA certificate's own SKI; fall back to
        // deriving it from the provider's public key when the certificate is unavailable.
        AuthorityKeyIdentifier akiValue;
        if (issuerCert != null)
        {
            akiValue = BuildAuthorityKeyIdentifier(issuerCert);
        }
        else
        {
            var publicKey = await _signingProvider.GetPublicKeyAsync(keyRef, ct);
            var bcPublicKey = PublicKeyFactory.CreateKey(
                publicKey is RSA rsa
                    ? rsa.ExportSubjectPublicKeyInfo()
                    : ((ECDsa)publicKey).ExportSubjectPublicKeyInfo());

            akiValue = X509ExtensionUtilities.CreateAuthorityKeyIdentifier(
                SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcPublicKey));
        }
        extGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, akiValue);

        tbsGen.SetExtensions(extGen.Generate());

        var tbsCertList = tbsGen.GenerateTbsCertList();
        var tbsBytes = tbsCertList.GetDerEncoded();

        // Sign asynchronously via the provider
        var signature = await _signingProvider.SignDataAsync(tbsBytes, hashAlgorithm, keyRef, ct);

        // Assemble: SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
        var crlSeq = new DerSequence(tbsCertList, sigAlgId, new DerBitString(signature));
        var crlBytes = crlSeq.GetDerEncoded();

        var sigAlgName = sigAlgId.Algorithm.Id;
        return (crlBytes, sigAlgName);
    }

    public async Task<List<CrlStatusSummary>> GetCrlStatusesAsync(CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var cas = await db.CaCertificates
            .Where(ca => !ca.IsArchived &&
                (ca.EncryptedPfxBytes != null || ca.StoreProviderHint != null))
            .Include(ca => ca.TrustDomain)
            .Include(ca => ca.Crls.Where(c => !c.IsArchived))
            .OrderBy(ca => ca.TrustDomain.Name)
            .ThenBy(ca => ca.Name)
            .ToListAsync(ct);

        return cas.Select(ca =>
        {
            var latestCrl = ca.Crls
                .OrderByDescending(c => c.CrlNumber)
                .FirstOrDefault();

            return new CrlStatusSummary
            {
                CaId = ca.Id,
                CaName = ca.Name,
                TrustDomainName = ca.TrustDomain.Name,
                LatestCrlNumber = latestCrl?.CrlNumber,
                NextUpdate = latestCrl?.NextUpdate ?? DateTime.MinValue,
                HasCrl = latestCrl != null,
                NeedsRenewal = latestCrl == null
                    || latestCrl.NextUpdate <= DateTime.UtcNow.AddHours(24),
                RevokedCount = latestCrl?.Revocations?.Count ?? 0
            };
        }).ToList();
    }

    // A CRL is signed with the same hash as the certificates its CA issues.
    private static string GetLocalSignatureAlgorithmName(CaCertificate ca) =>
        CaSignatureHash.NameOf(ca) + (ca.KeyAlgorithm.Equals("RSA", StringComparison.OrdinalIgnoreCase)
            ? "WithRSAEncryption"
            : "WithECDSA");

    /// <summary>
    /// Loads the CA's public certificate (from its stored PEM) as a BouncyCastle certificate.
    /// Returns null when the PEM is missing or unparsable; callers fall back to entity fields.
    /// </summary>
    private static Org.BouncyCastle.X509.X509Certificate? LoadIssuerCertificate(CaCertificate ca)
    {
        if (string.IsNullOrWhiteSpace(ca.X509CertificatePem)) return null;
        try
        {
            using var x509 = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
            return DotNetUtilities.FromX509Certificate(x509);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Builds the CRL's Authority Key Identifier from the issuing certificate. Uses the
    /// certificate's Subject Key Identifier verbatim when present (RFC 5280 §5.2.1 requires
    /// the CRL AKI to match the CA cert's SKI); otherwise derives it from the public key.
    /// </summary>
    internal static AuthorityKeyIdentifier BuildAuthorityKeyIdentifier(Org.BouncyCastle.X509.X509Certificate issuerCert)
    {
        var skiOctets = issuerCert.GetExtensionValue(X509Extensions.SubjectKeyIdentifier);
        if (skiOctets != null)
        {
            var ski = SubjectKeyIdentifier.GetInstance(X509ExtensionUtilities.FromExtensionValue(skiOctets));
            return new AuthorityKeyIdentifier(ski.GetKeyIdentifier());
        }

        return X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerCert.GetPublicKey());
    }
}

public class CrlStatusSummary
{
    public int CaId { get; init; }
    public string CaName { get; init; } = string.Empty;
    public string TrustDomainName { get; init; } = string.Empty;
    public long? LatestCrlNumber { get; init; }
    public DateTime NextUpdate { get; init; }
    public bool HasCrl { get; init; }
    public bool NeedsRenewal { get; init; }
    public int RevokedCount { get; init; }
}
