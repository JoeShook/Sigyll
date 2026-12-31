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
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

public record SingleImportResult
{
    public bool Success { get; init; }
    public bool AlreadyExists { get; init; }
    public bool NeedsCaSelection { get; init; }
    public string? Error { get; init; }
    public string? ImportedName { get; init; }

    /// <summary>
    /// When a public-only certificate was imported and its public key matched a certificate
    /// already stored with a private key (e.g. a CSR renewal that reused the key), the name of
    /// that certificate. The imported certificate was stored with the paired private key.
    /// </summary>
    public string? KeyPairedFrom { get; init; }

    /// <summary>Where a certificate that is already present is: its trust domain and its place in the hierarchy.</summary>
    public CertificateLocation? ExistingLocation { get; init; }

    /// <summary>When the certificate was already present without its private key, whether the file's key was added.</summary>
    public bool KeyAdded { get; init; }

    public static SingleImportResult Imported(string name, string? keyPairedFrom = null) =>
        new() { Success = true, ImportedName = name, KeyPairedFrom = keyPairedFrom };
    public static SingleImportResult Merged(CertificateLocation location, bool keyAdded) =>
        new() { Success = true, AlreadyExists = true, ImportedName = location.Name, ExistingLocation = location, KeyAdded = keyAdded };
    public static SingleImportResult NoCaFound() => new() { NeedsCaSelection = true };
    public static SingleImportResult Failed(string error, CertificateLocation? existing = null) =>
        new() { Error = error, ExistingLocation = existing };
}

/// <summary>Where a stored certificate is.</summary>
/// <param name="Path">The certificate's CA chain from its root, ending with its own name.</param>
public record CertificateLocation(
    int TrustDomainId, string TrustDomainName, string Name, string Thumbprint, IReadOnlyList<string> Path)
{
    /// <summary>"trust domain 'X', at Root › Intermediate › Name".</summary>
    public string Describe() => $"trust domain '{TrustDomainName}', at {string.Join(" › ", Path)}";
}

public class CertificateImportService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CertificateImportService> _logger;

    public CertificateImportService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CertificateImportService> logger,
        AuditTrail? audit = null,
        ImportFolder? importFolder = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
        _importFolder = importFolder ?? ImportFolder.Off;
    }

    private readonly AuditTrail _audit;
    private readonly ImportFolder _importFolder;

    /// <summary>
    /// Imports a single parsed certificate into the database.
    /// Handles dedup by thumbprint, AKI/SKI chain matching, and entity creation.
    /// Returns NeedsCaSelection if no issuing CA can be determined automatically.
    /// </summary>
    public async Task<SingleImportResult> ImportParsedCertificateAsync(
        ParsedCertificate parsed,
        int trustDomainId,
        string? name = null,
        string? password = null,
        int? issuingCaId = null,
        byte[]? rawFileOverride = null,
        CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var cert = parsed.Certificate;
        var thumbprint = cert.Thumbprint;
        var fileBytes = rawFileOverride ?? parsed.RawFileBytes;
        var certName = name ?? Path.GetFileNameWithoutExtension(parsed.FileName);

        // --- Dedup: check existing by thumbprint ---
        var existingCa = await db.CaCertificates
            .FirstOrDefaultAsync(c => c.Thumbprint == thumbprint && c.TrustDomainId == trustDomainId, ct);
        if (existingCa != null)
        {
            if (parsed.HasPrivateKey && existingCa.EncryptedPfxBytes == null)
            {
                if ((RefuseSecondKey(existingCa.Name, existingCa.StoreProviderHint)
                     ?? await RefuseSoftwareCaKeyAsync(db, trustDomainId, existingCa.Name, ct)) is { } refusal)
                    return SingleImportResult.Failed(refusal, await LocateAsync(db, thumbprint, ct));
                existingCa.EncryptedPfxBytes = fileBytes;
                existingCa.PfxPassword = password;
                existingCa.CertSecurityLevel = CertSecurityLevel.Software;
                await db.SaveChangesAsync(ct);
                await _audit.RecordAsync(identity, AuditActions.CertificateImported, AuditTarget.Of(existingCa),
                    "Its private key was imported into the existing certificate.", ct: ct);
                return SingleImportResult.Merged(await LocateAsync(db, thumbprint, ct) ?? throw MissingRow(), keyAdded: true);
            }
            return SingleImportResult.Merged(await LocateAsync(db, thumbprint, ct) ?? throw MissingRow(), keyAdded: false);
        }

        var existingIssued = await db.IssuedCertificates
            .Include(i => i.IssuingCaCertificate)
            .FirstOrDefaultAsync(c => c.Thumbprint == thumbprint
                && c.IssuingCaCertificate.TrustDomainId == trustDomainId, ct);
        if (existingIssued != null)
        {
            if (parsed.HasPrivateKey && existingIssued.EncryptedPfxBytes == null)
            {
                if (RefuseSecondKey(existingIssued.Name, existingIssued.StoreProviderHint) is { } refusal)
                    return SingleImportResult.Failed(refusal, await LocateAsync(db, thumbprint, ct));
                existingIssued.EncryptedPfxBytes = fileBytes;
                existingIssued.PfxPassword = password;
                existingIssued.CertSecurityLevel = CertSecurityLevel.Software;
                await db.SaveChangesAsync(ct);
                await _audit.RecordAsync(identity, AuditActions.CertificateImported, AuditTarget.Of(existingIssued),
                    "Its private key was imported into the existing certificate.", ct: ct);
                return SingleImportResult.Merged(await LocateAsync(db, thumbprint, ct) ?? throw MissingRow(), keyAdded: true);
            }
            return SingleImportResult.Merged(await LocateAsync(db, thumbprint, ct) ?? throw MissingRow(), keyAdded: false);
        }

        // --- A certificate is held by one trust domain only ---
        if (await LocateAsync(db, thumbprint, ct) is { } holder)
            return SingleImportResult.Failed(
                $"'{certName.Trim()}' is already present as '{holder.Name}' in {holder.Describe()}. " +
                "A certificate can be in only one trust domain; import it there or move it.", holder);

        if (parsed is { HasPrivateKey: true, DetectedRole: DetectedCertRole.RootCa or DetectedCertRole.IntermediateCa }
            && await RefuseSoftwareCaKeyAsync(db, trustDomainId, certName.Trim(), ct) is { } noSoftwareKey)
            return SingleImportResult.Failed(noSoftwareKey);

        // --- Public-only import: pair with a stored private key if the public key is already known ---
        // This completes the CSR round trip: the operator generated a CSR with an existing key,
        // the external CA returned a new certificate, and importing that .cer should yield an
        // operational certificate rather than a trust-only one.
        var hasPrivateKey = parsed.HasPrivateKey;
        string? keyPairedFrom = null;
        KeyDonor? donor = null;
        if (!hasPrivateKey)
        {
            donor = await FindKeyDonorAsync(db, trustDomainId, cert, ct);
            if (donor != null)
            {
                try
                {
                    fileBytes = BuildPfxWithDonorKey(cert, donor);
                    password = donor.PfxPassword;
                    hasPrivateKey = true;
                    keyPairedFrom = donor.Name;
                    _logger.LogInformation(
                        "Imported certificate '{Name}' paired with private key from '{Donor}' (same public key)",
                        certName, donor.Name);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Public key matched '{Donor}' but the stored key could not be attached; importing as trust-only", donor.Name);
                    donor = null;
                }
            }
        }

        // --- Public-only import matching an outbound CSR request: this is the CA's answer ---
        // The request holds the private key that signed the CSR; attach it so the certificate
        // arrives operational, then mark the request fulfilled once the row exists.
        ExternalCertificateRequest? pendingRequest = null;
        if (!hasPrivateKey)
        {
            pendingRequest = await FindPendingRequestAsync(db, trustDomainId, cert, ct);
            if (pendingRequest != null)
            {
                try
                {
                    fileBytes = BuildPfxWithRequestKey(cert, pendingRequest);
                    password = pendingRequest.KeyPassword;
                    hasPrivateKey = true;
                    keyPairedFrom = $"CSR request '{pendingRequest.Name}'";
                    _logger.LogInformation(
                        "Imported certificate '{Name}' fulfils external CA request '{Request}' (ID {RequestId})",
                        certName, pendingRequest.Name, pendingRequest.Id);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Certificate matched CSR request '{Request}' but its key could not be attached; importing as trust-only", pendingRequest.Name);
                    pendingRequest = null;
                }
            }
        }

        // --- A PKCS #12 file with its chain: bring in the CA certificates it carries first, so this certificate
        // finds its issuer even when the trust domain doesn't hold it yet ---
        var caRefusals = parsed.HasPrivateKey
            ? await ImportCarriedCaCertificatesAsync(parsed, fileBytes, password, trustDomainId, ct)
            : [];

        CaCertificate? newCa = null;
        IssuedCertificate? newIssued = null;

        // --- New cert: determine chain placement ---
        if (parsed.DetectedRole is DetectedCertRole.RootCa or DetectedCertRole.IntermediateCa)
        {
            int? parentId = null;
            if (parsed.DetectedRole == DetectedCertRole.IntermediateCa)
            {
                parentId = issuingCaId;
                if (parentId == null && parsed.AuthorityKeyIdentifier != null)
                    parentId = await CertificateManagementService.FindCaBySkiInternalAsync(
                        db, trustDomainId, parsed.AuthorityKeyIdentifier, ct);
                parentId ??= await CertificateManagementService.FindCaByDnAndSignatureInternalAsync(
                    db, trustDomainId, cert, ct);
            }

            var caDonor = donor?.EntityType == "CaCertificate" ? donor : null;
            newCa = new CaCertificate
            {
                TrustDomainId = trustDomainId,
                ParentId = parentId,
                Name = certName.Trim(),
                Subject = cert.Subject,
                X509CertificatePem = cert.ExportCertificatePem(),
                EncryptedPfxBytes = hasPrivateKey ? fileBytes : null,
                PfxPassword = hasPrivateKey ? password : null,
                Thumbprint = thumbprint,
                SerialNumber = cert.SerialNumber,
                KeyAlgorithm = parsed.Algorithm,
                KeySize = parsed.KeySize,
                NotBefore = cert.NotBefore.ToUniversalTime(),
                NotAfter = cert.NotAfter.ToUniversalTime(),
                CertSecurityLevel = CertSecurityLevel.Software,
                // Same key as an existing CA cert ⇒ this is a re-signed successor; record lineage
                RenewalOfId = caDonor?.Id,
                Version = caDonor != null ? caDonor.Version + 1 : 1,
                Enabled = true
            };
            db.CaCertificates.Add(newCa);
        }
        else
        {
            // End-entity cert
            var resolvedCaId = issuingCaId;
            if (resolvedCaId == null && parsed.AuthorityKeyIdentifier != null)
                resolvedCaId = await CertificateManagementService.FindCaBySkiInternalAsync(
                    db, trustDomainId, parsed.AuthorityKeyIdentifier, ct);
            resolvedCaId ??= await CertificateManagementService.FindCaByDnAndSignatureInternalAsync(
                db, trustDomainId, cert, ct);

            if (resolvedCaId == null)
                return caRefusals.Count > 0
                    ? SingleImportResult.Failed(
                        $"The file's CA certificates could not be imported here: {string.Join(" ", caRefusals)}")
                    : SingleImportResult.NoCaFound();

            var issuedDonor = donor?.EntityType == "IssuedCertificate" ? donor : null;
            newIssued = new IssuedCertificate
            {
                IssuingCaCertificateId = resolvedCaId.Value,
                Name = certName.Trim(),
                Subject = cert.Subject,
                SubjectAltNames = parsed.SubjectAltNames,
                X509CertificatePem = cert.ExportCertificatePem(),
                EncryptedPfxBytes = hasPrivateKey ? fileBytes : null,
                PfxPassword = hasPrivateKey ? password : null,
                Thumbprint = thumbprint,
                SerialNumber = cert.SerialNumber,
                KeyAlgorithm = parsed.Algorithm,
                KeySize = parsed.KeySize,
                NotBefore = cert.NotBefore.ToUniversalTime(),
                NotAfter = cert.NotAfter.ToUniversalTime(),
                RenewalOfId = issuedDonor?.Id,
                Version = issuedDonor != null ? issuedDonor.Version + 1 : 1,
                Enabled = true
            };
            db.IssuedCertificates.Add(newIssued);
        }

        await db.SaveChangesAsync(ct);

        if (pendingRequest != null)
        {
            await MarkRequestFulfilledAsync(db, pendingRequest, newCa, newIssued, thumbprint, ct);
        }

        var importedTarget = newCa != null ? AuditTarget.Of(newCa) : AuditTarget.Of(newIssued!, trustDomainId);
        var keyNote = pendingRequest != null ? $"paired with the key of request #{pendingRequest.Id}"
            : keyPairedFrom != null ? $"paired with the key of {keyPairedFrom}"
            : parsed.HasPrivateKey ? "with its private key" : "certificate only";
        await _audit.RecordAsync(identity, AuditActions.CertificateImported, importedTarget,
            $"Imported from {parsed.FileName}, {keyNote}.", ct: ct);

        return SingleImportResult.Imported(certName.Trim(), keyPairedFrom);
    }

    /// <summary>Why a file's key can't be added to a certificate whose key is held elsewhere; null when it can. Signing
    /// goes to the key store the certificate names, so the copy would only be one more place the key could leak from.</summary>
    private static string? RefuseSecondKey(string name, string? storeProviderHint) =>
        string.IsNullOrEmpty(storeProviderHint) ? null
            : $"'{name}' has its key in {storeProviderHint.Split(':')[0]}, so the file's key was not added to it.";

    /// <summary>Why a CA's key in a file can't come into this trust domain; null when it can.</summary>
    private static async Task<string?> RefuseSoftwareCaKeyAsync(SigyllDbContext db, int trustDomainId, string caName, CancellationToken ct)
    {
        var trustDomain = await db.TrustDomains.AsNoTracking().Where(t => t.Id == trustDomainId)
            .Select(t => new { t.Name, t.RequireHardwareKeys }).FirstOrDefaultAsync(ct);
        return trustDomain is { RequireHardwareKeys: true }
            ? $"Trust domain '{trustDomain.Name}' requires CA keys held in an HSM, and the file holds the key of CA '{caName}'."
            : null;
    }

    /// <summary>
    /// Imports the CA certificates a PKCS #12 file carries besides its own, without keys, named after their common
    /// names. One that is already in the trust domain is left as it is; one that can't be imported is logged and
    /// skipped, so the certificate the file is for is still imported if its issuer is found.
    /// </summary>
    /// <returns>Why each CA certificate that wasn't imported was refused.</returns>
    private async Task<List<string>> ImportCarriedCaCertificatesAsync(
        ParsedCertificate parsed, byte[] fileBytes, string? password, int trustDomainId, CancellationToken ct)
    {
        var refusals = new List<string>();
        foreach (var ca in CertificateParsingService.ParseCaChain(fileBytes, parsed.FileName, password))
        {
            using var certificate = ca.Certificate;
            if (certificate.Thumbprint == parsed.Certificate.Thumbprint) continue;

            var commonName = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            var name = string.IsNullOrWhiteSpace(commonName) ? certificate.Subject : commonName;
            var result = await ImportParsedCertificateAsync(ca, trustDomainId, name, ct: ct);
            if (result.Error != null)
            {
                refusals.Add(result.Error);
                _logger.LogWarning("CA certificate '{Name}' carried in {File} was not imported: {Error}",
                    name, parsed.FileName, result.Error);
            }
        }

        return refusals;
    }

    /// <summary>
    /// Where the certificate with this thumbprint is stored, if it is. Thumbprints are unique across all trust
    /// domains, so a certificate held by one can't be imported into another.
    /// </summary>
    public static async Task<CertificateLocation?> LocateAsync(SigyllDbContext db, string thumbprint, CancellationToken ct = default)
    {
        int? caId;
        string name;
        var ca = await db.CaCertificates.AsNoTracking().Where(c => c.Thumbprint == thumbprint)
            .Select(c => new { c.Id, c.Name }).FirstOrDefaultAsync(ct);
        if (ca != null)
        {
            caId = ca.Id;
            name = ca.Name;
        }
        else
        {
            var issued = await db.IssuedCertificates.AsNoTracking().Where(c => c.Thumbprint == thumbprint)
                .Select(c => new { c.IssuingCaCertificateId, c.Name }).FirstOrDefaultAsync(ct);
            if (issued == null) return null;
            caId = issued.IssuingCaCertificateId;
            name = issued.Name;
        }

        // The CA chain above it, root first; a CA is its own last element.
        var chain = new List<string>();
        var trustDomainId = 0;
        var seen = new HashSet<int>();
        while (caId is int id && seen.Add(id))
        {
            var step = await db.CaCertificates.AsNoTracking().Where(c => c.Id == id)
                .Select(c => new { c.Name, c.ParentId, c.TrustDomainId }).SingleAsync(ct);
            chain.Insert(0, step.Name);
            trustDomainId = step.TrustDomainId;
            caId = step.ParentId;
        }
        if (ca == null) chain.Add(name);

        var trustDomainName = await db.TrustDomains.AsNoTracking().Where(t => t.Id == trustDomainId)
            .Select(t => t.Name).SingleAsync(ct);
        return new CertificateLocation(trustDomainId, trustDomainName, name, thumbprint, chain);
    }

    private static InvalidOperationException MissingRow() =>
        new("The certificate found a moment ago is no longer stored.");

    /// <summary>
    /// Finds a pending outbound CSR request whose key pair matches the certificate being imported.
    /// Requests in the target trust domain win; otherwise any pending request with that key.
    /// </summary>
    private static async Task<ExternalCertificateRequest?> FindPendingRequestAsync(
        SigyllDbContext db, int trustDomainId, X509Certificate2 cert, CancellationToken ct)
    {
        var publicKeyThumbprint = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));

        var matches = await db.ExternalCertificateRequests
            .Where(r => r.Status == ExternalRequestStatus.Pending && r.PublicKeyThumbprint == publicKeyThumbprint)
            .OrderByDescending(r => r.TrustDomainId == trustDomainId)
            .ThenByDescending(r => r.CreatedAt)
            .ToListAsync(ct);

        return matches.FirstOrDefault();
    }

    private static byte[] BuildPfxWithRequestKey(X509Certificate2 cert, ExternalCertificateRequest request)
    {
        using var key = CsrSigningKey.ImportEncryptedPkcs8(
            request.KeyAlgorithm, request.KeySize, request.EncryptedPrivateKeyPem, request.KeyPassword!);
        using var paired = key.AttachPrivateKey(cert);
        return Pkcs12Writer.Write(paired, request.KeyPassword!);
    }

    private static async Task MarkRequestFulfilledAsync(
        SigyllDbContext db, ExternalCertificateRequest request,
        CaCertificate? newCa, IssuedCertificate? newIssued, string thumbprint, CancellationToken ct)
    {
        request.Status = ExternalRequestStatus.Fulfilled;
        request.FulfilledAt = DateTime.UtcNow;
        request.FulfilledThumbprint = thumbprint;

        if (newCa != null)
        {
            request.FulfilledCertificateId = newCa.Id;
            request.FulfilledEntityType = "CaCertificate";
            if (request.ModeledOnEntityType == "CaCertificate" && request.ModeledOnCertificateId is int modelId
                && await db.CaCertificates.FindAsync([modelId], ct) is { } model
                && ExternalCertificateRequestService.SameSubject(newCa.X509CertificatePem, model.X509CertificatePem))
            {
                newCa.RenewalOfId = model.Id;
                newCa.Version = model.Version + 1;
            }
        }
        else if (newIssued != null)
        {
            request.FulfilledCertificateId = newIssued.Id;
            request.FulfilledEntityType = "IssuedCertificate";
            if (request.ModeledOnEntityType == "IssuedCertificate" && request.ModeledOnCertificateId is int modelId
                && await db.IssuedCertificates.FindAsync([modelId], ct) is { } model
                && ExternalCertificateRequestService.SameSubject(newIssued.X509CertificatePem, model.X509CertificatePem))
            {
                newIssued.RenewalOfId = model.Id;
                newIssued.Version = model.Version + 1;
            }
        }

        await db.SaveChangesAsync(ct);
    }

    /// <summary>A stored certificate whose private key matches a certificate being imported.</summary>
    private sealed record KeyDonor(int Id, string EntityType, string Name, int Version, byte[] PfxBytes, string? PfxPassword);

    /// <summary>
    /// Finds a non-archived certificate in the trust domain that holds a software private key
    /// for exactly the same public key as <paramref name="cert"/>. Candidates are narrowed by
    /// key algorithm/size first so only a handful of PEMs are parsed.
    /// </summary>
    private static async Task<KeyDonor?> FindKeyDonorAsync(
        SigyllDbContext db, int trustDomainId, X509Certificate2 cert, CancellationToken ct)
    {
        var spki = cert.PublicKey.ExportSubjectPublicKeyInfo();

        var caCandidates = await db.CaCertificates
            .Where(c => c.TrustDomainId == trustDomainId
                        && !c.IsArchived
                        && c.EncryptedPfxBytes != null
                        && c.CertSecurityLevel == CertSecurityLevel.Software
                        && c.Thumbprint != cert.Thumbprint)
            .OrderByDescending(c => c.NotAfter)
            .Select(c => new { c.Id, c.Name, c.Version, c.X509CertificatePem, c.EncryptedPfxBytes, c.PfxPassword })
            .ToListAsync(ct);

        foreach (var c in caCandidates)
        {
            if (PublicKeyMatches(c.X509CertificatePem, spki))
                return new KeyDonor(c.Id, "CaCertificate", c.Name, c.Version, c.EncryptedPfxBytes!, c.PfxPassword);
        }

        var issuedCandidates = await db.IssuedCertificates
            .Where(i => i.IssuingCaCertificate.TrustDomainId == trustDomainId
                        && !i.IsArchived
                        && i.EncryptedPfxBytes != null
                        && i.CertSecurityLevel == CertSecurityLevel.Software
                        && i.Thumbprint != cert.Thumbprint)
            .OrderByDescending(i => i.NotAfter)
            .Select(i => new { i.Id, i.Name, i.Version, i.X509CertificatePem, i.EncryptedPfxBytes, i.PfxPassword })
            .ToListAsync(ct);

        foreach (var i in issuedCandidates)
        {
            if (PublicKeyMatches(i.X509CertificatePem, spki))
                return new KeyDonor(i.Id, "IssuedCertificate", i.Name, i.Version, i.EncryptedPfxBytes!, i.PfxPassword);
        }

        return null;
    }

    private static bool PublicKeyMatches(string? pem, byte[] spki)
    {
        if (string.IsNullOrWhiteSpace(pem)) return false;
        try
        {
            using var candidate = X509Certificate2.CreateFromPem(pem);
            return candidate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Attaches the donor's private key to the new certificate and re-exports as PKCS#12.</summary>
    private static byte[] BuildPfxWithDonorKey(X509Certificate2 cert, KeyDonor donor)
    {
        using var donorCert = X509CertificateLoader.LoadPkcs12(donor.PfxBytes, donor.PfxPassword,
            Pkcs12KeyStorage.InMemoryExportable);

        using var rsa = donorCert.GetRSAPrivateKey();
        if (rsa != null)
        {
            using var paired = cert.CopyWithPrivateKey(rsa);
            return Pkcs12Writer.Write(paired, donor.PfxPassword ?? string.Empty);
        }

        using var ecdsa = donorCert.GetECDsaPrivateKey();
        if (ecdsa != null)
        {
            using var paired = cert.CopyWithPrivateKey(ecdsa);
            return Pkcs12Writer.Write(paired, donor.PfxPassword ?? string.Empty);
        }

        throw new InvalidOperationException("Donor private key algorithm is not supported.");
    }

    /// <summary>
    /// Looks into the import folder, or a folder in it, and returns a preview of what can be imported: each folder
    /// there is one trust domain. Nothing is imported. Every scan is in the audit trail, a refused one included.
    /// </summary>
    /// <param name="folder">A path in the import folder; empty for the import folder itself.</param>
    /// <param name="passwords">Passwords for single files, by full path; any other file is opened with
    /// <paramref name="pfxPassword"/>. A file that opens with neither is listed in
    /// <see cref="ImportPreviewViewModel.FilesNeedingPassword"/>.</param>
    /// <exception cref="ImportFolderException">Folder import is off, the path is not in the import folder, or it can't be read.</exception>
    public async Task<List<ImportPreviewViewModel>> ScanCertStoreAsync(
        string? folder, string pfxPassword, IReadOnlyDictionary<string, string>? passwords = null)
    {
        // What it finds can only be imported by an Admin, and it reads folders of the server.
        var identity = await _operator.DemandAsync(Permission.Administer);

        var results = new List<ImportPreviewViewModel>();
        string scanned;
        try
        {
            scanned = _importFolder.Resolve(folder);
            if (!Directory.Exists(scanned))
                throw new ImportFolderException($"There is no folder \"{folder?.Trim()}\" in the import folder.");
            foreach (var trustDomainDir in Directory.GetDirectories(scanned).OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
                results.Add(Preview(trustDomainDir, pfxPassword, passwords));
        }
        catch (Exception ex) when (ex is ImportFolderException or IOException or UnauthorizedAccessException)
        {
            var refusal = ex as ImportFolderException ?? new ImportFolderException($"The folder could not be read: {ex.Message}");
            await _audit.RecordAsync(identity, AuditActions.ImportFolderScanned, null,
                $"Scan of \"{Named(folder)}\" refused: 0 items found, 0 imported. {refusal.Message}", succeeded: false);
            throw refusal;
        }

        var items = results.Sum(p => p.RootCaCount + p.IntermediateCount + p.IssuedCertCount + p.CrlCount);
        await _audit.RecordAsync(identity, AuditActions.ImportFolderScanned, null,
            $"Scanned {scanned}: {items} items found, 0 imported."
            + (results.Count > 0 ? $" Folders: {string.Join(", ", results.Select(p => p.TrustDomainName))}." : ""));
        return results;
    }

    /// <summary>What an operator typed, as the audit trail keeps it: not without end.</summary>
    private static string Named(string? path) => path is { Length: > 500 } ? path[..500] + "..." : path ?? "";

    /// <summary>What one trust domain's folder holds.</summary>
    private ImportPreviewViewModel Preview(string trustDomainDir, string pfxPassword, IReadOnlyDictionary<string, string>? passwords)
    {
        var preview = new ImportPreviewViewModel
        {
            TrustDomainName = Path.GetFileName(trustDomainDir),
            DirectoryPath = trustDomainDir
        };

        try
        {
            var files = FilesOf(trustDomainDir, preview.Errors);
            preview.RootCaCount = files.Roots.Length;
            preview.IntermediateCount = files.Intermediates.Length;
            preview.IssuedCertCount = files.Issued.Length;
            preview.CrlCount = files.Crls.Length;

            // Every PKCS #12 file must open with its password, or the operator is asked for one.
            foreach (var pfxFile in files.Roots.Concat(files.Intermediates).Concat(files.Issued))
            {
                if (!Pkcs12Opens(pfxFile, PasswordFor(pfxFile, pfxPassword, passwords)))
                    preview.FilesNeedingPassword.Add(Path.GetFullPath(pfxFile));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            preview.Errors.Add($"The folder could not be read: {ex.Message}");
        }
        return preview;
    }

    /// <summary>The files a folder import takes from one trust domain's folder.</summary>
    private sealed record TrustDomainFiles(string[] Roots, string[] Intermediates, string[] Issued, string[] Crls)
    {
        public int Count => Roots.Length + Intermediates.Length + Issued.Length + Crls.Length;
    }

    /// <summary>
    /// The files of one trust domain's folder: the root CAs in it, and what is in its <c>intermediates</c>,
    /// <c>issued</c> and <c>crl</c> folders. One that is a link out of the import folder is left out and named in
    /// <paramref name="errors"/>.
    /// </summary>
    private TrustDomainFiles FilesOf(string trustDomainDir, List<string> errors)
    {
        return new TrustDomainFiles(
            FilesIn("", ".pfx", ".p12"), FilesIn("intermediates", ".pfx", ".p12"), FilesIn("issued", ".pfx", ".p12"), FilesIn("crl", ".crl"));

        string[] FilesIn(string part, params string[] extensions)
        {
            var dir = Path.Combine(trustDomainDir, part);
            if (!Directory.Exists(dir))
                return [];
            if (!StaysInside(dir))
                return [];
            return Directory.GetFiles(dir)
                .Where(f => extensions.Contains(Path.GetExtension(f).ToLowerInvariant()))
                .Where(StaysInside)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        bool StaysInside(string path)
        {
            if (_importFolder.Contains(Path.TrimEndingDirectorySeparator(path)))
                return true;
            errors.Add($"{Path.GetFileName(Path.TrimEndingDirectorySeparator(path))} is a link to somewhere outside the import folder, so it was not read.");
            return false;
        }
    }

    /// <summary>
    /// Imports all certificates from a trustDomain directory into the database, as a new trust domain. Like adding
    /// one, that is for an Admin. An import that is turned away is in the audit trail too.
    /// </summary>
    /// <param name="trustDomainDir">The trust domain's folder: a path in the import folder.</param>
    /// <param name="passwords">Passwords for single files, by full path; any other file is opened with
    /// <paramref name="pfxPassword"/>.</param>
    public async Task<(int imported, List<string> errors)> ImportTrustDomainAsync(
        string trustDomainDir,
        string pfxPassword,
        IReadOnlyDictionary<string, string>? passwords = null,
        CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        var errors = new List<string>();
        int imported = 0;
        TrustDomainFiles files;
        try
        {
            var named = trustDomainDir;
            trustDomainDir = _importFolder.Resolve(named);
            if (!Directory.Exists(trustDomainDir))
                throw new ImportFolderException($"There is no folder \"{named.Trim()}\" in the import folder.");
            files = FilesOf(trustDomainDir, errors);
        }
        catch (Exception ex) when (ex is ImportFolderException or IOException or UnauthorizedAccessException)
        {
            var refusal = ex is ImportFolderException ? ex.Message : $"The folder could not be read: {ex.Message}";
            await _audit.RecordAsync(identity, AuditActions.TreeImported, null,
                $"Import of the folder \"{Named(trustDomainDir)}\" refused: 0 items found, 0 imported. {refusal}", succeeded: false, ct: ct);
            return (0, [refusal]);
        }

        var trustDomainName = Path.GetFileName(trustDomainDir);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        // Check if trustDomain already exists
        var existingTrustDomain = await db.TrustDomains
            .FirstOrDefaultAsync(c => c.Name == trustDomainName, ct);

        if (existingTrustDomain != null)
        {
            var refusal = $"Trust domain '{trustDomainName}' already exists. Delete it first to re-import.";
            await _audit.RecordAsync(identity, AuditActions.TreeImported, AuditTarget.Of(existingTrustDomain),
                $"Import of the folder {trustDomainDir} refused: {files.Count} items found, 0 imported. {refusal}", succeeded: false, ct: ct);
            return (0, [refusal]);
        }

        var trustDomain = new TrustDomain
        {
            Name = trustDomainName,
            Description = $"Imported from {trustDomainDir}",
            Enabled = true
        };
        db.TrustDomains.Add(trustDomain);
        await db.SaveChangesAsync(ct);

        // Import root CAs
        var rootCas = new Dictionary<string, CaCertificate>(); // SKI -> entity
        foreach (var pfxFile in files.Roots)
        {
            try
            {
                var (entity, ski) = await ImportCaCertificateAsync(db, pfxFile, PasswordFor(pfxFile, pfxPassword, passwords), trustDomain.Id, null, ct);
                if (ski != null)
                {
                    rootCas[ski] = entity;
                }
                imported++;
                _logger.LogInformation("Imported root CA: {Name}", entity.Name);
            }
            catch (Exception ex)
            {
                errors.Add($"Error importing {Path.GetFileName(pfxFile)}: {ex.Message}");
                _logger.LogError(ex, "Error importing root CA {File}", pfxFile);
            }
        }

        // Import intermediates
        var intermediates = new Dictionary<string, CaCertificate>(); // SKI -> entity

        foreach (var pfxFile in files.Intermediates)
        {
            try
            {
                using var cert = X509CertificateLoader.LoadPkcs12FromFile(pfxFile,
                    PasswordFor(pfxFile, pfxPassword, passwords), X509KeyStorageFlags.Exportable);
                var aki = GetAuthorityKeyIdentifier(cert);
                int? parentId = null;

                if (aki != null && rootCas.TryGetValue(aki, out var parentCa))
                {
                    parentId = parentCa.Id;
                }
                else if (rootCas.Count == 1)
                {
                    // Fallback: if there's only one root CA, use it
                    parentId = rootCas.Values.First().Id;
                }

                var (entity, ski) = await ImportCaCertificateAsync(db, pfxFile, PasswordFor(pfxFile, pfxPassword, passwords), trustDomain.Id, parentId, ct);
                if (ski != null)
                {
                    intermediates[ski] = entity;
                }
                imported++;
                _logger.LogInformation("Imported intermediate: {Name}", entity.Name);
            }
            catch (Exception ex)
            {
                errors.Add($"Error importing {Path.GetFileName(pfxFile)}: {ex.Message}");
                _logger.LogError(ex, "Error importing intermediate {File}", pfxFile);
            }
        }

        // Import issued certs
        foreach (var pfxFile in files.Issued)
        {
            try
            {
                using var cert = X509CertificateLoader.LoadPkcs12FromFile(pfxFile,
                    PasswordFor(pfxFile, pfxPassword, passwords), X509KeyStorageFlags.Exportable);
                var aki = GetAuthorityKeyIdentifier(cert);
                int? issuingCaId = null;

                // Try to match to intermediate first, then root
                if (aki != null)
                {
                    if (intermediates.TryGetValue(aki, out var issuingIntermediate))
                    {
                        issuingCaId = issuingIntermediate.Id;
                    }
                    else if (rootCas.TryGetValue(aki, out var issuingRoot))
                    {
                        issuingCaId = issuingRoot.Id;
                    }
                }

                if (issuingCaId == null)
                {
                    // Fallback: if there's one intermediate, use it
                    if (intermediates.Count == 1)
                    {
                        issuingCaId = intermediates.Values.First().Id;
                    }
                    else if (rootCas.Count == 1 && intermediates.Count == 0)
                    {
                        issuingCaId = rootCas.Values.First().Id;
                    }
                    else
                    {
                        errors.Add($"Cannot determine issuer for {Path.GetFileName(pfxFile)}");
                        continue;
                    }
                }

                var entity = ImportIssuedCertificate(cert, pfxFile, PasswordFor(pfxFile, pfxPassword, passwords), issuingCaId.Value);
                db.IssuedCertificates.Add(entity);
                await db.SaveChangesAsync(ct);
                imported++;
                _logger.LogInformation("Imported issued cert: {Name}", entity.Name);
            }
            catch (Exception ex)
            {
                errors.Add($"Error importing {Path.GetFileName(pfxFile)}: {ex.Message}");
                _logger.LogError(ex, "Error importing issued cert {File}", pfxFile);
            }
        }

        // Import CRLs
        foreach (var crlFile in files.Crls)
        {
            try
            {
                var crlImported = await ImportCrlAsync(db, crlFile, rootCas, intermediates, ct);
                imported += crlImported;
            }
            catch (Exception ex)
            {
                errors.Add($"Error importing CRL {Path.GetFileName(crlFile)}: {ex.Message}");
                _logger.LogError(ex, "Error importing CRL {File}", crlFile);
            }
        }

        var caCount = await db.CaCertificates.CountAsync(c => c.TrustDomainId == trustDomain.Id, ct);
        var issuedCount = await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == trustDomain.Id, ct);
        var crlCount = await db.Crls.CountAsync(c => c.CaCertificate.TrustDomainId == trustDomain.Id, ct);
        await _audit.RecordAsync(identity, AuditActions.TreeImported, AuditTarget.Of(trustDomain),
            $"Created from the folder {trustDomainDir}, {files.Count} items found, {caCount + issuedCount + crlCount} imported: {caCount} CAs and {issuedCount} certificates with their private keys, {crlCount} CRLs." +
            (errors.Count > 0 ? $" {errors.Count} file(s) could not be imported." : ""), ct: ct);
        return (imported, errors);
    }

    private static string PasswordFor(string file, string defaultPassword, IReadOnlyDictionary<string, string>? passwords) =>
        passwords != null && passwords.TryGetValue(Path.GetFullPath(file), out var password) ? password : defaultPassword;

    /// <summary>Whether a PKCS #12 file a scan found opens with this password.</summary>
    /// <exception cref="ImportFolderException">The file is not in the import folder.</exception>
    public async Task<bool> FileOpensAsync(string file, string? password)
    {
        await _operator.DemandAsync(Permission.Administer);
        return Pkcs12Opens(_importFolder.Resolve(file), password);
    }

    private static bool Pkcs12Opens(string file, string? password)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12FromFile(file, password, Pkcs12KeyStorage.InMemory);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private async Task<(CaCertificate entity, string? ski)> ImportCaCertificateAsync(
        SigyllDbContext db,
        string pfxFile,
        string pfxPassword,
        int trustDomainId,
        int? parentId,
        CancellationToken ct)
    {
        using var cert = X509CertificateLoader.LoadPkcs12FromFile(pfxFile, pfxPassword,
            X509KeyStorageFlags.Exportable);
        var pfxBytes = File.ReadAllBytes(pfxFile);
        var pem = cert.ExportCertificatePem();
        var ski = GetSubjectKeyIdentifier(cert);

        var (algorithm, keySize) = GetKeyInfo(cert);

        var entity = new CaCertificate
        {
            TrustDomainId = trustDomainId,
            ParentId = parentId,
            Name = Path.GetFileNameWithoutExtension(pfxFile),
            Subject = cert.Subject,
            X509CertificatePem = pem,
            EncryptedPfxBytes = pfxBytes,
            PfxPassword = pfxPassword,
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            KeyAlgorithm = algorithm,
            KeySize = keySize,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            CrlDistributionPoint = GetCdpUrl(cert),
            AuthorityInfoAccessUri = GetAiaUrl(cert),
            CertSecurityLevel = CertSecurityLevel.Software,
            Enabled = true
        };

        db.CaCertificates.Add(entity);
        await db.SaveChangesAsync(ct);

        return (entity, ski);
    }

    private static IssuedCertificate ImportIssuedCertificate(
        X509Certificate2 cert,
        string pfxFile,
        string pfxPassword,
        int issuingCaId)
    {
        var pfxBytes = File.ReadAllBytes(pfxFile);
        var pem = cert.ExportCertificatePem();
        var (algorithm, keySize) = GetKeyInfo(cert);
        var sans = GetSubjectAltNames(cert);

        return new IssuedCertificate
        {
            IssuingCaCertificateId = issuingCaId,
            Name = Path.GetFileNameWithoutExtension(pfxFile),
            Subject = cert.Subject,
            SubjectAltNames = sans,
            X509CertificatePem = pem,
            EncryptedPfxBytes = pfxBytes,
            PfxPassword = pfxPassword,
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            KeyAlgorithm = algorithm,
            KeySize = keySize,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            Enabled = true
        };
    }

    private async Task<int> ImportCrlAsync(
        SigyllDbContext db,
        string crlFile,
        Dictionary<string, CaCertificate> rootCas,
        Dictionary<string, CaCertificate> intermediates,
        CancellationToken ct)
    {
        var crlBytes = File.ReadAllBytes(crlFile);
        var crlParser = new X509CrlParser();
        var crl = crlParser.ReadCrl(crlBytes);

        // Find the issuing CA by matching the CRL issuer to a CA subject
        var issuerDn = crl.IssuerDN.ToString();
        var named = rootCas.Values.Concat(intermediates.Values).Where(ca => DnMatch(ca.Subject, issuerDn)).ToList();
        var issuingCa = named.Find(ca => CrlSignature.IsBy(ca.X509CertificatePem, crl));

        if (issuingCa == null && named.Count > 0)
            throw new InvalidOperationException($"No CA named {issuerDn} here signed it.");

        if (issuingCa == null)
        {
            _logger.LogWarning("Cannot find issuing CA for CRL {File} (issuer: {Issuer})",
                Path.GetFileName(crlFile), issuerDn);
            return 0;
        }

        var crlNumber = CrlSignature.NumberOf(crl)
            ?? throw new InvalidOperationException("Its CRL number is too large for Sigyll to continue from.");

        // Create CRL entity
        var crlEntity = new Crl
        {
            CaCertificateId = issuingCa.Id,
            CrlNumber = crlNumber,
            ThisUpdate = crl.ThisUpdate.ToUniversalTime(),
            NextUpdate = crl.NextUpdate?.ToUniversalTime() ?? DateTime.MaxValue,
            SignatureAlgorithm = crl.SigAlgName,
            RawBytes = crlBytes,
            FileName = Path.GetFileName(crlFile),
            SignatureValid = true
        };

        db.Crls.Add(crlEntity);
        await db.SaveChangesAsync(ct);

        int imported = 0;
        var revokedCerts = crl.GetRevokedCertificates();

        if (revokedCerts != null)
        {
            foreach (X509CrlEntry entry in revokedCerts)
            {
                var revocation = new CertificateRevocation
                {
                    CrlId = crlEntity.Id,
                    RevokedCertSerialNumber = entry.SerialNumber.ToString(16).ToUpperInvariant(),
                    RevocationDate = entry.RevocationDate.ToUniversalTime(),
                    RevocationReason = entry.HasExtensions ? GetCrlReason(entry) : 0
                };

                db.CertificateRevocations.Add(revocation);
                imported++;
            }

            await db.SaveChangesAsync(ct);
        }

        _logger.LogInformation("Imported CRL #{CrlNumber} from {File}: {Count} revocations",
            crlNumber, Path.GetFileName(crlFile), imported);

        return imported + 1; // +1 for the CRL entity itself
    }

    private static int GetCrlReason(X509CrlEntry entry)
    {
        try
        {
            var reasonExt = entry.GetExtensionValue(
                Org.BouncyCastle.Asn1.X509.X509Extensions.ReasonCode);
            if (reasonExt != null)
            {
                var asn1 = Org.BouncyCastle.X509.Extension.X509ExtensionUtilities.FromExtensionValue(reasonExt);
                var reason = Org.BouncyCastle.Asn1.DerEnumerated.GetInstance(asn1);
                return reason.IntValueExact;
            }
        }
        catch
        {
            // Ignore parse errors
        }

        return 0;
    }

    private static string? GetSubjectKeyIdentifier(X509Certificate2 cert)
    {
        var skiExt = cert.Extensions["2.5.29.14"];
        if (skiExt == null) return null;

        var ski = new X509SubjectKeyIdentifierExtension(skiExt, skiExt.Critical);
        return ski.SubjectKeyIdentifier;
    }

    private static string? GetAuthorityKeyIdentifier(X509Certificate2 cert)
    {
        var akiExt = cert.Extensions["2.5.29.35"];
        if (akiExt?.RawData == null || akiExt.RawData.Length < 6) return null;

        // Parse AKI: SEQUENCE { [0] OCTET STRING keyIdentifier }
        // Skip the outer SEQUENCE tag+length and the [0] context tag+length
        try
        {
            var data = akiExt.RawData;
            int offset = 2; // skip SEQUENCE tag + length

            if (data[offset] == 0x80) // [0] implicit tag
            {
                var len = data[offset + 1];
                var keyId = new byte[len];
                Array.Copy(data, offset + 2, keyId, 0, len);
                return Convert.ToHexString(keyId);
            }
        }
        catch
        {
            // Ignore parse errors
        }

        return null;
    }

    private static string? GetCdpUrl(X509Certificate2 cert)
    {
        var cdpExt = cert.Extensions["2.5.29.31"];
        if (cdpExt == null) return null;

        // Simple extraction: find the URI in the raw data
        try
        {
            var rawData = cdpExt.RawData;
            return ExtractUriFromAsn1(rawData);
        }
        catch
        {
            return null;
        }
    }

    private static string? GetAiaUrl(X509Certificate2 cert)
    {
        var aiaExt = cert.Extensions["1.3.6.1.5.5.7.1.1"];
        if (aiaExt == null) return null;

        try
        {
            var rawData = aiaExt.RawData;
            return ExtractUriFromAsn1(rawData);
        }
        catch
        {
            return null;
        }
    }

    private static string? ExtractUriFromAsn1(byte[] data)
    {
        // Look for the IA5String/GeneralName tag 0x86 (uniformResourceIdentifier)
        for (int i = 0; i < data.Length - 2; i++)
        {
            if (data[i] == 0x86)
            {
                var len = data[i + 1];
                if (i + 2 + len <= data.Length)
                {
                    return System.Text.Encoding.ASCII.GetString(data, i + 2, len);
                }
            }
        }

        return null;
    }

    private static string? GetSubjectAltNames(X509Certificate2 cert)
    {
        var sanExt = cert.Extensions["2.5.29.17"];
        if (sanExt == null) return null;

        // An NPI otherName needs real ASN.1 decoding (its OID bytes would also confuse the tag scan
        // below), so such a SAN is described from the decoded names: the viewer shows the NPI and
        // re-issue keeps it.
        var decoded = CsrGenerationService.ExtractSubjectAltNames(cert);
        if (decoded.Any(s => s.Type == SanType.Npi))
            return string.Join("; ", decoded.Select(s => $"{s.Type}:{s.Value}"));

        var sans = new List<string>();
        var rawData = sanExt.RawData;

        // Parse: SEQUENCE of GeneralName
        // We look for tag 0x86 (URI) and 0x82 (DNS)
        for (int i = 0; i < rawData.Length - 2; i++)
        {
            if (rawData[i] == 0x86 || rawData[i] == 0x82) // URI or DNS
            {
                var len = rawData[i + 1];
                if (i + 2 + len <= rawData.Length)
                {
                    var value = System.Text.Encoding.ASCII.GetString(rawData, i + 2, len);
                    var prefix = rawData[i] == 0x86 ? "URI:" : "DNS:";
                    sans.Add($"{prefix}{value}");
                    i += 1 + len; // skip past this entry
                }
            }
        }

        return sans.Count > 0 ? string.Join("; ", sans) : null;
    }

    private static (string algorithm, int keySize) GetKeyInfo(X509Certificate2 cert)
    {
        var rsa = cert.GetRSAPublicKey();
        if (rsa != null)
        {
            return ("RSA", rsa.KeySize);
        }

        var ecdsa = cert.GetECDsaPublicKey();
        if (ecdsa != null)
        {
            return ("ECDSA", ecdsa.KeySize);
        }

        return ("Unknown", 0);
    }

    private static bool DnMatch(string dn1, string dn2)
    {
        var parts1 = ParseDnParts(dn1);
        var parts2 = ParseDnParts(dn2);
        return parts1.SetEquals(parts2);
    }

    private static HashSet<string> ParseDnParts(string dn)
    {
        var parts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in dn.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("ST=", StringComparison.OrdinalIgnoreCase))
                trimmed = "S=" + trimmed[3..];
            if (trimmed.StartsWith("s=", StringComparison.OrdinalIgnoreCase))
                trimmed = "S=" + trimmed[2..];
            parts.Add(trimmed);
        }
        return parts;
    }
}
