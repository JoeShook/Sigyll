#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Services.Tefca;
using Sigyll.Common.Validators;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services;

/// <summary>
/// Certificate generation engine. Creates Root CAs, Intermediate CAs, and end-entity
/// certificates using .NET's CertificateRequest API with extension helpers extracted
/// from Udap.PKI.Generator. Designed for consumption by UI, CLI, and API hosts.
/// Supports local (PFX) and remote (Vault Transit) signing via ISigningProvider.
/// </summary>
public class CertificateIssuanceService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CertificateIssuanceService> _logger;
    private readonly ISigningProvider _signingProvider;
    private readonly IssuanceValidator _validator;
    private readonly AuditTrail _audit;

    public CertificateIssuanceService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CertificateIssuanceService> logger,
        ISigningProvider? signingProvider = null,
        IssuanceValidator? validator = null,
        AuditTrail? audit = null,
        PublishedFiles? publishedFiles = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _publishedFiles = publishedFiles ?? PublishedFiles.Unrestricted;
        _signingProvider = signingProvider ?? new LocalSigningProvider();
        _validator = validator ?? new IssuanceValidator();
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    }

    private readonly PublishedFiles _publishedFiles;

    /// <summary>
    /// Puts an order for an end-entity certificate to <see cref="IssuanceGate"/>: why it is refused, or null. The
    /// frameworks the trust domain adopted are read here, in a query of their own, so the gate is told them
    /// whatever the caller loaded. A certificate belongs to the trust domain of the CA that signs it, so an order
    /// that names another trust domain than its CA's is put to the gate for both: naming another does not get
    /// round the CA's own.
    /// </summary>
    private static async Task<(IssuanceRule Rule, string Why)?> GateRefusalAsync(SigyllDbContext db, IssuanceEvidence evidence, TrustDomain trustDomain,
        int? issuingCaId, CertificateProfile profile, X500DistinguishedName subject, IReadOnlyList<SanEntry> subjectAltNames,
        DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        if (await RefusalInAsync(db, evidence, trustDomain, profile, subject, subjectAltNames, notBefore, notAfter) is { } refused)
            return refused;
        var issuers = await db.CaCertificates.Where(c => c.Id == issuingCaId && c.TrustDomainId != trustDomain.Id)
            .Select(c => c.TrustDomain).FirstOrDefaultAsync();
        return issuers is null ? null
            : await RefusalInAsync(db, evidence, issuers, profile, subject, subjectAltNames, notBefore, notAfter);
    }

    private static async Task<(IssuanceRule Rule, string Why)?> RefusalInAsync(SigyllDbContext db, IssuanceEvidence evidence, TrustDomain trustDomain,
        CertificateProfile profile, X500DistinguishedName subject, IReadOnlyList<SanEntry> subjectAltNames,
        DateTimeOffset notBefore, DateTimeOffset notAfter) =>
        IssuanceGate.Refusal(new IssuanceFacts
        {
            Evidence = evidence,
            TrustDomain = trustDomain,
            Profile = profile,
            SubjectAltNames = subjectAltNames,
            Subject = subject,
            NotBefore = notBefore,
            NotAfter = notAfter,
            Frameworks = await AdoptedFrameworks.LoadAsync(db, trustDomain.Id),
        });

    /// <summary>
    /// Why the names may not be issued from a profile of this type for the exchange purposes they carry or lack,
    /// or null. Issues nothing. It asks what the gate will: nothing where the trust domain has not adopted the
    /// TEFCA framework, otherwise that framework's rules about names with the trust domain's settings; and a
    /// trust domain with a framework that cannot be applied is refused here as the gate refuses it.
    /// </summary>
    internal static async Task<string?> ExchangePurposeRefusalAsync(SigyllDbContext db, TrustDomain trustDomain,
        IEnumerable<SanEntry> names, PurposeAuthority purposes, CertificateType type, CancellationToken ct = default)
    {
        var adopted = await AdoptedFrameworks.LoadAsync(db, trustDomain.Id, ct);
        if (adopted.Refusal(trustDomain) is { } notUnderstood) return notUnderstood;
        return adopted.SettingsOf<Sigyll.Contracts.TefcaFrameworkSettings>(TefcaFramework.FrameworkId) is { } tefca
            ? TefcaFramework.NamesRefusal(names, purposes, type, tefca)
            : null;
    }

    public IssuanceValidator Validator => _validator;

    /// <summary>The smallest RSA key a requester's CSR may carry.</summary>
    public const int MinimumRsaKeySize = 2048;

    /// <summary>
    /// Whether the active signing provider is remote (keys don't leave the provider).
    /// </summary>
    public bool IsRemoteProvider => _signingProvider.ProviderName != "local";

    /// <summary>
    /// Issues a certificate based on the given request and profile.
    /// For Root CAs, IssuingCaCertificateId should be null (self-signed).
    /// For Intermediate CAs and end-entity certs, it must reference a CA with a private key.
    /// </summary>
    public async Task<CertificateIssuanceResult> IssueCertificateAsync(CertificateIssuanceRequest request)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);
        var result = await IssueAsync(request, identity.Name);
        await RecordIssuanceAsync(identity, result.Success, result.EntityType, result.EntityId, result.SerialNumber,
            (request.IssuingCaCertificateId is int issuer ? $"Issued by CA #{issuer}" : "Self-signed")
                + NewCaAddressesNote(result, request.NewCaAddresses),
            request.SubjectDn, result.Error, result.Warnings);
        await AttachTefcaConformanceAsync(result);
        return result;
    }

    /// <summary>
    /// After an end-entity certificate is issued in a trust domain that follows TEFCA, checks it against the TEFCA
    /// FHIR profile and puts the results on <paramref name="result"/>. Offline only: CDP/AIA reachability is left
    /// to the Explorer. A failed check is logged and reported; it never undoes the issuance.
    /// </summary>
    private async Task AttachTefcaConformanceAsync(CertificateIssuanceResult result)
    {
        if (!result.Success || result.EntityType != "IssuedCertificate" || result.EntityId is not int issuedId)
            return;

        try
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            // Checked only where the certificate's trust domain follows TEFCA; where a purpose may sit in a name is
            // that trust domain's TEFCA setting.
            result.ConformanceResults = await TefcaConformanceService.CheckWhereFollowedAsync(db, issuedId);
            var failed = result.ConformanceResults?.Where(r => r.Outcome == ConformanceOutcome.Fail).Select(r => r.Name).ToList();
            if (failed is { Count: > 0 })
                _logger.LogWarning("Certificate #{CertificateId}, issued in a trust domain that follows TEFCA, fails TEFCA checks: {Checks}",
                    issuedId, string.Join("; ", failed));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "TEFCA conformance check of certificate #{CertificateId} could not run", issuedId);
        }
    }

    private async Task RecordIssuanceAsync(OperatorIdentity identity, bool success, string? entityType, int? entityId,
        string? serialNumber, string how, string? requestedSubject, string? error, IReadOnlyList<string>? warnings = null)
    {
        var warned = warnings is { Count: > 0 } ? " Warning: " + string.Join(" ", warnings) : "";
        if (success && entityType != null && entityId is int id)
            await _audit.RecordAsync(identity, AuditActions.CertificateIssued, entityType, id, $"{how}; serial {serialNumber}.{warned}");
        else
            await _audit.RecordAsync(identity, AuditActions.CertificateIssued,
                detail: $"{how}; subject {requestedSubject}. Failed: {error}", succeeded: false);
    }

    private async Task<CertificateIssuanceResult> IssueAsync(CertificateIssuanceRequest request, string operatorName)
    {

        await using var db = await _dbFactory.CreateDbContextAsync();

        // Load profile
        var profile = await db.CertificateProfiles.FindAsync(request.ProfileId);
        if (profile == null)
            return CertificateIssuanceResult.Failure("Profile not found.");

        // The key Sigyll makes is the one asked for, when the profile allows it; otherwise the profile's default.
        if (!string.IsNullOrWhiteSpace(request.KeyAlgorithm))
        {
            if (ProfileKeys.Parse(request.KeyAlgorithm) is not { } chosen)
                return CertificateIssuanceResult.Failure(
                    $"'{request.KeyAlgorithm}' is not a key Sigyll knows. Certificate Profile '{profile.Name}' allows: {string.Join(", ", ProfileKeys.AllowedBy(profile))}.");
            if (ProfileKeys.Refusal(profile, ProfileKeys.NameOf(chosen)) is { } keyNotAllowed)
                return CertificateIssuanceResult.Failure(keyNotAllowed);
            profile = ProfileKeys.WithKey(profile, chosen);
        }

        // Validate trustDomain exists
        var trustDomain = await db.TrustDomains.FindAsync(request.TrustDomainId);
        if (trustDomain == null)
            return CertificateIssuanceResult.Failure("Trust domain not found.");

        if (string.IsNullOrWhiteSpace(request.SubjectDn))
            return CertificateIssuanceResult.Failure("Subject DN is required.");

        // SAN URIs must be absolute
        var badSanUri = request.SubjectAltNames
            .FirstOrDefault(s => s.Type == SanType.Uri && !Uri.TryCreate(s.Value, UriKind.Absolute, out _));
        if (badSanUri != null)
            return CertificateIssuanceResult.Failure($"SAN URI is not a valid absolute URI: '{badSanUri.Value}'. Use http:// or https:// (or a custom scheme like spiffe://).");

        var badSanValue = _validator.ValidateSanValues(request.SubjectAltNames);
        if (badSanValue != null)
            return CertificateIssuanceResult.Failure(badSanValue);

        // SAN types declared on the profile are mandatory, not hints
        var missingSanError = _validator.ValidateRequiredSanTypes(profile, request.SubjectAltNames);
        if (missingSanError != null)
            return CertificateIssuanceResult.Failure(missingSanError);

        var badPolicyError = InvalidPolicyError(profile);
        if (badPolicyError != null)
            return CertificateIssuanceResult.Failure(badPolicyError);

        if (ProfileAuthority.Problem(profile) is { } signsOthers)
            return CertificateIssuanceResult.Failure(signsOthers);

        // An operator's end-entity certificate passes the same gate as every order from the portal.
        if (profile.CertificateType is not (CertificateType.RootCa or CertificateType.IntermediateCa))
        {
            X500DistinguishedName subject;
            try
            {
                // Read the way it is written into the certificate below.
                subject = new X500DistinguishedName(DistinguishedNameText.Normalize(request.SubjectDn));
            }
            catch (CryptographicException ex)
            {
                return CertificateIssuanceResult.Failure($"The subject is not a valid X.500 name: {ex.Message}");
            }
            var startsAt = request.NotBefore ?? DateTimeOffset.UtcNow;
            if (await GateRefusalAsync(db, IssuanceEvidence.ByOperator(operatorName), trustDomain,
                    request.IssuingCaCertificateId, profile, subject, request.SubjectAltNames, startsAt, request.NotAfter ?? startsAt.AddDays(profile.ValidityDays)) is { } refused)
                return new CertificateIssuanceResult { Success = false, Error = refused.Why, Refused = true };
        }
        // A CA certificate does not pass the gate; its names are held to its profile all the same.
        else if (IssuanceValidator.UnlistedNamesRefusal(profile, request.SubjectAltNames,
                     (await AdoptedFrameworks.LoadAsync(db, trustDomain.Id)).OptionalSanTypes) is { } unlisted)
            return CertificateIssuanceResult.Failure(unlisted);

        // Renewal lineage: the predecessor determines the new certificate's version
        var (renewalVersion, renewalOfId, lineageError) = await ResolveRenewalLineageAsync(
            db, request.RenewalOfCertificateId,
            isCaLineage: profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa,
            request.SubjectDn, request.SubjectAltNames, profile);
        if (lineageError != null)
            return CertificateIssuanceResult.Failure(lineageError);

        // Determine effective signing mode for this request
        bool useRemoteSigning = request.SigningProviderOverride != null
            ? request.SigningProviderOverride != "local"
            : IsRemoteProvider;

        if (PqcAlgorithms.IsPqc(profile.KeyAlgorithm))
        {
            if (PqcAlgorithms.IsKem(profile.KeyAlgorithm, profile.KeySize)
                && profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa)
            {
                return CertificateIssuanceResult.Failure(
                    "ML-KEM encapsulates keys; it cannot sign a certificate and cannot be a CA. Use ML-DSA, SLH-DSA, or composite ML-DSA for CA keys.");
            }

            var unsupported = PqcAlgorithms.UnsupportedReason(profile.KeyAlgorithm, profile.KeySize);
            if (unsupported != null)
                return CertificateIssuanceResult.Failure(unsupported);
        }

        // PFX password is only required for local signing
        if (!useRemoteSigning && string.IsNullOrWhiteSpace(request.PfxPassword))
            return CertificateIssuanceResult.Failure("PFX password is required.");

        // Determine if self-signed (root CA)
        bool isSelfSigned = request.IssuingCaCertificateId == null;

        if (isSelfSigned && profile.CertificateType != CertificateType.RootCa)
            return CertificateIssuanceResult.Failure("Only Root CA profiles can be used for self-signed certificates.");

        if (!isSelfSigned && profile.CertificateType == CertificateType.RootCa)
            return CertificateIssuanceResult.Failure("Root CA profile cannot be used with an issuing CA — root CAs are self-signed.");

        // Load issuing CA if not self-signed
        X509Certificate2? issuingCert = null;
        CaCertificate? issuingCaEntity = null;
        SigningKeyReference? issuerKeyRef = null;

        if (!isSelfSigned)
        {
            issuingCaEntity = await db.CaCertificates.FindAsync(request.IssuingCaCertificateId);
            if (issuingCaEntity == null)
                return CertificateIssuanceResult.Failure("Issuing CA not found.");

            // Check if the issuing CA uses a remote signing provider
            issuerKeyRef = RemoteKeyReference(issuingCaEntity);
            if (issuerKeyRef != null)
            {
                // Load the cert (public only) for issuer DN and extensions
                issuingCert = X509Certificate2.CreateFromPem(issuingCaEntity.X509CertificatePem);
            }
            else
            {
                // Local signing — need the PFX with private key
                if (issuingCaEntity.EncryptedPfxBytes == null || string.IsNullOrEmpty(issuingCaEntity.PfxPassword))
                    return CertificateIssuanceResult.Failure("Issuing CA does not have a private key. Import the PFX first.");

                try
                {
                    issuingCert = X509CertificateLoader.LoadPkcs12(
                        issuingCaEntity.EncryptedPfxBytes,
                        issuingCaEntity.PfxPassword,
                        X509KeyStorageFlags.Exportable);
                }
                catch (Exception ex)
                {
                    return CertificateIssuanceResult.Failure($"Failed to load issuing CA private key: {ex.Message}");
                }
            }
        }

        if (issuingCaEntity != null && IssuingCaRefusal(issuingCaEntity) is { } cannotIssue)
            return CertificateIssuanceResult.Failure(cannotIssue);

        // A trust domain issues only from the profiles it offers.
        var notOffered = await TrustDomainProfiles.RefusalAsync(db, profile, trustDomain, issuingCaEntity);
        if (notOffered != null)
            return CertificateIssuanceResult.Failure(notOffered);

        // The CRL and issuer addresses are the issuing CA's own, never the caller's.
        var (addresses, addressError) = await IssuanceAddressRules.ResolveAsync(db, profile, issuingCaEntity);
        if (addresses == null)
            return CertificateIssuanceResult.Failure(addressError!);

        // A new CA's own addresses, when the operator chose them, are checked before anything is signed.
        if (request.NewCaAddresses != null)
        {
            if (profile.CertificateType is not (CertificateType.RootCa or CertificateType.IntermediateCa))
                return CertificateIssuanceResult.Failure("Published addresses are set for a CA, and this profile does not make one.");
            var (checkedAddresses, newCaAddressError) = CaAddresses.Check(request.NewCaAddresses);
            if (checkedAddresses == null)
                return CertificateIssuanceResult.Failure(newCaAddressError!);
            request.NewCaAddresses = checkedAddresses;
        }

        var (hardwareKeysRequired, keyPolicyError) = await CheckHardwareKeyPolicyAsync(db, trustDomain, issuingCaEntity,
            issuesCaKey: profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa,
            useRemoteSigning);
        if (keyPolicyError != null)
            return CertificateIssuanceResult.Failure(keyPolicyError);

        var (pqcChainError, pqcChainWarning) = await CheckPqcChainPolicyAsync(db, trustDomain, issuingCaEntity,
            PqcAlgorithms.Canonicalize(profile.KeyAlgorithm, profile.KeySize) ?? profile.KeyAlgorithm, profile.KeySize);
        if (pqcChainError != null)
            return CertificateIssuanceResult.Failure(pqcChainError);

        // The issuer's certificate and CRL are where this certificate will say they are before it is signed.
        if (issuingCaEntity != null && (addresses.Cdp.Count > 0 || addresses.Aia.Count > 0)
            && await IssuerPublishing.EnsureAsync(db, _publishedFiles, issuingCaEntity, _logger) is { } notPublished)
            return CertificateIssuanceResult.Failure(notPublished);

        // Route to appropriate signing path:
        // 1. Full remote: new cert key AND signing both in remote provider
        // 2. Hybrid: new cert key is LOCAL (PFX), but issuer signs via remote provider (Vault Transit)
        // 3. Full local: both key and signing are local (existing code below)
        if ((useRemoteSigning || issuerKeyRef != null)
            && (PqcAlgorithms.IsPqc(profile.KeyAlgorithm)
                || (issuingCaEntity != null && PqcAlgorithms.IsPqc(issuingCaEntity.KeyAlgorithm))))
        {
            return CertificateIssuanceResult.Failure(PqcAlgorithms.RemoteBlockedMessage);
        }

        if (useRemoteSigning)
        {
            return await IssueCertificateRemoteAsync(
                db, profile, request, addresses, isSelfSigned, issuingCert, issuingCaEntity, issuerKeyRef,
                renewalVersion, renewalOfId, hardwareKeysRequired);
        }

        if (issuerKeyRef != null)
        {
            // Hybrid: local key + remote signing (e.g., end-entity with PFX, signed by Vault CA)
            return await IssueCertificateHybridAsync(
                db, profile, request, addresses, issuingCert!, issuingCaEntity!, issuerKeyRef,
                renewalVersion, renewalOfId);
        }

        X509Extension? relatedCertificate = null;
        if (request.RelatedCertificateId is int relatedId)
        {
            var related = await db.IssuedCertificates.FindAsync(relatedId);
            if (related == null)
                return CertificateIssuanceResult.Failure("Related certificate not found.");
            using var relatedCert = X509Certificate2.CreateFromPem(related.X509CertificatePem);
            relatedCertificate = CertificateExtensionHelpers.BuildRelatedCertificate(relatedCert.RawData);
        }

        try
        {
            // Generate key pair
            using var keyHolder = GenerateKeyPair(profile);

            // Build CertificateRequest
            // A certificate that signs itself uses the hash that goes with its own key; any other, its issuing CA's.
            var hashAlg = issuingCaEntity != null ? CaSignatureHash.Of(issuingCaEntity) : CaSignatureHash.ForKeyOf(profile);
            var certRequest = CreateCertificateRequest(profile, request.SubjectDn, keyHolder, isSelfSigned, hashAlg);

            // Add extensions
            AddExtensions(certRequest, profile, request.SubjectAltNames, addresses, issuingCert);
            if (relatedCertificate != null)
                certRequest.CertificateExtensions.Add(relatedCertificate);

            // Determine validity
            var notBefore = request.NotBefore ?? DateTimeOffset.UtcNow;
            var notAfter = request.NotAfter ?? notBefore.AddDays(profile.ValidityDays);

            // Clamp notAfter to issuing CA's expiry — .NET won't issue past the issuer's NotAfter
            if (issuingCert != null && notAfter > issuingCert.NotAfter)
            {
                notAfter = new DateTimeOffset(issuingCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            }

            X509Certificate2 cert;
            IDisposable? signatureKey = null;
            try
            {
                if (isSelfSigned)
                {
                    cert = certRequest.CreateSelfSigned(notBefore, notAfter);
                }
                else
                {
                    var serialBytes = RandomNumberGenerator.GetBytes(16);
                    var (generator, ownedKey) = OpenSignatureGenerator(issuingCert!);
                    signatureKey = ownedKey;
                    using var signedCert = certRequest.Create(
                        issuingCert!.SubjectName,
                        generator,
                        notBefore,
                        notAfter,
                        serialBytes);

                    cert = AttachPrivateKey(signedCert, keyHolder);
                }
            }
            finally
            {
                signatureKey?.Dispose();
            }

            using (cert)
            {
                // Verify the new cert was actually signed by the issuing CA
                if (!isSelfSigned)
                {
                    var issuerError = VerifyIssuedBy(cert, issuingCert!);
                    if (issuerError != null)
                        return CertificateIssuanceResult.Failure(issuerError);
                }

                if (await NotAsProfileAsync(db, request.TrustDomainId, cert, profile, issuingCert) is { } unfit)
                    return CertificateIssuanceResult.Failure(unfit);

                // Export
                var pfxBytes = ExportPfx(cert, keyHolder, request.PfxPassword);
                var pem = cert.ExportCertificatePem();

                var certName = string.IsNullOrWhiteSpace(request.CertificateName)
                    ? ExtractCnFromDn(request.SubjectDn) ?? request.SubjectDn
                    : request.CertificateName;

                var described = PqcAlgorithms.DescribeCertificate(cert);

                // Store in database
                bool isCaType = profile.CertificateType is CertificateType.RootCa
                    or CertificateType.IntermediateCa;

                if (isCaType)
                {
                    var caEntity = new CaCertificate
                    {
                        TrustDomainId = request.TrustDomainId,
                        ProfileId = request.ProfileId,
                        ParentId = isSelfSigned ? null : request.IssuingCaCertificateId,
                        Name = certName,
                        Subject = cert.Subject,
                        X509CertificatePem = pem,
                        EncryptedPfxBytes = pfxBytes,
                        PfxPassword = request.PfxPassword,
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        KeyAlgorithm = described.Algorithm,
                        KeySize = described.KeySize,
                        NotBefore = cert.NotBefore.ToUniversalTime(),
                        NotAfter = cert.NotAfter.ToUniversalTime(),
                        CrlDistributionPoint = addresses.CdpColumn,
                        AuthorityInfoAccessUri = addresses.AiaColumn,
                        Version = renewalVersion,
                        RenewalOfId = renewalOfId,
                    };

                    db.CaCertificates.Add(caEntity);
                    await db.SaveChangesAsync();

                    await StoreNewCaAddressesAsync(db, caEntity, request, cert.RawData);

                    return new CertificateIssuanceResult
                    {
                        Success = true,
                        EntityId = caEntity.Id,
                        EntityType = "CaCertificate",
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        Warnings = WarningsOf(pqcChainWarning),
                    };
                }
                else
                {
                    var sanString = request.SubjectAltNames.Count > 0
                        ? string.Join(";", request.SubjectAltNames.Select(s => $"{s.Type}:{s.Value}"))
                        : null;

                    var issuedEntity = new IssuedCertificate
                    {
                        IssuingCaCertificateId = request.IssuingCaCertificateId!.Value,
                        ProfileId = request.ProfileId,
                        Name = certName,
                        Subject = cert.Subject,
                        SubjectAltNames = sanString,
                        X509CertificatePem = pem,
                        EncryptedPfxBytes = pfxBytes,
                        PfxPassword = request.PfxPassword,
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        KeyAlgorithm = described.Algorithm,
                        KeySize = described.KeySize,
                        NotBefore = cert.NotBefore.ToUniversalTime(),
                        NotAfter = cert.NotAfter.ToUniversalTime(),
                        Version = renewalVersion,
                        RenewalOfId = renewalOfId,
                    };

                    db.IssuedCertificates.Add(issuedEntity);
                    await db.SaveChangesAsync();

                    return new CertificateIssuanceResult
                    {
                        Success = true,
                        EntityId = issuedEntity.Id,
                        EntityType = "IssuedCertificate",
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        Warnings = WarningsOf(pqcChainWarning),
                    };
                }
            }
        }
        catch (Exception ex)
        {
            return CertificateIssuanceResult.Failure($"Certificate generation failed: {ex.Message}");
        }
        finally
        {
            issuingCert?.Dispose();
        }
    }

    /// <summary>
    /// The remote key a CA signs with, from its store-provider hint ("provider:key", e.g. "gcp-kms:sigil-…" or
    /// "pkcs11:sigyll-…"), or null when its key is a local P12 file. The configured signing provider does the signing.
    /// </summary>
    private static SigningKeyReference? RemoteKeyReference(CaCertificate ca)
    {
        var hint = ca.StoreProviderHint;
        var colon = hint?.IndexOf(':') ?? -1;
        if (hint == null || colon <= 0 || colon == hint.Length - 1)
            return null;
        return new SigningKeyReference(hint[..colon], hint[(colon + 1)..], ca.KeyAlgorithm, ca.KeySize);
    }

    /// <summary>Why this CA may not issue, or null when it may. The core asks, so no caller can pick a CA that is out of use.</summary>
    private static string? IssuingCaRefusal(CaCertificate ca) =>
        ca.IsRevoked ? $"Issuing CA '{ca.Name}' is revoked and cannot issue."
        : ca.IsArchived ? $"Issuing CA '{ca.Name}' is archived and cannot issue."
        : !ca.Enabled ? $"Issuing CA '{ca.Name}' is disabled and cannot issue."
        : ca.NotAfter <= DateTime.UtcNow ? $"Issuing CA '{ca.Name}' expired on {ca.NotAfter:yyyy-MM-dd} and cannot issue."
        : null;

    /// <summary>
    /// The last check before a certificate is stored or returned: it must carry what its profile calls for
    /// (<see cref="ProfileConformance"/>). Returns the refusal, or null when the certificate is as its profile says.
    /// </summary>
    private async Task<string?> NotAsProfileAsync(SigyllDbContext db, int trustDomainId, X509Certificate2 certificate,
        CertificateProfile profile, X509Certificate2? issuer, TimeSpan? longestLifetime = null)
    {
        var optionalSanTypes = (await AdoptedFrameworks.LoadAsync(db, trustDomainId)).OptionalSanTypes;
        var unfit = ProfileConformance.Describe(
            ProfileConformance.Check(certificate, profile, issuer, longestLifetime, optionalSanTypes));
        if (unfit == null)
            return null;

        _logger.LogError("A certificate built from Certificate Profile '{Profile}' was not issued: {Findings}", profile.Name, unfit);
        return $"Not issued: the certificate built from Certificate Profile '{profile.Name}' does not match it. {unfit}";
    }

    /// <summary>For the audit trail: the published addresses an operator gave a new CA in place of the default layout.</summary>
    private static string NewCaAddressesNote(CertificateIssuanceResult result, IReadOnlyList<CaAddressEntry>? chosen) =>
        result.Success && result.EntityType == "CaCertificate" && chosen != null
            ? "; published addresses chosen by the operator. " + CaAddresses.Describe(new CaAddressSet(chosen)).TrimEnd('.')
            : "";

    private const string HardwareKeysRequired = "This trust domain requires CA keys held in an HSM.";

    /// <summary>
    /// Applies a trust domain's "CA keys in an HSM" rule (<see cref="TrustDomain.RequireHardwareKeys"/>), taken from
    /// the request's trust domain or the issuing CA's: the issuing CA's key must be hardware-held, and so must a new
    /// CA key, judged by the signing provider's configuration. Returns whether the rule applies and, when the
    /// request breaks it, why.
    /// </summary>
    private async Task<(bool Required, string? Error)> CheckHardwareKeyPolicyAsync(
        SigyllDbContext db, TrustDomain trustDomain, CaCertificate? issuingCa, bool issuesCaKey, bool useRemoteSigning)
    {
        var required = trustDomain.RequireHardwareKeys
            || (issuingCa != null && issuingCa.TrustDomainId != trustDomain.Id
                && (await db.TrustDomains.FindAsync(issuingCa.TrustDomainId))?.RequireHardwareKeys == true);
        if (!required)
            return (false, null);

        if (issuingCa != null && !issuingCa.CertSecurityLevel.IsHardware())
            return (true, $"{HardwareKeysRequired} The issuing CA '{issuingCa.Name}' has its key {DescribeKeyLocation(issuingCa.CertSecurityLevel)}.");

        if (issuesCaKey)
        {
            var newKeyLevel = !useRemoteSigning ? CertSecurityLevel.Software
                : _signingProvider is IKeyProtectionReporter reporter ? reporter.NewKeySecurityLevel
                : CertSecurityLevel.CloudKms;
            if (!newKeyLevel.IsHardware())
                return (true, $"{HardwareKeysRequired} A new CA key would be held {DescribeKeyLocation(newKeyLevel)}. "
                    + "Issue it with a signing provider that creates HSM keys, such as GCP Cloud KMS with protection level HSM.");
        }

        return (true, null);
    }

    /// <summary>
    /// Applies the post-quantum chain rule (<see cref="PqcChainRule"/>) under the stricter of the request's trust
    /// domain policy and the issuing CA's. Returns an error when the policy is <see cref="PqcChainPolicy.Require"/>
    /// and the chain is mixed, a warning when it is <see cref="PqcChainPolicy.Warn"/>, and neither otherwise.
    /// </summary>
    private static async Task<(string? Error, string? Warning)> CheckPqcChainPolicyAsync(
        SigyllDbContext db, TrustDomain trustDomain, CaCertificate? issuingCa, string? subjectAlgorithm, int subjectKeySize = 0)
    {
        if (issuingCa == null || !PqcAlgorithms.IsPqc(subjectAlgorithm))
            return (null, null);

        var policy = trustDomain.PqcChainPolicy;
        if (issuingCa.TrustDomainId != trustDomain.Id)
            policy = PqcChainRule.Strictest(policy,
                (await db.TrustDomains.FindAsync(issuingCa.TrustDomainId))?.PqcChainPolicy ?? PqcChainPolicy.Off);
        if (policy == PqcChainPolicy.Off)
            return (null, null);

        var chain = new List<PqcChainMember>();
        var seen = new HashSet<int>();
        for (var ca = issuingCa; ca != null && seen.Add(ca.Id);
             ca = ca.ParentId is int parentId ? await db.CaCertificates.FindAsync(parentId) : null)
        {
            chain.Add(new PqcChainMember(ca.Name, ca.KeyAlgorithm, ca.KeySize));
        }

        var classical = PqcChainRule.FindClassicalIssuer(subjectAlgorithm, chain, subjectKeySize);
        if (classical == null)
            return (null, null);
        return policy == PqcChainPolicy.Require
            ? (PqcChainRule.Refusal(subjectAlgorithm, classical), null)
            : (null, PqcChainRule.Describe(subjectAlgorithm, classical));
    }

    private static List<string> WarningsOf(string? warning) => warning == null ? [] : [warning];

    /// <summary>The algorithm of a CSR's public key, named as <see cref="PqcAlgorithms.DescribeCertificate"/> names it.</summary>
    private static string DescribeRequestKey(CertificateRequest csr)
    {
        switch (csr.PublicKey.Oid.Value)
        {
            case "1.2.840.113549.1.1.1": return "RSA";
            case "1.2.840.10045.2.1": return "ECDSA";
        }

        using (var ml = csr.PublicKey.GetMLDsaPublicKey())
            if (ml != null) return ml.Algorithm.Name;
        using (var slh = csr.PublicKey.GetSlhDsaPublicKey())
            if (slh != null) return slh.Algorithm.Name;
        using (var kem = csr.PublicKey.GetMLKemPublicKey())
            if (kem != null) return kem.Algorithm.Name;
        using (var composite = csr.PublicKey.GetCompositeMLDsaPublicKey())
            if (composite != null) return composite.Algorithm.Name;
        return csr.PublicKey.Oid.FriendlyName ?? csr.PublicKey.Oid.Value ?? "unknown";
    }

    private static string DescribeKeyLocation(CertSecurityLevel level) => level switch
    {
        CertSecurityLevel.Software => "in a P12 file stored by Sigyll",
        CertSecurityLevel.CloudKms => "in a key service or token that protects it in software",
        CertSecurityLevel.CloudHsm => "in GCP Cloud HSM",
        _ => "in an HSM",
    };

    /// <summary>
    /// An error naming the profile's certificate policy entries that are not OIDs, or null when all are valid.
    /// </summary>
    private static string? InvalidPolicyError(CertificateProfile profile)
    {
        var invalid = CertificatePolicyExtension.FindInvalid(profile.CertificatePolicyOids);
        return invalid.Count == 0
            ? null
            : $"Profile '{profile.Name}' lists certificate policies that are not valid OIDs: {string.Join(", ", invalid)}.";
    }

    /// <summary>
    /// Resolves renewal lineage for an issuance request: the new certificate's Version is the
    /// predecessor's + 1 and RenewalOfId links back to it. Returns an error when the
    /// referenced predecessor doesn't exist in the expected table, or when the request would
    /// change its subject or SANs, or drop a certificate policy it carries (see <see cref="RenewalIdentity"/>).
    /// </summary>
    private static async Task<(int Version, int? RenewalOfId, string? Error)> ResolveRenewalLineageAsync(
        SigyllDbContext db, int? renewalOfCertificateId, bool isCaLineage,
        string subjectDn, IEnumerable<SanEntry> subjectAltNames, CertificateProfile profile)
    {
        if (renewalOfCertificateId is not int predecessorId)
            return (1, null, null);

        var predecessor = isCaLineage
            ? await db.CaCertificates.Where(c => c.Id == predecessorId)
                .Select(c => new { c.Version, Pem = c.X509CertificatePem }).FirstOrDefaultAsync()
            : await db.IssuedCertificates.Where(c => c.Id == predecessorId)
                .Select(c => new { c.Version, Pem = c.X509CertificatePem }).FirstOrDefaultAsync();

        if (predecessor == null)
            return (1, null, "Renewal predecessor certificate not found.");

        using var predecessorCert = X509Certificate2.CreateFromPem(predecessor.Pem);
        var change = RenewalIdentity.FindChange(predecessorCert, subjectDn, subjectAltNames);
        if (change != null)
            return (1, null,
                $"A renewal or re-key keeps the certificate's subject and SANs, but {change}. "
                + "To issue under different names, issue a new certificate instead.");

        var droppedPolicies = RenewalIdentity.FindDroppedPolicies(profile, predecessorCert);
        if (droppedPolicies.Count > 0)
            return (1, null,
                $"A renewal or re-key keeps the certificate's policies, but profile '{profile.Name}' does not include "
                + $"{string.Join(", ", droppedPolicies)}. Choose a profile that lists them, or add them to this profile.");

        return (predecessor.Version + 1, predecessorId, null);
    }

    /// <summary>
    /// Issues a CA-signed end-entity certificate from a caller-supplied PKCS#10 CSR. The CSR's
    /// public key and subject are used as-is; no private key is generated or stored — the requester
    /// retains the private key. This is the issuance path used by the RA portal over the internal
    /// API, preserving the true RA/CA split (the portal never holds key material).
    /// </summary>
    public async Task<CsrIssuanceResult> IssueCertificateFromCsrAsync(CsrIssuanceRequest request)
    {
        var identity = await _operator.DemandAsync(Permission.Operate, Permission.IssueFromRa);
        var result = await IssueFromCsrAsync(request);
        var note = string.IsNullOrWhiteSpace(request.AuditNote) ? "" : $" {request.AuditNote.Trim()}";
        if (request.UntrustedIssuer)
            await RecordUntrustedAsync(identity, request, result, note);
        else
            await RecordIssuanceAsync(identity, result.Success, result.EntityType, result.EntityId, result.SerialNumber,
                $"Issued from a CSR by CA #{request.IssuingCaCertificateId}{note} ({request.Evidence.Describe()})",
                request.CertificateName, result.Error, result.Warnings);
        await AttachTefcaConformanceAsync(result);
        return result;
    }

    /// <summary>
    /// The audit entry for a certificate signed by a throwaway CA (<see cref="CsrIssuanceRequest.UntrustedIssuer"/>).
    /// It is not one of this CA's certificates and is not stored, so the entry is the record of it: who it was made
    /// for, its subject, serial and thumbprint, and the name of the CA that signed it and was discarded.
    /// </summary>
    private async Task RecordUntrustedAsync(OperatorIdentity identity, CsrIssuanceRequest request, CsrIssuanceResult result, string note)
    {
        const string how = "Made from a CSR and signed by a throwaway CA, not by a CA of the trust domain";
        if (!result.Success)
        {
            await _audit.RecordAsync(identity, AuditActions.UntrustedCertificateMade,
                new AuditTarget("Certificate", null, TrustDomainId: request.TrustDomainId),
                $"{how}{note} ({request.Evidence.Describe()}). Failed: {result.Error}", succeeded: false);
            return;
        }

        using var certificate = X509Certificate2.CreateFromPem(result.CertificatePem!);
        await _audit.RecordAsync(identity, AuditActions.UntrustedCertificateMade,
            new AuditTarget("Certificate", null, ExtractCnFromDn(certificate.Subject) ?? certificate.Subject, certificate.Subject,
                certificate.Thumbprint, request.TrustDomainId),
            $"{how}{note} ({request.Evidence.Describe()}); serial {result.SerialNumber}; signed by '{certificate.Issuer}', whose key was discarded. " +
            "Not stored: it is not this CA's certificate, and no CRL will ever list it.");
    }

    private async Task<CsrIssuanceResult> IssueFromCsrAsync(CsrIssuanceRequest request)
    {
        // Set only by a recipe: the certificate is signed by a CA made for it and thrown away.
        var untrusted = request.UntrustedIssuer;
        if (untrusted && request.RenewalOfCertificateId != null)
            return CsrIssuanceResult.Failure("A certificate signed by a throwaway CA cannot renew another.");

        await using var db = await _dbFactory.CreateDbContextAsync();

        var profile = await db.CertificateProfiles.FindAsync(request.ProfileId);
        if (profile == null)
            return CsrIssuanceResult.Failure("Profile not found.");

        if (profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa)
            return CsrIssuanceResult.Failure("CSR issuance is only supported for end-entity profiles.");

        var trustDomain = await db.TrustDomains.FindAsync(request.TrustDomainId);
        if (trustDomain == null)
            return CsrIssuanceResult.Failure("Trust domain not found.");

        if (string.IsNullOrWhiteSpace(request.CsrPem))
            return CsrIssuanceResult.Failure("CSR is required.", IssuanceRefusals.Csr);

        // Parse the CSR. SHA-256/384/512 cover RSA and ECDSA. ML-DSA, SLH-DSA and composite
        // ML-DSA ignore the hash and verify the pure signature (empty context).
        CertificateRequest csr;
        try
        {
            csr = LoadSigningRequest(request.CsrPem);
        }
        catch (Exception ex)
        {
            return CsrIssuanceResult.Failure($"Failed to parse CSR: {ex.Message}", IssuanceRefusals.Csr);
        }

        // The subject is the CSR's unless the caller sets another (an API client's subject fields).
        var subjectName = csr.SubjectName;
        if (!string.IsNullOrWhiteSpace(request.SubjectDnOverride))
        {
            try
            {
                subjectName = new X500DistinguishedName(request.SubjectDnOverride);
            }
            catch (CryptographicException ex)
            {
                return CsrIssuanceResult.Failure($"The subject is not a valid X.500 name: {ex.Message}", IssuanceRefusals.Csr);
            }
        }

        var badSanUri = request.SubjectAltNames
            .FirstOrDefault(s => s.Type == SanType.Uri && !Uri.TryCreate(s.Value, UriKind.Absolute, out _));
        if (badSanUri != null)
            return CsrIssuanceResult.Failure($"SAN URI is not a valid absolute URI: '{badSanUri.Value}'.", IssuanceRefusals.Names);

        var badSanValue = _validator.ValidateSanValues(request.SubjectAltNames);
        if (badSanValue != null)
            return CsrIssuanceResult.Failure(badSanValue, IssuanceRefusals.Names);

        // SAN types declared on the profile are mandatory, not hints
        var missingSanError = _validator.ValidateRequiredSanTypes(profile, request.SubjectAltNames);
        if (missingSanError != null)
            return CsrIssuanceResult.Failure(missingSanError, IssuanceRefusals.Names);

        var badPolicyError = InvalidPolicyError(profile);
        if (badPolicyError != null)
            return CsrIssuanceResult.Failure(badPolicyError);

        if (ProfileAuthority.Problem(profile) is { } signsOthers)
            return CsrIssuanceResult.Failure(signsOthers);

        // The gate every end-entity certificate passes, whichever way it was asked for. The profile's validity is
        // the longest a requester may have; a shorter or back-dated one is theirs to ask for.
        var notBefore = request.NotBefore ?? DateTimeOffset.UtcNow;
        var notAfter = request.NotAfter ?? notBefore.AddDays(profile.ValidityDays);
        if (await GateRefusalAsync(db, request.Evidence, trustDomain, request.IssuingCaCertificateId, profile, subjectName,
                request.SubjectAltNames, notBefore, notAfter) is { } refused)
            return CsrIssuanceResult.Refusal(refused.Why, refused.Rule.Id);

        // Renewal lineage: the predecessor determines the new certificate's version
        var (renewalVersion, renewalOfId, lineageError) = await ResolveRenewalLineageAsync(
            db, request.RenewalOfCertificateId, isCaLineage: false, subjectName.Name, request.SubjectAltNames, profile);
        if (lineageError != null)
            return CsrIssuanceResult.Failure(lineageError);

        var issuingCaEntity = await db.CaCertificates.FindAsync(request.IssuingCaCertificateId);
        if (issuingCaEntity == null)
            return CsrIssuanceResult.Failure("Issuing CA not found.");

        if (IssuingCaRefusal(issuingCaEntity) is { } cannotIssue)
            return CsrIssuanceResult.Failure(cannotIssue);

        // A trust domain issues only from the profiles it offers.
        var notOffered = await TrustDomainProfiles.RefusalAsync(db, profile, trustDomain, issuingCaEntity);
        if (notOffered != null)
            return CsrIssuanceResult.Failure(notOffered);

        // The CRL and issuer addresses are the issuing CA's own, never the caller's. A throwaway CA publishes
        // nothing, so its certificate carries addresses that lead nowhere.
        var (addresses, addressError) = untrusted
            ? (ThrowawayIssuer.Addresses(profile), null)
            : await IssuanceAddressRules.ResolveAsync(db, profile, issuingCaEntity);
        if (addresses == null)
            return CsrIssuanceResult.Failure(addressError!);

        using (var requestedRsa = csr.PublicKey.Oid.Value == "1.2.840.113549.1.1.1" ? csr.PublicKey.GetRSAPublicKey() : null)
        {
            if (requestedRsa is { KeySize: < MinimumRsaKeySize })
                return CsrIssuanceResult.Failure(
                    $"The CSR's RSA key is {requestedRsa.KeySize} bits. The smallest accepted is {MinimumRsaKeySize}.", IssuanceRefusals.Key);
        }

        // The requester's key is held to the profile's list, like a key Sigyll makes.
        if (ProfileKeys.Refusal(profile, ProfileKeys.NameOf(csr.PublicKey)) is { } keyNotAllowed)
            return CsrIssuanceResult.Failure(keyNotAllowed, IssuanceRefusals.Key);

        // The trust domain's rules about its CA's key and about chains say nothing of a CA that is not its own.
        string? pqcChainWarning = null;
        if (!untrusted)
        {
            var (_, keyPolicyError) = await CheckHardwareKeyPolicyAsync(db, trustDomain, issuingCaEntity,
                issuesCaKey: false, useRemoteSigning: false);
            if (keyPolicyError != null)
                return CsrIssuanceResult.Failure(keyPolicyError);

            (var pqcChainError, pqcChainWarning) = await CheckPqcChainPolicyAsync(db, trustDomain, issuingCaEntity,
                DescribeRequestKey(csr));
            if (pqcChainError != null)
                return CsrIssuanceResult.Failure(pqcChainError, IssuanceRefusals.Key);
        }

        // The issuer's certificate and CRL are where this certificate will say they are before it is signed.
        if (!untrusted && issuingCaEntity != null && (addresses.Cdp.Count > 0 || addresses.Aia.Count > 0)
            && await IssuerPublishing.EnsureAsync(db, _publishedFiles, issuingCaEntity, _logger) is { } notPublished)
            return CsrIssuanceResult.Failure(notPublished);

        X509Certificate2? issuingCert = null;
        SigningKeyReference? issuerKeyRef = null;
        ThrowawayIssuer? throwaway = null;
        try
        {
            // Resolve the issuer's signing material (local PFX vs remote key reference). The trust domain's own
            // CA key is never touched for a certificate a throwaway CA signs.
            issuerKeyRef = untrusted ? null : RemoteKeyReference(issuingCaEntity);
            if (issuerKeyRef != null)
            {
                issuingCert = X509Certificate2.CreateFromPem(issuingCaEntity.X509CertificatePem);
            }
            else if (!untrusted)
            {
                if (issuingCaEntity.EncryptedPfxBytes == null || string.IsNullOrEmpty(issuingCaEntity.PfxPassword))
                    return CsrIssuanceResult.Failure("Issuing CA does not have a private key. Import the PFX first.");

                issuingCert = X509CertificateLoader.LoadPkcs12(
                    issuingCaEntity.EncryptedPfxBytes, issuingCaEntity.PfxPassword, X509KeyStorageFlags.Exportable);
            }

            var longestLifetime = TimeSpan.FromDays(profile.ValidityDays);
            if (untrusted)
            {
                throwaway = ThrowawayIssuer.Create(csr.PublicKey, notBefore, notAfter);
                issuingCert = throwaway.Certificate;
            }
            if (notAfter > issuingCert!.NotAfter)
                notAfter = new DateTimeOffset(issuingCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);

            // The issuing CA's hash; a throwaway CA is no stored CA and uses the one that goes with its key.
            var hashAlg = untrusted ? CaSignatureHash.ForKeyOf(issuingCert) : CaSignatureHash.Of(issuingCaEntity);

            bool isRsaSubject = csr.PublicKey.Oid.Value == "1.2.840.113549.1.1.1";

            X509Certificate2 cert;
            if (issuerKeyRef != null)
            {
                if (PqcAlgorithms.IsPqc(issuingCaEntity.KeyAlgorithm))
                    return CsrIssuanceResult.Failure(PqcAlgorithms.RemoteBlockedMessage);

                // Issuer signs remotely (Vault Transit / Cloud KMS). The subject public key is the CSR's.
                AsymmetricAlgorithm? subjectPublicKey =
                    (AsymmetricAlgorithm?)csr.PublicKey.GetRSAPublicKey()
                    ?? csr.PublicKey.GetECDsaPublicKey();
                if (subjectPublicKey == null)
                {
                    return CsrIssuanceResult.Failure(
                        "The CSR public key is post-quantum. Vault Transit and GCP KMS can only sign RSA and ECDSA requests; use a local issuing CA.",
                        IssuanceRefusals.Key);
                }

                using (subjectPublicKey)
                {
                    var extensions = BuildExtensionsForRemote(profile, request.SubjectAltNames, addresses, subjectPublicKey, issuingCert);
                    cert = await RemoteCertificateBuilder.CreateSignedAsync(
                        _signingProvider, issuerKeyRef, issuingCert, subjectPublicKey,
                        subjectName.Name, notBefore, notAfter, extensions, hashAlg);
                }
            }
            else
            {
                // Local issuer signing — the CSR public key can be classical or post-quantum.
                var certRequest = new CertificateRequest(
                    subjectName, csr.PublicKey, hashAlg,
                    isRsaSubject ? RSASignaturePadding.Pkcs1 : null);

                AddExtensions(certRequest, profile, request.SubjectAltNames, addresses, issuingCert);

                var serialBytes = RandomNumberGenerator.GetBytes(16);
                var (generator, ownedKey) = OpenSignatureGenerator(issuingCert);
                using (ownedKey)
                {
                    cert = certRequest.Create(
                        issuingCert.SubjectName,
                        generator,
                        notBefore, notAfter, serialBytes);
                }
            }

            using (cert)
            {
                var issuerError = VerifyIssuedBy(cert, issuingCert);
                if (issuerError != null)
                    return CsrIssuanceResult.Failure(issuerError);

                if (await NotAsProfileAsync(db, trustDomain.Id, cert, profile, issuingCert, longestLifetime) is { } unfit)
                    return CsrIssuanceResult.Failure(unfit);

                var pem = cert.ExportCertificatePem();

                // Signed by a CA that is already gone: handed back with that CA's certificate, and not stored,
                // since it is no certificate of the trust domain's CA and no CRL will ever speak for it.
                if (untrusted)
                    return new CsrIssuanceResult
                    {
                        Success = true,
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        CertificatePem = pem,
                        ChainPem = issuingCert.ExportCertificatePem(),
                    };

                var chainPem = await BuildChainPemAsync(db, issuingCaEntity);

                var certName = string.IsNullOrWhiteSpace(request.CertificateName)
                    ? ExtractCnFromDn(subjectName.Name) ?? subjectName.Name
                    : request.CertificateName;

                var sanString = request.SubjectAltNames.Count > 0
                    ? string.Join(";", request.SubjectAltNames.Select(s => $"{s.Type}:{s.Value}"))
                    : null;

                var issuedEntity = new IssuedCertificate
                {
                    IssuingCaCertificateId = request.IssuingCaCertificateId,
                    ProfileId = request.ProfileId,
                    Name = certName,
                    Subject = cert.Subject,
                    SubjectAltNames = sanString,
                    X509CertificatePem = pem,
                    EncryptedPfxBytes = null, // requester holds the private key — CA never sees it
                    PfxPassword = null,
                    Thumbprint = cert.Thumbprint,
                    SerialNumber = cert.SerialNumber,
                    KeyAlgorithm = PqcAlgorithms.DescribeCertificate(cert).Algorithm,
                    KeySize = PqcAlgorithms.DescribeCertificate(cert).KeySize,
                    NotBefore = cert.NotBefore.ToUniversalTime(),
                    NotAfter = cert.NotAfter.ToUniversalTime(),
                    Version = renewalVersion,
                    RenewalOfId = renewalOfId,
                    IssuedThroughRa = request.Evidence.Route != IssuanceRoute.Operator,
                    ApiClientId = request.ApiClientId,
                    RaOrganizationId = RaOrganization.Of(request.RaOrganizationId),
                    RaRequesterId = RaParties.IdOf(request.RaRequesterId),
                    RaRequestedFor = RaParties.NoteOf(request.RaRequestedFor),
                };

                db.IssuedCertificates.Add(issuedEntity);
                await db.SaveChangesAsync();

                return new CsrIssuanceResult
                {
                    Success = true,
                    EntityId = issuedEntity.Id,
                    EntityType = "IssuedCertificate",
                    Thumbprint = cert.Thumbprint,
                    SerialNumber = cert.SerialNumber,
                    CertificatePem = pem,
                    ChainPem = chainPem,
                    Warnings = WarningsOf(pqcChainWarning),
                };
            }
        }
        catch (Exception ex)
        {
            return CsrIssuanceResult.Failure($"CSR issuance failed: {ex.Message}");
        }
        finally
        {
            issuingCert?.Dispose();
            throwaway?.Dispose();
        }
    }

    /// <summary>
    /// Builds a PEM chain from the issuing CA up to the root by following ParentId links.
    /// </summary>
    private static async Task<string?> BuildChainPemAsync(SigyllDbContext db, CaCertificate issuingCa)
    {
        var sb = new System.Text.StringBuilder();
        CaCertificate? current = issuingCa;
        var seen = new HashSet<int>();
        while (current != null && seen.Add(current.Id))
        {
            sb.AppendLine(current.X509CertificatePem.Trim());
            if (current.ParentId == null) break;
            current = await db.CaCertificates.FindAsync(current.ParentId.Value);
        }
        return sb.Length > 0 ? sb.ToString() : null;
    }

    /// <summary>
    /// Re-signs an existing certificate with the same key pair but new serial and validity.
    /// The SKI remains the same so downstream certificate chains continue to validate.
    /// The CA's row takes the new certificate; the old one is kept as a <see cref="SupersededCaCertificate"/>.
    /// </summary>
    public async Task<CertificateIssuanceResult> ResignCertificateAsync(CertificateResignRequest request)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);
        var result = await ResignAsync(request);
        await RecordIssuanceAsync(identity, result.Success, result.EntityType, result.EntityId, result.SerialNumber,
            $"Re-signed {request.EntityType} #{request.ExistingCertificateId} with its existing key"
                + (request.UseIssuerAddresses ? " and its issuing CA's current CRL and issuer addresses" : ""),
            $"{request.EntityType} #{request.ExistingCertificateId}", result.Error, result.Warnings);
        return result;
    }

    private async Task<CertificateIssuanceResult> ResignAsync(CertificateResignRequest request)
    {

        // A change of addresses alone keeps the password the key is already stored under.
        if (string.IsNullOrWhiteSpace(request.PfxPassword) && !request.UseIssuerAddresses)
            return CertificateIssuanceResult.Failure("PFX password is required.");

        await using var db = await _dbFactory.CreateDbContextAsync();

        // Currently only CA certificates can be re-signed (they have hierarchy)
        if (request.EntityType != "CaCertificate")
            return CertificateIssuanceResult.Failure("Only CA certificates can be re-signed.");

        var caEntity = await db.CaCertificates.FindAsync(request.ExistingCertificateId);
        if (caEntity == null)
            return CertificateIssuanceResult.Failure("Certificate not found.");

        if (caEntity.IsRevoked)
            return CertificateIssuanceResult.Failure($"CA '{caEntity.Name}' is revoked and cannot be signed again.");

        if (caEntity.EncryptedPfxBytes == null || string.IsNullOrEmpty(caEntity.PfxPassword))
            return CertificateIssuanceResult.Failure("Certificate does not have a private key.");

        var newPassword = string.IsNullOrWhiteSpace(request.PfxPassword) ? caEntity.PfxPassword : request.PfxPassword;

        // Re-signing works only with keys in P12 files, which a trust domain requiring HSM keys does not allow.
        var caTrustDomain = await db.TrustDomains.FindAsync(caEntity.TrustDomainId);
        if (caTrustDomain?.RequireHardwareKeys == true)
            return CertificateIssuanceResult.Failure(
                $"{HardwareKeysRequired} Re-signing uses keys held in P12 files, so it is not available here.");

        string? pqcChainWarning = null;
        if (caTrustDomain != null && caEntity.ParentId is int policyParentId
            && await db.CaCertificates.FindAsync(policyParentId) is { } policyParent)
        {
            (var pqcChainError, pqcChainWarning) = await CheckPqcChainPolicyAsync(db, caTrustDomain, policyParent,
                caEntity.KeyAlgorithm, caEntity.KeySize);
            if (pqcChainError != null)
                return CertificateIssuanceResult.Failure(pqcChainError);
        }

        // Load existing cert with private key
        X509Certificate2 existingCert;
        try
        {
            existingCert = X509CertificateLoader.LoadPkcs12(
                caEntity.EncryptedPfxBytes,
                caEntity.PfxPassword,
                X509KeyStorageFlags.Exportable);
        }
        catch (Exception ex)
        {
            return CertificateIssuanceResult.Failure($"Failed to load certificate: {ex.Message}");
        }

        // Load parent CA for signing (if not self-signed root)
        X509Certificate2? parentCert = null;
        bool isSelfSigned = caEntity.ParentId == null;
        ReaddressedExtensions? readdressed = null;
        // Signed again as whoever signs it signs now: the parent CA's hash, or the CA's own when it signs itself.
        var hashAlg = CaSignatureHash.Of(caEntity);

        if (isSelfSigned && request.UseIssuerAddresses)
        {
            existingCert.Dispose();
            return CertificateIssuanceResult.Failure("A self-signed certificate names no issuer, so it has no CRL or issuer address to change.");
        }

        if (!isSelfSigned)
        {
            var parentEntity = await db.CaCertificates.FindAsync(caEntity.ParentId);
            if (parentEntity?.EncryptedPfxBytes == null || string.IsNullOrEmpty(parentEntity.PfxPassword))
            {
                existingCert.Dispose();
                return CertificateIssuanceResult.Failure("Parent CA does not have a private key.");
            }

            if (IssuingCaRefusal(parentEntity) is { } cannotIssue)
            {
                existingCert.Dispose();
                return CertificateIssuanceResult.Failure(cannotIssue);
            }

            hashAlg = CaSignatureHash.Of(parentEntity);

            if (request.UseIssuerAddresses)
            {
                (readdressed, var readdressError) = await ReaddressedExtensions.ForAsync(db, existingCert, parentEntity);
                // The issuer's certificate and CRL are where the re-signed certificate will say they are.
                readdressError ??= await IssuerPublishing.EnsureAsync(db, _publishedFiles, parentEntity, _logger);
                if (readdressError != null)
                {
                    existingCert.Dispose();
                    return CertificateIssuanceResult.Failure(readdressError);
                }
            }

            try
            {
                parentCert = X509CertificateLoader.LoadPkcs12(
                    parentEntity.EncryptedPfxBytes,
                    parentEntity.PfxPassword,
                    X509KeyStorageFlags.Exportable);
            }
            catch (Exception ex)
            {
                existingCert.Dispose();
                return CertificateIssuanceResult.Failure($"Failed to load parent CA: {ex.Message}");
            }
        }

        try
        {
            // Build CertificateRequest using the SAME key from the existing cert
            var rsaKey = existingCert.GetRSAPrivateKey();
            var ecdsaKey = existingCert.GetECDsaPrivateKey();
            using var pqcKey = PqcKeyPair.FromCertificate(existingCert);

            CertificateRequest certRequest;
            if (pqcKey != null)
            {
                // Re-signed by a parent: the request carries the public key and a hash for the parent's signature,
                // which an RSA or ECDSA parent needs and a post-quantum parent ignores.
                certRequest = isSelfSigned
                    ? pqcKey.CreateCertificateRequest(existingCert.SubjectName)
                    : new CertificateRequest(existingCert.SubjectName,
                        PublicKey.CreateFromSubjectPublicKeyInfo(pqcKey.ExportSubjectPublicKeyInfo(), out _),
                        hashAlg);
            }
            else if (ecdsaKey != null)
            {
                certRequest = new CertificateRequest(
                    existingCert.SubjectName,
                    ecdsaKey,
                    hashAlg);
            }
            else if (rsaKey != null)
            {
                certRequest = new CertificateRequest(
                    existingCert.SubjectName,
                    rsaKey,
                    hashAlg,
                    RSASignaturePadding.Pkcs1);
            }
            else
            {
                return CertificateIssuanceResult.Failure("Unsupported key algorithm.");
            }

            // Copy ALL extensions from the existing certificate
            // This preserves SKI, AKI, BasicConstraints, KeyUsage, SANs, CDP, AIA, etc.
            foreach (var ext in existingCert.Extensions)
            {
                certRequest.CertificateExtensions.Add(readdressed?.Replacing(ext) ?? ext);
            }

            // Determine validity
            // A change of addresses alone keeps the dates the certificate has.
            var notBefore = request.NotBefore
                ?? (readdressed != null ? new DateTimeOffset(existingCert.NotBefore.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow);
            var originalDuration = existingCert.NotAfter - existingCert.NotBefore;
            var notAfter = request.NotAfter ?? notBefore.Add(originalDuration);

            // Clamp to parent's NotAfter
            if (parentCert != null && notAfter > parentCert.NotAfter)
            {
                notAfter = new DateTimeOffset(parentCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            }

            X509Certificate2 newCert;
            IDisposable? signatureKey = null;
            try
            {
                if (isSelfSigned)
                {
                    newCert = certRequest.CreateSelfSigned(notBefore, notAfter);
                }
                else
                {
                    var serialBytes = RandomNumberGenerator.GetBytes(16);
                    var (generator, ownedKey) = OpenSignatureGenerator(parentCert!);
                    signatureKey = ownedKey;
                    using var signedCert = certRequest.Create(
                        parentCert!.SubjectName,
                        generator,
                        notBefore,
                        notAfter,
                        serialBytes);

                    if (pqcKey != null)
                        newCert = pqcKey.CopyWithPrivateKey(signedCert);
                    else if (ecdsaKey != null)
                        newCert = signedCert.CopyWithPrivateKey(ecdsaKey);
                    else
                        newCert = signedCert.CopyWithPrivateKey(rsaKey!);
                }
            }
            finally
            {
                signatureKey?.Dispose();
            }

            using (newCert)
            {
                // Verify the re-signed cert is actually signed by the parent CA
                if (!isSelfSigned)
                {
                    var issuerError = VerifyIssuedBy(newCert, parentCert!);
                    if (issuerError != null)
                        return CertificateIssuanceResult.Failure(issuerError);
                }

                // A re-signed certificate is the old one with a new serial, new dates and, when asked, new
                // addresses. Anything else that differs means it was not rebuilt faithfully.
                var changed = ResignCheck.Differences(existingCert, newCert, parentCert, readdressed != null);
                if (changed.Count > 0)
                    return CertificateIssuanceResult.Failure(
                        "Not re-signed: the new certificate " + string.Join("; ", changed) + ".");

                var pfxBytes = Pkcs12Writer.Write(newCert, newPassword);
                var pem = newCert.ExportCertificatePem();

                // Update the existing entity in-place so all child relationships
                // (issued certs, CRLs, sub-CAs) remain attached to this CA.
                _logger.LogInformation("Re-sign: updating CA entity Id={Id} in-place (EntityState={State})",
                    caEntity.Id, db.Entry(caEntity).State);

                db.SupersededCaCertificates.Add(new SupersededCaCertificate
                {
                    CaCertificateId = caEntity.Id,
                    SerialNumber = caEntity.SerialNumber,
                    Thumbprint = caEntity.Thumbprint,
                    X509CertificatePem = caEntity.X509CertificatePem,
                    NotBefore = caEntity.NotBefore,
                    NotAfter = caEntity.NotAfter,
                    SupersededAt = DateTime.UtcNow,
                });

                caEntity.X509CertificatePem = pem;
                caEntity.EncryptedPfxBytes = pfxBytes;
                caEntity.PfxPassword = newPassword;
                caEntity.Thumbprint = newCert.Thumbprint;
                caEntity.SerialNumber = newCert.SerialNumber;
                caEntity.NotBefore = newCert.NotBefore.ToUniversalTime();
                caEntity.NotAfter = newCert.NotAfter.ToUniversalTime();
                if (readdressed != null)
                {
                    caEntity.CrlDistributionPoint = readdressed.Addresses.CdpColumn ?? caEntity.CrlDistributionPoint;
                    caEntity.AuthorityInfoAccessUri = readdressed.Addresses.AiaColumn ?? caEntity.AuthorityInfoAccessUri;
                }

                _logger.LogInformation("Re-sign: after property update EntityState={State}, NotAfter={NotAfter}",
                    db.Entry(caEntity).State, caEntity.NotAfter);

                await db.SaveChangesAsync();

                _logger.LogInformation("Re-sign: SaveChanges complete for CA Id={Id}", caEntity.Id);

                // The published copy is the old certificate until it is written again.
                await PublishCaCertificateAsync(db, caEntity, newCert.RawData);

                return new CertificateIssuanceResult
                {
                    Success = true,
                    EntityId = caEntity.Id,
                    EntityType = "CaCertificate",
                    Thumbprint = newCert.Thumbprint,
                    SerialNumber = newCert.SerialNumber,
                    Warnings = WarningsOf(pqcChainWarning),
                };
            }
        }
        catch (Exception ex)
        {
            return CertificateIssuanceResult.Failure($"Re-sign failed: {ex.Message}");
        }
        finally
        {
            existingCert.Dispose();
            parentCert?.Dispose();
        }
    }

    /// <summary>
    /// Issues a certificate using a remote signing provider (Vault Transit, Cloud KMS).
    /// Uses BouncyCastle's X509V3CertificateGenerator with a pluggable ISignatureFactory
    /// so the private key never leaves the provider boundary.
    /// </summary>
    private async Task<CertificateIssuanceResult> IssueCertificateRemoteAsync(
        SigyllDbContext db,
        CertificateProfile profile,
        CertificateIssuanceRequest request,
        IssuanceAddresses addresses,
        bool isSelfSigned,
        X509Certificate2? issuingCert,
        CaCertificate? issuingCaEntity,
        SigningKeyReference? issuerKeyRef,
        int renewalVersion,
        int? renewalOfId,
        bool hardwareKeysRequired)
    {
        try
        {
            // A certificate that signs itself uses the hash that goes with its own key; any other, its issuing CA's.
            var hashAlg = issuingCaEntity != null ? CaSignatureHash.Of(issuingCaEntity) : CaSignatureHash.ForKeyOf(profile);

            // Generate new key in the remote provider
            var keyLabel = (profile.IsBasicConstraintsCa ? "ca " : "cert ")
                + (string.IsNullOrWhiteSpace(request.CertificateName)
                    ? ExtractCnFromDn(request.SubjectDn) ?? request.SubjectDn
                    : request.CertificateName);
            var newKeyRef = await _signingProvider.GenerateKeyAsync(
                profile.KeyAlgorithm, profile.KeySize, profile.EcdsaCurve, keyLabel);

            // Get the public key to build extensions
            using var publicKey = await _signingProvider.GetPublicKeyAsync(newKeyRef);

            // Record where the key really lives, as the key service reports it.
            var newKeyLevel = _signingProvider is IKeyProtectionReporter reporter
                ? await reporter.GetSecurityLevelAsync(newKeyRef)
                : CertSecurityLevel.CloudKms;
            if (hardwareKeysRequired && !newKeyLevel.IsHardware()
                && profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa)
            {
                _logger.LogWarning("Key {KeyId} was created {Location}; not used for a CA in a trust domain that requires HSM keys",
                    newKeyRef.KeyIdentifier, DescribeKeyLocation(newKeyLevel));
                return CertificateIssuanceResult.Failure(
                    $"{HardwareKeysRequired} The key service created key '{newKeyRef.KeyIdentifier}' {DescribeKeyLocation(newKeyLevel)}, so it was not used.");
            }

            // Build extensions using the same logic as local path
            var extensions = BuildExtensionsForRemote(profile, request.SubjectAltNames, addresses, publicKey, issuingCert);

            // Determine validity
            var notBefore = request.NotBefore ?? DateTimeOffset.UtcNow;
            var notAfter = request.NotAfter ?? notBefore.AddDays(profile.ValidityDays);
            if (issuingCert != null && notAfter > issuingCert.NotAfter)
                notAfter = new DateTimeOffset(issuingCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);

            // For self-signed: sign with own key. For CA-signed: sign with issuer's key.
            var signingKeyRef = isSelfSigned ? newKeyRef : (issuerKeyRef ?? newKeyRef);

            X509Certificate2 cert;
            if (isSelfSigned)
            {
                cert = await RemoteCertificateBuilder.CreateSelfSignedAsync(
                    _signingProvider, signingKeyRef, request.SubjectDn,
                    notBefore, notAfter, extensions, hashAlg);
            }
            else
            {
                cert = await RemoteCertificateBuilder.CreateSignedAsync(
                    _signingProvider, signingKeyRef, issuingCert!,
                    publicKey, request.SubjectDn,
                    notBefore, notAfter, extensions, hashAlg);
            }

            using (cert)
            {
                // Verify issuer relationship
                if (!isSelfSigned)
                {
                    var issuerError = VerifyIssuedBy(cert, issuingCert!);
                    if (issuerError != null)
                        return CertificateIssuanceResult.Failure(issuerError);
                }

                if (await NotAsProfileAsync(db, request.TrustDomainId, cert, profile, issuingCert) is { } unfit)
                    return CertificateIssuanceResult.Failure(unfit);

                var pem = cert.ExportCertificatePem();
                var certName = string.IsNullOrWhiteSpace(request.CertificateName)
                    ? ExtractCnFromDn(request.SubjectDn) ?? request.SubjectDn
                    : request.CertificateName;

                int keySize = GetKeySize(cert);
                bool isCaType = profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa;

                if (isCaType)
                {
                    var caEntity = new CaCertificate
                    {
                        TrustDomainId = request.TrustDomainId,
                        ProfileId = request.ProfileId,
                        ParentId = isSelfSigned ? null : request.IssuingCaCertificateId,
                        Name = certName,
                        Subject = cert.Subject,
                        X509CertificatePem = pem,
                        EncryptedPfxBytes = null, // No PFX — key is in Vault
                        PfxPassword = null,
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        KeyAlgorithm = profile.KeyAlgorithm,
                        KeySize = keySize,
                        NotBefore = cert.NotBefore.ToUniversalTime(),
                        NotAfter = cert.NotAfter.ToUniversalTime(),
                        CrlDistributionPoint = addresses.CdpColumn,
                        AuthorityInfoAccessUri = addresses.AiaColumn,
                        CertSecurityLevel = newKeyLevel,
                        StoreProviderHint = $"{_signingProvider.ProviderName}:{newKeyRef.KeyIdentifier}",
                        Version = renewalVersion,
                        RenewalOfId = renewalOfId,
                    };

                    db.CaCertificates.Add(caEntity);
                    await db.SaveChangesAsync();

                    await StoreNewCaAddressesAsync(db, caEntity, request, cert.RawData);

                    return new CertificateIssuanceResult
                    {
                        Success = true,
                        EntityId = caEntity.Id,
                        EntityType = "CaCertificate",
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber
                    };
                }
                else
                {
                    var sanString = request.SubjectAltNames.Count > 0
                        ? string.Join(";", request.SubjectAltNames.Select(s => $"{s.Type}:{s.Value}"))
                        : null;

                    var issuedEntity = new IssuedCertificate
                    {
                        IssuingCaCertificateId = request.IssuingCaCertificateId!.Value,
                        ProfileId = request.ProfileId,
                        Name = certName,
                        Subject = cert.Subject,
                        SubjectAltNames = sanString,
                        X509CertificatePem = pem,
                        EncryptedPfxBytes = null, // No PFX — key is in Vault
                        PfxPassword = null,
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber,
                        KeyAlgorithm = profile.KeyAlgorithm,
                        KeySize = keySize,
                        NotBefore = cert.NotBefore.ToUniversalTime(),
                        NotAfter = cert.NotAfter.ToUniversalTime(),
                        CertSecurityLevel = newKeyLevel,
                        StoreProviderHint = $"{_signingProvider.ProviderName}:{newKeyRef.KeyIdentifier}",
                        Version = renewalVersion,
                        RenewalOfId = renewalOfId,
                    };

                    db.IssuedCertificates.Add(issuedEntity);
                    await db.SaveChangesAsync();

                    return new CertificateIssuanceResult
                    {
                        Success = true,
                        EntityId = issuedEntity.Id,
                        EntityType = "IssuedCertificate",
                        Thumbprint = cert.Thumbprint,
                        SerialNumber = cert.SerialNumber
                    };
                }
            }
        }
        catch (Exception ex) when (ex.Message.Contains("signing key not found", StringComparison.OrdinalIgnoreCase))
        {
            return CertificateIssuanceResult.Failure(
                "The issuing CA's signing key is missing from Vault Transit. " +
                "This usually means Vault was restarted (dev mode stores keys in memory and wipes them on restart). " +
                "Re-create the issuing CA, or run Vault with persistent storage.");
        }
        catch (Exception ex)
        {
            return CertificateIssuanceResult.Failure($"Remote certificate generation failed: {ex.Message}");
        }
        finally
        {
            issuingCert?.Dispose();
        }
    }

    /// <summary>
    /// Issues a certificate with a LOCAL private key but signed by a REMOTE provider (Vault Transit).
    /// This is the hybrid path: the end-entity gets a PFX (exportable private key),
    /// while the issuing CA's signature comes from the remote signing provider.
    /// </summary>
    private async Task<CertificateIssuanceResult> IssueCertificateHybridAsync(
        SigyllDbContext db,
        CertificateProfile profile,
        CertificateIssuanceRequest request,
        IssuanceAddresses addresses,
        X509Certificate2 issuingCert,
        CaCertificate issuingCaEntity,
        SigningKeyReference issuerKeyRef,
        int renewalVersion,
        int? renewalOfId)
    {
        try
        {
            var hashAlg = CaSignatureHash.Of(issuingCaEntity);

            // Generate key pair LOCALLY
            using var keyHolder = GenerateKeyPair(profile);
            AsymmetricAlgorithm localKey = (AsymmetricAlgorithm?)keyHolder.Ecdsa ?? keyHolder.Rsa!;

            // Build extensions using local public key
            var extensions = BuildExtensionsForRemote(profile, request.SubjectAltNames, addresses, localKey, issuingCert);

            // Determine validity
            var notBefore = request.NotBefore ?? DateTimeOffset.UtcNow;
            var notAfter = request.NotAfter ?? notBefore.AddDays(profile.ValidityDays);
            if (notAfter > issuingCert.NotAfter)
                notAfter = new DateTimeOffset(issuingCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);

            // Sign via remote provider (issuer's key is in Vault) but subject key is local
            var cert = await RemoteCertificateBuilder.CreateSignedAsync(
                _signingProvider, issuerKeyRef, issuingCert,
                localKey, request.SubjectDn,
                notBefore, notAfter, extensions, hashAlg);

            // Attach the LOCAL private key so we can export as PFX
            X509Certificate2 certWithKey;
            if (keyHolder.Ecdsa != null)
                certWithKey = cert.CopyWithPrivateKey(keyHolder.Ecdsa);
            else
                certWithKey = cert.CopyWithPrivateKey(keyHolder.Rsa!);
            cert.Dispose();

            using (certWithKey)
            {
                // Verify issuer relationship
                var issuerError = VerifyIssuedBy(certWithKey, issuingCert);
                if (issuerError != null)
                    return CertificateIssuanceResult.Failure(issuerError);

                if (await NotAsProfileAsync(db, request.TrustDomainId, certWithKey, profile, issuingCert) is { } unfit)
                    return CertificateIssuanceResult.Failure(unfit);

                var pfxBytes = Pkcs12Writer.Write(certWithKey, request.PfxPassword);
                var pem = certWithKey.ExportCertificatePem();

                var certName = string.IsNullOrWhiteSpace(request.CertificateName)
                    ? ExtractCnFromDn(request.SubjectDn) ?? request.SubjectDn
                    : request.CertificateName;

                int keySize = GetKeySize(certWithKey);
                bool isCaType = profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa;

                if (isCaType)
                {
                    var caEntity = new CaCertificate
                    {
                        TrustDomainId = request.TrustDomainId,
                        ProfileId = request.ProfileId,
                        ParentId = request.IssuingCaCertificateId,
                        Name = certName,
                        Subject = certWithKey.Subject,
                        X509CertificatePem = pem,
                        EncryptedPfxBytes = pfxBytes,
                        PfxPassword = request.PfxPassword,
                        Thumbprint = certWithKey.Thumbprint,
                        SerialNumber = certWithKey.SerialNumber,
                        KeyAlgorithm = profile.KeyAlgorithm,
                        KeySize = keySize,
                        NotBefore = certWithKey.NotBefore.ToUniversalTime(),
                        NotAfter = certWithKey.NotAfter.ToUniversalTime(),
                        CrlDistributionPoint = addresses.CdpColumn,
                        AuthorityInfoAccessUri = addresses.AiaColumn,
                        Version = renewalVersion,
                        RenewalOfId = renewalOfId,
                        // Local key — standard software level, no provider hint
                    };

                    db.CaCertificates.Add(caEntity);
                    await db.SaveChangesAsync();

                    await StoreNewCaAddressesAsync(db, caEntity, request, certWithKey.RawData);

                    return new CertificateIssuanceResult
                    {
                        Success = true,
                        EntityId = caEntity.Id,
                        EntityType = "CaCertificate",
                        Thumbprint = certWithKey.Thumbprint,
                        SerialNumber = certWithKey.SerialNumber
                    };
                }
                else
                {
                    var sanString = request.SubjectAltNames.Count > 0
                        ? string.Join(";", request.SubjectAltNames.Select(s => $"{s.Type}:{s.Value}"))
                        : null;

                    var issuedEntity = new IssuedCertificate
                    {
                        IssuingCaCertificateId = request.IssuingCaCertificateId!.Value,
                        ProfileId = request.ProfileId,
                        Name = certName,
                        Subject = certWithKey.Subject,
                        SubjectAltNames = sanString,
                        X509CertificatePem = pem,
                        EncryptedPfxBytes = pfxBytes,
                        PfxPassword = request.PfxPassword,
                        Thumbprint = certWithKey.Thumbprint,
                        SerialNumber = certWithKey.SerialNumber,
                        KeyAlgorithm = profile.KeyAlgorithm,
                        KeySize = keySize,
                        NotBefore = certWithKey.NotBefore.ToUniversalTime(),
                        NotAfter = certWithKey.NotAfter.ToUniversalTime(),
                        Version = renewalVersion,
                        RenewalOfId = renewalOfId,
                        // Local key — no StoreProviderHint, standard security level
                    };

                    db.IssuedCertificates.Add(issuedEntity);
                    await db.SaveChangesAsync();

                    return new CertificateIssuanceResult
                    {
                        Success = true,
                        EntityId = issuedEntity.Id,
                        EntityType = "IssuedCertificate",
                        Thumbprint = certWithKey.Thumbprint,
                        SerialNumber = certWithKey.SerialNumber
                    };
                }
            }
        }
        catch (Exception ex) when (ex.Message.Contains("signing key not found", StringComparison.OrdinalIgnoreCase))
        {
            return CertificateIssuanceResult.Failure(
                "The new certificate's signing key is missing from Vault Transit. " +
                "This usually means Vault was restarted (dev mode stores keys in memory and wipes them on restart). " +
                "Re-create the certificate, or run Vault with persistent storage.");
        }
        catch (Exception ex)
        {
            return CertificateIssuanceResult.Failure($"Hybrid certificate generation failed: {ex.Message}");
        }
        finally
        {
            issuingCert.Dispose();
        }
    }

    /// <summary>
    /// Builds X509Extensions for the remote signing path using .NET's extension types.
    /// These are later converted to BouncyCastle format by RemoteCertificateBuilder.
    /// </summary>
    private static X509Extension[] BuildExtensionsForRemote(
        CertificateProfile profile,
        IReadOnlyCollection<SanEntry> subjectAltNames,
        IssuanceAddresses addresses,
        AsymmetricAlgorithm subjectPublicKey,
        X509Certificate2? issuingCert)
    {
        var extensions = new List<X509Extension>();

        // BasicConstraints
        bool hasPathLength = profile.IsBasicConstraintsCa && profile.PathLengthConstraint.HasValue;
        extensions.Add(new X509BasicConstraintsExtension(
            profile.IsBasicConstraintsCa,
            hasPathLength,
            hasPathLength ? profile.PathLengthConstraint!.Value : 0,
            profile.IsBasicConstraintsCritical));

        // Key Usage
        var keyUsage = (X509KeyUsageFlags)profile.KeyUsageFlags;
        extensions.Add(new X509KeyUsageExtension(keyUsage, profile.IsKeyUsageCritical));

        // Subject Key Identifier — need a temporary CertificateRequest to get the PublicKey
        var tempRequest = subjectPublicKey is ECDsa ecdsa
            ? new CertificateRequest("CN=temp", ecdsa, HashAlgorithmName.SHA256)
            : new CertificateRequest("CN=temp", (RSA)subjectPublicKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        extensions.Add(new X509SubjectKeyIdentifierExtension(tempRequest.PublicKey, false));

        // Authority Key Identifier
        if (issuingCert != null)
        {
            CertificateExtensionHelpers.AddAuthorityKeyIdentifierToList(issuingCert, extensions);
        }

        // Extended Key Usage
        if (!string.IsNullOrWhiteSpace(profile.ExtendedKeyUsageOids))
        {
            var oids = new OidCollection();
            foreach (var oid in profile.ExtendedKeyUsageOids.Split(';',
                         StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                oids.Add(new Oid(oid));
            if (oids.Count > 0)
                extensions.Add(new X509EnhancedKeyUsageExtension(oids, profile.IsExtendedKeyUsageCritical));
        }

        // Certificate Policies
        var policies = CertificatePolicyExtension.Build(profile.CertificatePolicyOids);
        if (policies != null)
            extensions.Add(policies);

        // CDP and AIA: the addresses were decided by IssuanceAddressRules, which honours the profile
        if (addresses.Cdp.Count > 0)
            extensions.Add(CertificateExtensionHelpers.MakeCdp(addresses.Cdp));
        if (addresses.Aia.Count > 0)
            extensions.Add(CertificateExtensionHelpers.BuildAiaExtension(
                addresses.Aia.Select(u => new Uri(u)).ToList()));

        // SANs — built via BouncyCastle so URI text is preserved exactly (no trailing-slash normalisation)
        if (subjectAltNames.Count > 0)
        {
            var sanExtension = SanExtensionBuilder.Build(subjectAltNames);
            if (sanExtension != null)
                extensions.Add(sanExtension);
        }

        return extensions.ToArray();
    }

    /// <summary>
    /// Verifies that <paramref name="cert"/> was signed by <paramref name="issuer"/>
    /// using BouncyCastle signature verification. Returns null on success or an error message.
    /// </summary>
    public static string? VerifyIssuedBy(X509Certificate2 cert, X509Certificate2 issuer)
    {
        var pqc = PqcCertificateVerifier.TryVerify(cert.RawData, issuer.RawData);
        if (pqc == true) return null;
        if (pqc == false)
            return "Certificate signature verification failed: the certificate was not signed by the specified CA.";

        try
        {
            var bcParser = new Org.BouncyCastle.X509.X509CertificateParser();
            var bcCert = bcParser.ReadCertificate(cert.RawData);
            var bcIssuer = bcParser.ReadCertificate(issuer.RawData);

            // Check Issuer DN matches Subject DN of the alleged issuer
            if (!bcCert.IssuerDN.Equivalent(bcIssuer.SubjectDN))
            {
                return $"Certificate Issuer DN '{bcCert.IssuerDN}' does not match the CA Subject DN '{bcIssuer.SubjectDN}'.";
            }

            // Verify the signature
            bcCert.Verify(bcIssuer.GetPublicKey());
            return null; // success
        }
        catch (Org.BouncyCastle.Security.InvalidKeyException)
        {
            return "Certificate signature verification failed: the certificate was not signed by the specified CA.";
        }
        catch (Org.BouncyCastle.Security.Certificates.CertificateException ex)
        {
            return $"Certificate signature verification failed: {ex.Message}";
        }
        catch (Exception ex)
        {
            return $"Certificate issuer validation failed: {ex.Message}";
        }
    }

    private static KeyHolder GenerateKeyPair(CertificateProfile profile)
    {
        var pqcId = PqcAlgorithms.Canonicalize(profile.KeyAlgorithm, profile.KeySize);
        if (pqcId != null)
            return new KeyHolder(pqc: PqcKeyPair.Generate(pqcId));

        if (profile.KeyAlgorithm.Equals("ECDSA", StringComparison.OrdinalIgnoreCase))
        {
            var curve = profile.EcdsaCurve?.ToLowerInvariant() switch
            {
                "nistp256" => ECCurve.NamedCurves.nistP256,
                "nistp384" => ECCurve.NamedCurves.nistP384,
                "nistp521" => ECCurve.NamedCurves.nistP521,
                _ => ECCurve.NamedCurves.nistP384 // default
            };

            return new KeyHolder(ecdsa: ECDsa.Create(curve));
        }

        return new KeyHolder(rsa: RSA.Create(profile.KeySize));
    }

    private static CertificateRequest CreateCertificateRequest(
        CertificateProfile profile,
        string subjectDn,
        KeyHolder keyHolder,
        bool selfSigned,
        HashAlgorithmName hashAlg)
    {
        subjectDn = DistinguishedNameText.Normalize(subjectDn);

        if (keyHolder.Pqc != null)
        {
            // A self-signed post-quantum certificate signs with its own key. One another CA signs carries only the
            // public key, as from a CSR, with a hash for the issuer: an RSA or ECDSA issuer needs it, a post-quantum
            // issuer ignores it.
            if (selfSigned)
                return keyHolder.Pqc.CreateCertificateRequest(subjectDn);
            var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(keyHolder.Pqc.ExportSubjectPublicKeyInfo(), out _);
            return new CertificateRequest(new X500DistinguishedName(subjectDn), publicKey, hashAlg);
        }

        if (keyHolder.Ecdsa != null)
        {
            return new CertificateRequest(subjectDn, keyHolder.Ecdsa, hashAlg);
        }

        return new CertificateRequest(
            subjectDn,
            keyHolder.Rsa!,
            hashAlg,
            RSASignaturePadding.Pkcs1);
    }

    private static void AddExtensions(
        CertificateRequest certRequest,
        CertificateProfile profile,
        IReadOnlyCollection<SanEntry> subjectAltNames,
        IssuanceAddresses addresses,
        X509Certificate2? issuingCert)
    {
        // Basic Constraints
        bool hasPathLength = profile.IsBasicConstraintsCa && profile.PathLengthConstraint.HasValue;
        certRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                profile.IsBasicConstraintsCa,
                hasPathLength,
                hasPathLength ? profile.PathLengthConstraint!.Value : 0,
                profile.IsBasicConstraintsCritical));

        // Key Usage
        var keyUsage = (X509KeyUsageFlags)profile.KeyUsageFlags;
        certRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(keyUsage, profile.IsKeyUsageCritical));

        // Subject Key Identifier
        certRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(certRequest.PublicKey, false));

        // Authority Key Identifier (if issued by a CA)
        if (issuingCert != null)
        {
            CertificateExtensionHelpers.AddAuthorityKeyIdentifier(issuingCert, certRequest);
        }

        // Extended Key Usage
        if (!string.IsNullOrWhiteSpace(profile.ExtendedKeyUsageOids))
        {
            var oids = new OidCollection();
            foreach (var oid in profile.ExtendedKeyUsageOids.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                oids.Add(new Oid(oid));
            }

            if (oids.Count > 0)
            {
                certRequest.CertificateExtensions.Add(
                    new X509EnhancedKeyUsageExtension(oids, profile.IsExtendedKeyUsageCritical));
            }
        }

        // Certificate Policies
        var policies = CertificatePolicyExtension.Build(profile.CertificatePolicyOids);
        if (policies != null)
            certRequest.CertificateExtensions.Add(policies);

        // CRL Distribution Points and Authority Information Access: the addresses were decided by
        // IssuanceAddressRules, which honours the profile
        if (addresses.Cdp.Count > 0)
            certRequest.CertificateExtensions.Add(CertificateExtensionHelpers.MakeCdp(addresses.Cdp));
        if (addresses.Aia.Count > 0)
        {
            certRequest.CertificateExtensions.Add(
                CertificateExtensionHelpers.BuildAiaExtension(
                    addresses.Aia.Select(u => new Uri(u)).ToList()));
        }

        // Subject Alternative Names — built via BouncyCastle so URI text is preserved exactly
        if (subjectAltNames.Count > 0)
        {
            var sanExtension = SanExtensionBuilder.Build(subjectAltNames);
            if (sanExtension != null)
                certRequest.CertificateExtensions.Add(sanExtension);
        }
    }

    private static (X509SignatureGenerator Generator, IDisposable? OwnedKey) OpenSignatureGenerator(X509Certificate2 issuerCert)
    {
        var pqc = PqcKeyPair.SignatureGeneratorFor(issuerCert);
        if (pqc != null)
            return (pqc.Value.Generator, pqc.Value.Key);

        if (issuerCert.GetECDsaPrivateKey() is { } ecdsa)
            return (X509SignatureGenerator.CreateForECDsa(ecdsa), ecdsa);

        if (issuerCert.GetRSAPrivateKey() is { } rsa)
            return (X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), rsa);

        throw new InvalidOperationException(
            $"Unsupported issuer key algorithm: {issuerCert.PublicKey.Oid.FriendlyName ?? issuerCert.PublicKey.Oid.Value}");
    }

    private static CertificateRequest LoadSigningRequest(string pem)
    {
        Exception? last = null;
        foreach (var hash in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            try
            {
                return CertificateRequest.LoadSigningRequestPem(pem, hash);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                last = ex;
            }
        }

        throw last ?? new CryptographicException("The CSR could not be read.");
    }

    private static X509Certificate2 AttachPrivateKey(X509Certificate2 signedCert, KeyHolder keyHolder)
    {
        // Windows cannot attach an ML-KEM key to a certificate; ExportPfx writes it from the key holder.
        if (keyHolder.Pqc is { CanSign: false })
            return X509CertificateLoader.LoadCertificate(signedCert.RawData);
        if (keyHolder.Pqc != null)
            return keyHolder.Pqc.CopyWithPrivateKey(signedCert);
        if (keyHolder.Ecdsa != null)
            return signedCert.CopyWithPrivateKey(keyHolder.Ecdsa);

        return signedCert.CopyWithPrivateKey(keyHolder.Rsa!);
    }

    private static byte[] ExportPfx(X509Certificate2 cert, KeyHolder keyHolder, string password) =>
        keyHolder.Pqc is { CanSign: false } kem
            ? Pkcs12Writer.Write(cert, kem, password)
            : Pkcs12Writer.Write(cert, password);

    /// <summary>
    /// Gives a CA just stored its published addresses (the operator's, or the default layout under its trust
    /// domain's base URLs) and writes its certificate at each one Sigyll publishes to.
    /// </summary>
    private async Task StoreNewCaAddressesAsync(
        SigyllDbContext db, CaCertificate caEntity, CertificateIssuanceRequest request, byte[] certDerBytes)
    {
        try
        {
            // With no base URL there is no default yet: the CA stays unset and is given one when there is.
            var addresses = request.NewCaAddresses
                ?? CaAddresses.Defaults(await CaAddresses.BaseUrlsAsync(db, caEntity.TrustDomainId), caEntity.Name);
            if (request.NewCaAddresses != null || addresses.Count > 0)
                await CaAddresses.StoreAsync(db, caEntity, addresses);

            await PublishCaCertificateAsync(db, caEntity, certDerBytes);
        }
        catch (Exception ex)
        {
            // The CA exists; its addresses can be set and its certificate published from its page.
            _logger.LogError(ex, "CA '{CaName}' was created, but its published addresses could not be set or written", caEntity.Name);
        }
    }

    /// <summary>Writes a CA's certificate at each of its certificate addresses Sigyll publishes to, over what is there.</summary>
    private async Task PublishCaCertificateAsync(SigyllDbContext db, CaCertificate caEntity, byte[] certDerBytes)
    {
        foreach (var target in await CaAddresses.PublishTargetsAsync(db, caEntity, CaAddressKind.Certificate))
        {
            try
            {
                var certPath = await _publishedFiles.WriteAsync(
                    target.BasePath, target.Location.Folder, target.Location.FileName, certDerBytes);
                _logger.LogInformation("Published certificate to {Path} ({Bytes} bytes)", certPath, certDerBytes.Length);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to publish certificate for CA '{CertName}'", caEntity.Name);
            }
        }
    }

    private static int GetKeySize(X509Certificate2 cert)
    {
        if (cert.GetECDsaPublicKey() is { } ecdsa)
        {
            using (ecdsa)
                return ecdsa.KeySize;
        }

        if (cert.GetRSAPublicKey() is { } rsa)
        {
            using (rsa)
                return rsa.KeySize;
        }

        return 0;
    }

    private static string? ExtractCnFromDn(string dn)
    {
        // Simple CN extraction from "CN=value, O=..."
        foreach (var part in dn.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                return trimmed[3..].Trim();
        }

        return null;
    }

    /// <summary>
    /// Holds the generated key pair and disposes it after the certificate has been exported.
    /// </summary>
    private sealed class KeyHolder : IDisposable
    {
        public RSA? Rsa { get; }
        public ECDsa? Ecdsa { get; }
        public PqcKeyPair? Pqc { get; }

        public KeyHolder(RSA? rsa = null, ECDsa? ecdsa = null, PqcKeyPair? pqc = null)
        {
            Rsa = rsa;
            Ecdsa = ecdsa;
            Pqc = pqc;
        }

        public void Dispose()
        {
            Rsa?.Dispose();
            Ecdsa?.Dispose();
            Pqc?.Dispose();
        }
    }
}
