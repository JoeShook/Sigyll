#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Linq.Expressions;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Contracts;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Validators;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

public record RenameResult(bool Success, string? Error = null);
public record ArchiveResult(bool Success, string? Error = null);
public record DeleteResult(bool Success, string? Error = null, string? Warning = null);
public record MoveResult(bool Success, string? Error = null);
public record RevokeResult(bool Success, int? CrlNumber = null, int? RevokedCount = null, string? Error = null);

public class CertificateNodeDetails
{
    public string? Pem { get; set; }
    public bool HasPrivateKey { get; set; }
    public bool HasRemoteKey { get; set; }
    public bool AutoRenew { get; set; } = true;
    public string? SubjectAltNames { get; set; }

    /// <summary>Renewal generation (1 = first issuance).</summary>
    public int Version { get; set; } = 1;

    /// <summary>Name of the certificate this one renewed, when lineage is recorded.</summary>
    public string? RenewalOfName { get; set; }

    /// <summary>What the certificate profile it was made with is called now; null when none is on record.</summary>
    public string? ProfileName { get; set; }
}

public class TrustDomainTreeData
{
    public string TrustDomainName { get; set; } = string.Empty;
    public List<CertificateChainNodeViewModel> TreeNodes { get; set; } = new();
    public Dictionary<string, ChainValidationResult> Validations { get; set; } = new();
}

public partial class CertificateManagementService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CertificateManagementService> _logger;
    private readonly ChainValidationService _chainValidator;
    private readonly CrlGenerationService _crlGenService;
    private readonly IssuanceValidator _validator;
    private readonly IRemoteKeyStore? _remoteKeys;
    private readonly AuditTrail _audit;

    public CertificateManagementService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CertificateManagementService> logger,
        ChainValidationService chainValidator,
        CrlGenerationService crlGenService,
        IssuanceValidator? validator = null,
        IRemoteKeyStore? remoteKeys = null,
        AuditTrail? audit = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _chainValidator = chainValidator;
        _crlGenService = crlGenService;
        _validator = validator ?? new IssuanceValidator();
        _remoteKeys = remoteKeys;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    }

    public async Task<TrustDomainTreeData> GetTrustDomainTreeAsync(int trustDomainId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var trustDomain = await db.TrustDomains.FindAsync([trustDomainId], ct);
        var trustDomainName = trustDomain?.Name ?? "Unknown";

        var caCerts = await db.CaCertificates
            .Where(ca => ca.TrustDomainId == trustDomainId && !ca.IsArchived)
            .Include(ca => ca.IssuedCertificates.Where(i => !i.IsArchived))
            .Include(ca => ca.Crls.Where(c => !c.IsArchived))
            .OrderBy(ca => ca.Name)
            .ToListAsync(ct);

        var validations = await _chainValidator.ValidateTrustDomainAsync(trustDomainId);
        var supersededCaIds = _validator.FindSupersededCaIds(caCerts);
        var profileNames = await db.CertificateProfiles.AsNoTracking().ToDictionaryAsync(p => p.Id, p => p.Name, ct);

        var treeNodes = caCerts
            .Where(ca => ca.ParentId == null)
            .Select(rootCa => BuildTreeNode(rootCa, caCerts, validations, profileNames, supersededCaIds))
            .ToList();

        return new TrustDomainTreeData
        {
            TrustDomainName = trustDomainName,
            TreeNodes = treeNodes,
            Validations = validations
        };
    }

    public async Task<CertificateNodeDetails> GetNodeDetailsAsync(
        int id, string entityType, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var details = new CertificateNodeDetails();

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([id], ct);
            details.Pem = ca?.X509CertificatePem;
            details.HasPrivateKey = ca?.EncryptedPfxBytes != null;
            details.HasRemoteKey = !string.IsNullOrEmpty(ca?.StoreProviderHint);
            details.AutoRenew = ca?.AutoRenew ?? true;
            details.Version = ca?.Version ?? 1;
            if (ca?.RenewalOfId != null)
                details.RenewalOfName = (await db.CaCertificates.FindAsync([ca.RenewalOfId.Value], ct))?.Name;
            details.ProfileName = await ProfileNameAsync(db, ca?.ProfileId, ct);
        }
        else
        {
            var issued = await db.IssuedCertificates.FindAsync([id], ct);
            details.Pem = issued?.X509CertificatePem;
            details.SubjectAltNames = issued?.SubjectAltNames;
            details.HasPrivateKey = issued?.EncryptedPfxBytes != null;
            details.AutoRenew = issued?.AutoRenew ?? true;
            details.Version = issued?.Version ?? 1;
            if (issued?.RenewalOfId != null)
                details.RenewalOfName = (await db.IssuedCertificates.FindAsync([issued.RenewalOfId.Value], ct))?.Name;
            details.ProfileName = await ProfileNameAsync(db, issued?.ProfileId, ct);
        }

        return details;
    }

    private static async Task<string?> ProfileNameAsync(SigyllDbContext db, int? profileId, CancellationToken ct) =>
        profileId is null ? null
            : await db.CertificateProfiles.Where(p => p.Id == profileId).Select(p => p.Name).FirstOrDefaultAsync(ct);

    public async Task<RenameResult> RenameAsync(
        int id, string entityType, string newName, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);

        if (string.IsNullOrWhiteSpace(newName))
            return new RenameResult(false, "Name cannot be empty.");

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var trimmed = newName.Trim();

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([id], ct);
            if (ca == null) return new RenameResult(false, "Certificate not found.");
            ca.Name = trimmed;
        }
        else if (entityType == "IssuedCertificate")
        {
            var issued = await db.IssuedCertificates.FindAsync([id], ct);
            if (issued == null) return new RenameResult(false, "Certificate not found.");
            issued.Name = trimmed;
        }
        else
        {
            return new RenameResult(false, "Invalid entity type.");
        }

        await db.SaveChangesAsync(ct);
        return new RenameResult(true);
    }

    public async Task SetAutoRenewAsync(
        int id, string entityType, bool enabled, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([id], ct);
            if (ca != null)
            {
                ca.AutoRenew = enabled;
                await db.SaveChangesAsync(ct);
            }
        }
        else if (entityType == "IssuedCertificate")
        {
            var issued = await db.IssuedCertificates.FindAsync([id], ct);
            if (issued != null)
            {
                issued.AutoRenew = enabled;
                await db.SaveChangesAsync(ct);
            }
        }
    }

    public async Task<ArchiveResult> ArchiveAsync(
        int id, string entityType, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var now = DateTime.UtcNow;
        AuditTarget target;

        switch (entityType)
        {
            case "CaCertificate":
                var ca = await db.CaCertificates.FindAsync([id], ct);
                if (ca == null) return new ArchiveResult(false, "Certificate not found.");
                ca.IsArchived = true;
                ca.ArchivedAt = now;
                target = AuditTarget.Of(ca);
                break;
            case "IssuedCertificate":
                var issued = await db.IssuedCertificates.FindAsync([id], ct);
                if (issued == null) return new ArchiveResult(false, "Certificate not found.");
                issued.IsArchived = true;
                issued.ArchivedAt = now;
                target = AuditTarget.Of(issued);
                break;
            case "Crl":
                var crl = await db.Crls.FindAsync([id], ct);
                if (crl == null) return new ArchiveResult(false, "CRL not found.");
                crl.IsArchived = true;
                crl.ArchivedAt = now;
                target = AuditTarget.Of(crl);
                break;
            default:
                return new ArchiveResult(false, "Invalid entity type.");
        }

        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.CertificateArchived, target, ct: ct);
        return new ArchiveResult(true);
    }

    /// <summary>
    /// Deletes a certificate or CRL. For a certificate whose key lives in Vault Transit or GCP KMS,
    /// the remote key is destroyed after the database delete commits; if that fails the key is
    /// left orphaned (reported in <see cref="DeleteResult.Warning"/>) rather than leaving a
    /// certificate row that points at a destroyed key.
    /// <para>
    /// Nothing is deleted that would leave a certificate trusted with no way to revoke it, or lose a revocation:
    /// an end-entity certificate goes only once it is revoked and on its CA's CRL, or expired, a revoked CA
    /// certificate only once its issuer's CRL lists it, and a CRL that is the only record of a revocation only once
    /// a newer one lists it.
    /// </para>
    /// </summary>
    public async Task<DeleteResult> DeleteAsync(
        int id, string entityType,
        CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        string? remoteKeyHint = null;
        AuditTarget target;
        var action = AuditActions.CertificateDeleted;
        var hadKey = false;

        switch (entityType)
        {
            case "CaCertificate":
                var ca = await db.CaCertificates
                    .Include(c => c.IssuedCertificates)
                    .Include(c => c.Crls).ThenInclude(c => c.Revocations)
                    .Include(c => c.Children)
                    .FirstOrDefaultAsync(c => c.Id == id, ct);
                if (ca == null)
                    return new DeleteResult(false, "Certificate not found.");
                if (ca.Children.Count > 0 || ca.IssuedCertificates.Count > 0)
                    return new DeleteResult(false,
                        $"Cannot delete: it has {ca.Children.Count} child CA(s) and {ca.IssuedCertificates.Count} issued cert(s). Delete or move them first.");
                // Its issuer's next CRL lists it from this row, so the row stays until a CRL has it.
                if (ca is { IsRevoked: true, ParentId: { } issuerId } && ca.NotAfter > DateTime.UtcNow
                    && await CanSignCrlsAsync(db, issuerId, ct) && !await IsOnCurrentCrlAsync(db, issuerId, ca.SerialNumber, ct))
                    return new DeleteResult(false,
                        "This CA certificate is revoked, and its issuer's current CRL does not list it yet. Generate a new CRL for the issuer first, or the revocation would be lost.");
                remoteKeyHint = ca.StoreProviderHint;
                target = AuditTarget.Of(ca);
                hadKey = ca.EncryptedPfxBytes != null;
                foreach (var crl in ca.Crls.ToList())
                {
                    db.CertificateRevocations.RemoveRange(crl.Revocations);
                    db.Crls.Remove(crl);
                }
                db.CaCertificates.Remove(ca);
                break;
            case "IssuedCertificate":
                var issued = await db.IssuedCertificates.FindAsync([id], ct);
                if (issued == null)
                    return new DeleteResult(false, "Certificate not found.");
                if (IssuedDeletionRefusal(issued.IsRevoked, issued.NotAfter) is { } stillGood)
                    return new DeleteResult(false, stillGood);
                if (issued.IsRevoked && issued.NotAfter > DateTime.UtcNow
                    && await CanSignCrlsAsync(db, issued.IssuingCaCertificateId, ct)
                    && !await IsOnCurrentCrlAsync(db, issued.IssuingCaCertificateId, issued.SerialNumber, ct))
                    return new DeleteResult(false,
                        "This certificate is revoked, and its CA's current CRL does not list it yet. Generate a new CRL first, or the revocation would be lost.");
                remoteKeyHint = issued.StoreProviderHint;
                target = AuditTarget.Of(issued, await db.CaCertificates
                    .Where(c => c.Id == issued.IssuingCaCertificateId).Select(c => (int?)c.TrustDomainId).FirstOrDefaultAsync(ct));
                hadKey = issued.EncryptedPfxBytes != null;
                db.IssuedCertificates.Remove(issued);
                break;
            case "Crl":
                var crl2 = await db.Crls
                    .Include(c => c.Revocations)
                    .FirstOrDefaultAsync(c => c.Id == id, ct);
                if (crl2 == null)
                    return new DeleteResult(false, "CRL not found.");
                if (await RevocationsOnlyInAsync(db, crl2, ct) is var onlyHere and > 0)
                    return new DeleteResult(false,
                        $"This CRL is the only record here of {onlyHere} revocation(s) that the CA's next CRL must list. Generate a new CRL first, then delete this one.");
                target = AuditTarget.Of(crl2, await db.CaCertificates
                    .Where(c => c.Id == crl2.CaCertificateId).Select(c => (int?)c.TrustDomainId).FirstOrDefaultAsync(ct));
                action = AuditActions.CrlDeleted;
                db.CertificateRevocations.RemoveRange(crl2.Revocations);
                db.Crls.Remove(crl2);
                break;
            default:
                return new DeleteResult(false, "Invalid entity type.");
        }

        // Deleting a certificate destroys its private key, whether Sigyll holds it or a remote key store does.
        if (hadKey || !string.IsNullOrEmpty(remoteKeyHint))
            await _operator.DemandRecentVerificationAsync();

        await db.SaveChangesAsync(ct);

        var keyDetail = hadKey ? "Its private key, held by Sigyll, was deleted." : null;
        if (_remoteKeys != null && !string.IsNullOrEmpty(remoteKeyHint)
            && (await db.CaCertificates.AnyAsync(c => c.StoreProviderHint == remoteKeyHint, ct)
                || await db.IssuedCertificates.AnyAsync(c => c.StoreProviderHint == remoteKeyHint, ct)))
        {
            keyDetail = $"Its remote key {remoteKeyHint} was kept: another certificate uses it.";
        }
        else if (_remoteKeys != null && !string.IsNullOrEmpty(remoteKeyHint))
        {
            try
            {
                await _remoteKeys.DestroyKeyAsync(remoteKeyHint, ct);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Deleted {EntityType} {Id} but could not destroy its remote key {Hint}",
                    entityType, id, remoteKeyHint);
                await _audit.RecordAsync(identity, action, target,
                    $"Its remote key {remoteKeyHint} was not destroyed: {ex.Message}", ct: ct);
                return new DeleteResult(true, Warning: $"Deleted, but the remote key was not destroyed: {ex.Message}");
            }
            keyDetail = $"Its remote key {remoteKeyHint} was destroyed.";
        }

        await _audit.RecordAsync(identity, action, target, keyDetail, ct: ct);
        return new DeleteResult(true);
    }

    /// <summary>
    /// Why an end-entity certificate may not be deleted yet, or null: it is neither revoked nor expired, and once its
    /// row is gone nothing here could revoke it.
    /// </summary>
    public static string? IssuedDeletionRefusal(bool isRevoked, DateTime notAfter) =>
        isRevoked || notAfter <= DateTime.UtcNow ? null
            : "This certificate is still valid. Revoke it first: a deleted certificate can no longer be revoked, and it is trusted until it expires.";

    /// <summary>Whether Sigyll holds or reaches the CA's key, and so makes its CRLs.</summary>
    private static Task<bool> CanSignCrlsAsync(SigyllDbContext db, int caId, CancellationToken ct) =>
        db.CaCertificates.AnyAsync(c => c.Id == caId && (c.EncryptedPfxBytes != null || c.StoreProviderHint != null), ct);

    /// <summary>
    /// How many revocations only this CRL records. The next CRL takes its entries from the revoked certificates
    /// stored here and from the CA's latest CRL, so they would be lost with it. None for a CRL that is not the
    /// latest, or of a CA whose CRLs are not made here.
    /// </summary>
    private static async Task<int> RevocationsOnlyInAsync(SigyllDbContext db, Crl crl, CancellationToken ct)
    {
        if (!crl.SignatureValid || crl.Revocations.Count == 0 || !await CanSignCrlsAsync(db, crl.CaCertificateId, ct))
            return 0;
        var others = db.Crls.Where(c => c.CaCertificateId == crl.CaCertificateId && c.Id != crl.Id && c.SignatureValid);
        if (await others.AnyAsync(c => c.CrlNumber > crl.CrlNumber, ct))
            return 0;

        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        known.UnionWith(await db.IssuedCertificates.Where(c => c.IssuingCaCertificateId == crl.CaCertificateId && c.IsRevoked)
            .Select(c => c.SerialNumber).ToListAsync(ct));
        known.UnionWith(await db.CaCertificates.Where(c => c.ParentId == crl.CaCertificateId && c.IsRevoked)
            .Select(c => c.SerialNumber).ToListAsync(ct));
        known.UnionWith(await db.SupersededCaCertificates
            .Where(s => s.CaCertificate.ParentId == crl.CaCertificateId && s.CaCertificate.IsRevoked)
            .Select(s => s.SerialNumber).ToListAsync(ct));
        if (await others.OrderByDescending(c => c.CrlNumber).Select(c => (int?)c.Id).FirstOrDefaultAsync(ct) is { } nextLatest)
            known.UnionWith(await db.CertificateRevocations.Where(r => r.CrlId == nextLatest)
                .Select(r => r.RevokedCertSerialNumber).ToListAsync(ct));
        return crl.Revocations.Count(r => !known.Contains(r.RevokedCertSerialNumber));
    }

    /// <summary>
    /// Moves a certificate to another trust domain. Admin only, as a trust domain's own rules are: the certificate
    /// comes under the rules of where it goes (the profiles offered, the keys and chains allowed, its frameworks).
    /// <para>
    /// A CA takes everything under it along. A CA another CA here issued goes only to a trust domain that has its
    /// issuer: cut from it, its revocation would reach no CRL, and it would pass for a root.
    /// </para>
    /// </summary>
    public async Task<MoveResult> MoveAsync(
        int id, string entityType, int targetTrustDomainId, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        AuditTarget target;
        int fromTrustDomainId;
        var movedAlong = 0;

        switch (entityType)
        {
            case "CaCertificate":
                var ca = await db.CaCertificates.FindAsync([id], ct);
                if (ca == null) return new MoveResult(false, "Certificate not found.");
                if (ca.TrustDomainId == targetTrustDomainId)
                    return new MoveResult(false, "It is already in that trust domain.");

                var issuerThere = IsSelfIssued(ca.X509CertificatePem) ? null
                    : await FindIssuerInTrustDomainAsync(db, ca.X509CertificatePem, targetTrustDomainId, ct);
                if (ca.ParentId is { } parentId && issuerThere == null)
                {
                    var issuer = await db.CaCertificates.Where(c => c.Id == parentId).Select(c => c.Name).SingleAsync(ct);
                    return new MoveResult(false,
                        $"'{ca.Name}' was issued by '{issuer}', and the target trust domain has no CA that issued it. " +
                        $"Move '{issuer}' instead: everything under a CA moves with it.");
                }

                target = AuditTarget.Of(ca) with { TrustDomainId = targetTrustDomainId };
                fromTrustDomainId = ca.TrustDomainId;
                ca.ParentId = issuerThere;
                var moving = await WithCasUnderAsync(db, ca, ct);
                foreach (var one in moving)
                    one.TrustDomainId = targetTrustDomainId;
                movedAlong = moving.Count - 1;

                // Fulfilled requests follow the certificate they produced: the CAs themselves and the certificates they issued
                var caIds = moving.Select(c => c.Id).ToList();
                var issuedIds = await db.IssuedCertificates
                    .Where(i => caIds.Contains(i.IssuingCaCertificateId)).Select(i => i.Id).ToListAsync(ct);
                await MoveFulfilledRequestsAsync(db, r =>
                    (r.FulfilledEntityType == "CaCertificate" && caIds.Contains(r.FulfilledCertificateId!.Value)) ||
                    (r.FulfilledEntityType == "IssuedCertificate" && issuedIds.Contains(r.FulfilledCertificateId!.Value)),
                    targetTrustDomainId, ct);
                break;
            case "IssuedCertificate":
                var issued = await db.IssuedCertificates
                    .Include(i => i.IssuingCaCertificate)
                    .FirstOrDefaultAsync(i => i.Id == id, ct);
                if (issued == null) return new MoveResult(false, "Certificate not found.");

                var newIssuingCaId = await FindIssuerInTrustDomainAsync(db, issued.X509CertificatePem, targetTrustDomainId, ct);

                // Under a CA that did not issue it, its revocation would go on that CA's CRL, where nobody looks for it.
                if (newIssuingCaId == null)
                    return new MoveResult(false, "The target trust domain has no CA that issued this certificate. Move its issuing CA instead.");

                target = AuditTarget.Of(issued, targetTrustDomainId);
                fromTrustDomainId = issued.IssuingCaCertificate.TrustDomainId;
                issued.IssuingCaCertificateId = newIssuingCaId.Value;
                await MoveFulfilledRequestsAsync(db, r =>
                    r.FulfilledEntityType == "IssuedCertificate" && r.FulfilledCertificateId == id,
                    targetTrustDomainId, ct);
                break;
            default:
                return new MoveResult(false, "Invalid entity type.");
        }

        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.CertificateMoved, target,
            $"Moved from trust domain {fromTrustDomainId} to {targetTrustDomainId}"
                + (movedAlong > 0 ? $", with the {movedAlong} CA(s) under it." : "."), ct: ct);
        return new MoveResult(true);
    }

    /// <summary>The CA and every CA under it that is in the same trust domain.</summary>
    private static async Task<List<CaCertificate>> WithCasUnderAsync(SigyllDbContext db, CaCertificate top, CancellationToken ct)
    {
        var childrenOf = (await db.CaCertificates.Where(c => c.TrustDomainId == top.TrustDomainId && c.Id != top.Id).ToListAsync(ct))
            .ToLookup(c => c.ParentId);
        var found = new List<CaCertificate> { top };
        for (var i = 0; i < found.Count; i++)
            found.AddRange(childrenOf[found[i].Id]);
        return found;
    }

    private static bool IsSelfIssued(string certPem)
    {
        using var cert = X509Certificate2.CreateFromPem(certPem);
        return cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData);
    }

    private static async Task MoveFulfilledRequestsAsync(SigyllDbContext db,
        Expression<Func<ExternalCertificateRequest, bool>> fulfilled,
        int targetTrustDomainId, CancellationToken ct)
    {
        var requests = await db.ExternalCertificateRequests
            .Where(r => r.Status == ExternalRequestStatus.Fulfilled)
            .Where(fulfilled)
            .ToListAsync(ct);
        foreach (var r in requests)
            r.TrustDomainId = targetTrustDomainId;
    }

    public async Task<RevokeResult> RevokeAsync(
        int id, string entityType, int reasonCode, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var now = DateTime.UtcNow;
        int? issuingCaId = null;
        AuditTarget target;

        if (entityType == "CaCertificate")
        {
            var ca = await db.CaCertificates.FindAsync([id], ct);
            if (ca == null) return new RevokeResult(false, Error: "Certificate not found.");
            ca.IsRevoked = true;
            ca.RevokedAt = now;
            ca.RevocationReason = reasonCode;
            issuingCaId = ca.ParentId;
            await db.SaveChangesAsync(ct);
            target = AuditTarget.Of(ca);
        }
        else
        {
            var issued = await db.IssuedCertificates.FindAsync([id], ct);
            if (issued == null) return new RevokeResult(false, Error: "Certificate not found.");
            issued.IsRevoked = true;
            issued.RevokedAt = now;
            issued.RevocationReason = reasonCode;
            issuingCaId = issued.IssuingCaCertificateId;
            await db.SaveChangesAsync(ct);
            target = AuditTarget.Of(issued, await db.CaCertificates
                .Where(c => c.Id == issued.IssuingCaCertificateId).Select(c => (int?)c.TrustDomainId).FirstOrDefaultAsync(ct));
        }

        await _audit.RecordAsync(identity, AuditActions.CertificateRevoked, target,
            $"Reason: {(X509RevocationReason)reasonCode} ({reasonCode}).", ct: ct);

        if (issuingCaId.HasValue)
        {
            var crlResult = await _crlGenService.GenerateCrlAsync(issuingCaId.Value);
            if (crlResult.IsSuccess)
                return new RevokeResult(true, CrlNumber: (int)crlResult.CrlNumber, RevokedCount: crlResult.RevokedCount);
            else
                return new RevokeResult(true, Error: $"CRL regeneration failed: {crlResult.Error}");
        }

        return new RevokeResult(true);
    }

    /// <summary>
    /// Revokes, with reason <c>privilegeWithdrawn</c>, each listed certificate that was issued for the portal's
    /// organization <paramref name="organizationId"/> and whose URI SANs carry <paramref name="exchangePurpose"/>
    /// (read by <see cref="ExchangePurposeSan"/>), records each revocation and one summary event in the audit trail,
    /// then generates and publishes a new CRL for every issuing CA involved. Certificates that are unknown, already
    /// revoked, issued for another organization or carry no such SAN are left alone and reported as skipped.
    /// A certificate whose record names no organization (from before <see cref="IssuedCertificate.RaOrganizationId"/>
    /// was kept) is revoked on the portal's word, and counted on its own in the result and the audit trail: leaving it
    /// would keep a withdrawn purpose in use.
    /// An exchange purpose is read from a name only where the certificate's trust domain (the one its issuing CA
    /// is in) adopted the TEFCA framework, with that trust domain's settings; a certificate anywhere else carries
    /// none as far as this goes, and is skipped. Where the settings cannot be read, the reason given says so.
    /// </summary>
    public async Task<RevocationApiResult> RevokeByExchangePurposeAsync(
        IReadOnlyCollection<string> serialNumbers, string exchangePurpose, string? organizationId, string subscriberRef,
        string requestedBy, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate, Permission.RevokeFromRa);

        var code = ExchangePurposeSan.Normalize(exchangePurpose);
        if (code is null)
            return RevocationApiResult.Failure($"'{exchangePurpose}' is not an exchange purpose code.");
        if (RaOrganization.Of(organizationId) is not { } organization)
            return RevocationApiResult.Failure("The request does not say which organization the exchange purpose was withdrawn from (organizationId).");

        var result = new RevocationApiResult { Success = true };
        var wanted = serialNumbers
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim().ToUpperInvariant())
            .Distinct()
            .ToList();
        if (wanted.Count == 0) return result;

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var candidates = await db.IssuedCertificates
            .Include(c => c.IssuingCaCertificate)
            .Where(c => wanted.Contains(c.SerialNumber.ToUpper()))
            .ToListAsync(ct);

        await MarkPortalIssuedAsync(db, candidates, ct);

        // Each certificate is read by the TEFCA settings of its own trust domain.
        var frameworksOf = new Dictionary<int, AdoptedFrameworks>();
        foreach (var trustDomainId in candidates.Select(c => c.IssuingCaCertificate.TrustDomainId).Distinct())
            frameworksOf[trustDomainId] = await AdoptedFrameworks.LoadAsync(db, trustDomainId, ct);

        var now = DateTime.UtcNow;
        var revoked = new List<IssuedCertificate>();
        foreach (var serial in wanted)
        {
            var issued = candidates.FirstOrDefault(c => string.Equals(c.SerialNumber, serial, StringComparison.OrdinalIgnoreCase));
            if (issued is null) { result.Skipped[serial] = "No certificate with this serial number."; continue; }
            if (!issued.IssuedThroughRa) { result.Skipped[serial] = "It was not issued through the portal; an operator can revoke it."; continue; }
            if (issued.RaOrganizationId is { } issuedFor && !string.Equals(issuedFor, organization, StringComparison.Ordinal))
            {
                result.Skipped[serial] = "It was issued for another organization.";
                continue;
            }
            if (issued.IsRevoked) { result.Skipped[serial] = "Already revoked."; continue; }
            var frameworks = frameworksOf[issued.IssuingCaCertificate.TrustDomainId];
            if (frameworks.SettingsOf<TefcaFrameworkSettings>(TefcaFramework.FrameworkId) is not { } tefca)
            {
                result.Skipped[serial] = frameworks.ProblemWith(TefcaFramework.FrameworkId) is { } unreadable
                    ? $"Its names could not be read for an exchange purpose, so it is not revoked. {unreadable} " +
                      "An Admin can put it right under Frameworks in the trust domain's editor."
                    : "Its trust domain has not adopted the TEFCA framework, so its names carry no exchange purpose.";
                continue;
            }

            ExchangePurposeScan scan;
            try
            {
                using var cert = X509Certificate2.CreateFromPem(issued.X509CertificatePem);
                scan = ExchangePurposeSan.Scan(cert, tefca.ExchangePurposeQueryParameter);
            }
            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException)
            {
                result.Skipped[serial] = "The stored certificate could not be read.";
                continue;
            }

            if (!scan.Codes.Contains(code))
            {
                result.Skipped[serial] = scan.AmbiguousSans.Count > 0
                    ? $"No SAN unambiguously carries {code}; ambiguous: {string.Join(", ", scan.AmbiguousSans)}."
                    : $"No SAN carries {code}.";
                continue;
            }

            issued.IsRevoked = true;
            issued.RevokedAt = now;
            issued.RevocationReason = (int)X509RevocationReason.PrivilegeWithdrawn;
            revoked.Add(issued);
        }

        await db.SaveChangesAsync(ct);
        // They are revoked: the record of it and the CRLs are made also when whoever asked has stopped waiting.
        ct = CancellationToken.None;

        var detail = $"Exchange purpose {code} withdrawn for {subscriberRef} [{organization}]; ordered by {requestedBy}.";
        foreach (var issued in revoked)
        {
            result.Revoked.Add(issued.SerialNumber);
            if (issued.RaOrganizationId is null)
                result.RevokedWithoutOrganization.Add(issued.SerialNumber);
            await _audit.RecordAsync(identity, AuditActions.CertificateRevoked, AuditTarget.Of(issued),
                $"Reason: {X509RevocationReason.PrivilegeWithdrawn} ({(int)X509RevocationReason.PrivilegeWithdrawn}). {detail}", ct: ct);
        }

        await _audit.RecordAsync(identity, AuditActions.CertificatesRevokedByExchangePurpose, null,
            $"{detail} Revoked {revoked.Count}: {string.Join(", ", result.Revoked)}." +
            (result.RevokedWithoutOrganization.Count is > 0 and var unsaid
                ? $" {unsaid} of them with no organization on record, so on the portal's word that they are its: {string.Join(", ", result.RevokedWithoutOrganization)}."
                : "") +
            (result.Skipped.Count > 0 ? $" Skipped {result.Skipped.Count}: {string.Join(", ", result.Skipped.Keys)}." : ""),
            ct: ct);

        foreach (var caId in revoked.Select(c => c.IssuingCaCertificateId).Distinct())
        {
            var crl = await _crlGenService.GenerateCrlAsync(caId, ct: ct);
            if (!crl.IsSuccess)
                result.CrlErrors.Add($"CRL for CA {caId} failed: {crl.Error}");
        }

        return result;
    }

    /// <summary>
    /// Revokes one end-entity certificate, found by serial number, that an API client of the portal was issued, and
    /// publishes a new CRL for its issuing CA. Never a CA certificate, and never one that was not issued to the client
    /// <paramref name="clientId"/> names. <paramref name="clientRef"/> and <paramref name="requestedBy"/> go to the audit trail.
    /// </summary>
    public async Task<ClientRevocationApiResult> RevokeForClientAsync(
        string serialNumber, int? reasonCode, string clientId, string clientRef, string requestedBy, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate, Permission.RevokeFromRa);

        var reason = reasonCode ?? (int)X509RevocationReason.Unspecified;
        if (!Enum.IsDefined((X509RevocationReason)reason)
            || (X509RevocationReason)reason is X509RevocationReason.RemoveFromCrl or X509RevocationReason.CertificateHold)
            return ClientRevocationApiResult.Failure($"'{reason}' is not a revocation reason that can be used here.");

        var serial = (serialNumber ?? "").Trim().ToUpperInvariant();
        if (serial.Length == 0)
            return ClientRevocationApiResult.Failure("A serial number is required.");
        if (string.IsNullOrWhiteSpace(clientId))
            return ClientRevocationApiResult.Failure("The revocation does not say which API client it is for (clientId).");

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var matches = await db.IssuedCertificates.Where(c => c.SerialNumber.ToUpper() == serial).ToListAsync(ct);
        if (matches.Count != 1)
            return ClientRevocationApiResult.Failure(matches.Count == 0
                ? "No certificate with this serial number."
                : "More than one certificate has this serial number.");

        var issued = matches[0];
        await MarkPortalIssuedAsync(db, matches, ct);
        if (!string.Equals(issued.ApiClientId, clientId.Trim(), StringComparison.Ordinal))
            return ClientRevocationApiResult.Failure("The certificate with this serial number was not issued to this API client.");
        if (issued.IsRevoked)
        {
            // Asked again, perhaps because the CRL failed the first time: relying parties only see the CRL.
            var again = new ClientRevocationApiResult { Success = true, AlreadyRevoked = true, RevokedAt = issued.RevokedAt };
            if (!await IsOnCurrentCrlAsync(db, issued.IssuingCaCertificateId, issued.SerialNumber, ct))
            {
                var missed = await _crlGenService.GenerateCrlAsync(issued.IssuingCaCertificateId, ct: ct);
                if (!missed.IsSuccess)
                    again.CrlError = $"CRL for CA {issued.IssuingCaCertificateId} failed: {missed.Error}";
            }
            return again;
        }

        issued.IsRevoked = true;
        issued.RevokedAt = DateTime.UtcNow;
        issued.RevocationReason = reason;
        await db.SaveChangesAsync(ct);
        // It is revoked: the record of it and the CRL are made also when whoever asked has stopped waiting.
        ct = CancellationToken.None;

        await _audit.RecordAsync(identity, AuditActions.CertificateRevoked,
            AuditTarget.Of(issued, await db.CaCertificates
                .Where(c => c.Id == issued.IssuingCaCertificateId).Select(c => (int?)c.TrustDomainId).FirstOrDefaultAsync(ct)),
            $"Reason: {(X509RevocationReason)reason} ({reason}). Issued to API client {clientRef}; ordered by {requestedBy}.", ct: ct);

        var result = new ClientRevocationApiResult { Success = true, RevokedAt = issued.RevokedAt };
        var crl = await _crlGenService.GenerateCrlAsync(issued.IssuingCaCertificateId, ct: ct);
        if (!crl.IsSuccess)
            result.CrlError = $"CRL for CA {issued.IssuingCaCertificateId} failed: {crl.Error}";
        return result;
    }

    /// <summary>
    /// Marks those among the certificates that the portal asked for and that do not say so, from the audit trail, as
    /// V39__issued_through_portal.sql did for the ones issued before it ran. A Sigyll from before the marks can still
    /// issue after that: while an upgrade takes over from it, or when an upgrade is taken back for a while.
    /// </summary>
    private static async Task MarkPortalIssuedAsync(
        SigyllDbContext db, IEnumerable<IssuedCertificate> certificates, CancellationToken ct)
    {
        var unmarked = certificates.Where(c => !c.IssuedThroughRa).ToDictionary(c => c.Id);
        if (unmarked.Count == 0) return;

        var ids = unmarked.Keys.Select(id => (int?)id).ToList();
        var asked = await db.AuditEvents.AsNoTracking()
            .Where(e => e.EntityType == "IssuedCertificate" && ids.Contains(e.EntityId)
                && e.Action == AuditActions.CertificateIssued && e.Succeeded && e.ActorIsSystem && e.Actor == "ra-client")
            .Select(e => new { e.EntityId, e.Thumbprint, e.Detail })
            .ToListAsync(ct);
        foreach (var order in asked)
        {
            var certificate = unmarked[order.EntityId!.Value];
            if (certificate.Thumbprint != order.Thumbprint) continue;
            certificate.IssuedThroughRa = true;
            certificate.ApiClientId = ApiClientInAudit().Match(order.Detail ?? "") is { Success: true } client ? client.Groups[1].Value : null;
        }
    }

    [GeneratedRegex(@"\AIssued from a CSR by CA #[0-9]+ for API client ([^ ,]{1,64})")]
    private static partial Regex ApiClientInAudit();

    /// <summary>Whether the latest CRL of the certificate's issuing CA lists it.</summary>
    /// <summary>Whether the issuer's current CRL lists the serial number.</summary>
    private static async Task<bool> IsOnCurrentCrlAsync(SigyllDbContext db, int issuerCaId, string serialNumber, CancellationToken ct)
    {
        var currentCrlId = await db.Crls
            .Where(c => c.CaCertificateId == issuerCaId && !c.IsArchived && c.SignatureValid)
            .OrderByDescending(c => c.CrlNumber).Select(c => (int?)c.Id).FirstOrDefaultAsync(ct);
        return currentCrlId != null && await db.CertificateRevocations
            .AnyAsync(r => r.CrlId == currentCrlId && r.RevokedCertSerialNumber.ToUpper() == serialNumber.ToUpper(), ct);
    }

    public async Task<int?> FindCaBySkiAsync(int trustDomainId, string authorityKeyIdentifier, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await FindCaBySkiInternalAsync(db, trustDomainId, authorityKeyIdentifier, ct);
    }

    public async Task<int?> FindCaByDnAndSignatureAsync(int trustDomainId, X509Certificate2 cert, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await FindCaByDnAndSignatureInternalAsync(db, trustDomainId, cert, ct);
    }

    public static async Task<int?> FindCaBySkiInternalAsync(
        SigyllDbContext db, int trustDomainId, string authorityKeyIdentifier, CancellationToken ct = default)
    {
        var cas = await db.CaCertificates
            .Where(ca => ca.TrustDomainId == trustDomainId)
            .ToListAsync(ct);

        foreach (var ca in cas)
        {
            try
            {
                using var caCert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
                var skiExt = caCert.Extensions["2.5.29.14"];
                if (skiExt != null)
                {
                    var ski = new X509SubjectKeyIdentifierExtension(skiExt, skiExt.Critical);
                    if (ski.SubjectKeyIdentifier == authorityKeyIdentifier)
                        return ca.Id;
                }
            }
            catch { }
        }

        return null;
    }

    public static async Task<int?> FindCaByDnAndSignatureInternalAsync(
        SigyllDbContext db, int trustDomainId, X509Certificate2 cert, CancellationToken ct = default)
    {
        var cas = await db.CaCertificates
            .Where(ca => ca.TrustDomainId == trustDomainId)
            .ToListAsync(ct);

        var bcParser = new Org.BouncyCastle.X509.X509CertificateParser();
        var bcCert = bcParser.ReadCertificate(cert.RawData);

        foreach (var ca in cas)
        {
            try
            {
                using var caCert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
                var bcCa = bcParser.ReadCertificate(caCert.RawData);

                if (bcCa.SubjectDN.Equivalent(bcCert.IssuerDN))
                {
                    bcCert.Verify(bcCa.GetPublicKey());
                    return ca.Id;
                }
            }
            catch { }
        }

        return null;
    }

    /// <summary>The CA in a trust domain whose name and key issued the certificate, the newest if there are several.</summary>
    private static async Task<int?> FindIssuerInTrustDomainAsync(
        SigyllDbContext db, string certPem, int targetTrustDomainId, CancellationToken ct)
    {
        using var cert = X509Certificate2.CreateFromPem(certPem);
        var cas = await db.CaCertificates.AsNoTracking()
            .Where(ca => ca.TrustDomainId == targetTrustDomainId)
            .OrderBy(ca => ca.IsArchived).ThenByDescending(ca => ca.Id)
            .Select(ca => new { ca.Id, ca.X509CertificatePem })
            .ToListAsync(ct);
        foreach (var ca in cas)
        {
            using var caCert = X509Certificate2.CreateFromPem(ca.X509CertificatePem);
            if (CertificateIssuanceService.VerifyIssuedBy(cert, caCert) == null)
                return ca.Id;
        }
        return null;
    }

    private static CertificateChainNodeViewModel BuildTreeNode(
        CaCertificate ca,
        List<CaCertificate> allCas,
        Dictionary<string, ChainValidationResult> validationResults,
        IReadOnlyDictionary<int, string> profileNames,
        HashSet<int>? supersededCaIds = null,
        IReadOnlyList<PqcChainMember>? issuers = null)
    {
        // The CAs above this one, nearest first; for its children, this CA comes first.
        issuers ??= [];
        IReadOnlyList<PqcChainMember> childIssuers = [new PqcChainMember(ca.Name, ca.KeyAlgorithm, ca.KeySize), .. issuers];

        var caStatus = DeriveStatus(ca.Thumbprint, ca.NotAfter, ca.IsRevoked, validationResults);
        var isSuperseded = supersededCaIds?.Contains(ca.Id) == true;

        var node = new CertificateChainNodeViewModel
        {
            Id = ca.Id,
            Name = ca.Name,
            Subject = ca.Subject,
            Thumbprint = ca.Thumbprint,
            NotAfter = ca.NotAfter,
            CertificateRole = ca.ParentId == null ? "RootCA" : "IntermediateCA",
            EntityType = "CaCertificate",
            Status = caStatus,
            IsRevoked = ca.IsRevoked,
            LeftToExpire = !ca.AutoRenew,
            IsSuperseded = isSuperseded,
            ProfileName = ca.ProfileId is { } caProfileId ? profileNames.GetValueOrDefault(caProfileId) : null,
            KeyStorage = !string.IsNullOrEmpty(ca.StoreProviderHint)
                    ? ca.StoreProviderHint[..ca.StoreProviderHint.IndexOf(':')]
                : ca.EncryptedPfxBytes != null ? "local"
                : null,
            KeyIdentifier = !string.IsNullOrEmpty(ca.StoreProviderHint) && ca.StoreProviderHint.Contains(':')
                ? ca.StoreProviderHint[(ca.StoreProviderHint.IndexOf(':') + 1)..]
                : null,
            MixedPqcChainWarning = MixedPqcChainWarning(ca.KeyAlgorithm, ca.KeySize, issuers)
        };

        foreach (var child in ca.Children.OrderBy(c => c.Name))
        {
            node.Children.Add(BuildTreeNode(child, allCas, validationResults, profileNames, supersededCaIds, childIssuers));
        }

        foreach (var issued in ca.IssuedCertificates.OrderBy(i => i.Name))
        {
            var issuedStatus = DeriveStatus(issued.Thumbprint, issued.NotAfter, issued.IsRevoked, validationResults);
            if (isSuperseded && issuedStatus is CertificateStatus.Valid or CertificateStatus.Expiring)
                issuedStatus = CertificateStatus.Stale;

            node.Children.Add(new CertificateChainNodeViewModel
            {
                Id = issued.Id,
                Name = issued.Name,
                Subject = issued.Subject,
                Thumbprint = issued.Thumbprint,
                NotAfter = issued.NotAfter,
                CertificateRole = "EndEntity",
                EntityType = "IssuedCertificate",
                Status = issuedStatus,
                IsRevoked = issued.IsRevoked,
                LeftToExpire = !issued.AutoRenew,
                ProfileName = issued.ProfileId is { } profileId ? profileNames.GetValueOrDefault(profileId) : null,
                KeyStorage = !string.IsNullOrEmpty(issued.StoreProviderHint)
                        ? issued.StoreProviderHint[..issued.StoreProviderHint.IndexOf(':')]
                    : issued.EncryptedPfxBytes != null ? "local"
                    : null,
                KeyIdentifier = !string.IsNullOrEmpty(issued.StoreProviderHint) && issued.StoreProviderHint.Contains(':')
                    ? issued.StoreProviderHint[(issued.StoreProviderHint.IndexOf(':') + 1)..]
                    : null,
                MixedPqcChainWarning = MixedPqcChainWarning(issued.KeyAlgorithm, issued.KeySize, childIssuers)
            });
        }

        var seenLatestActiveCrl = false;
        foreach (var crl in ca.Crls.OrderByDescending(c => c.CrlNumber))
        {
            var crlStatus = DateTime.UtcNow > crl.NextUpdate
                ? CertificateStatus.Expired
                : DateTime.UtcNow > crl.NextUpdate.AddDays(-7)
                    ? CertificateStatus.Expiring
                    : CertificateStatus.Valid;

            var isLatest = false;
            if (!seenLatestActiveCrl && !crl.IsArchived)
            {
                isLatest = true;
                seenLatestActiveCrl = true;
            }

            node.Children.Add(new CertificateChainNodeViewModel
            {
                Id = crl.Id,
                Name = $"CRL #{crl.CrlNumber}" + (crl.FileName != null ? $" ({crl.FileName})" : ""),
                Subject = ca.Subject,
                NotAfter = crl.NextUpdate,
                CertificateRole = "CRL",
                EntityType = "Crl",
                Status = crlStatus,
                IsLatestCrl = isLatest
            });
        }

        var latestActiveCrl = ca.Crls.Where(c => !c.IsArchived).OrderByDescending(c => c.CrlNumber).FirstOrDefault();
        if (latestActiveCrl != null)
        {
            node.LatestCrlFreshness = DateTime.UtcNow > latestActiveCrl.NextUpdate
                ? CrlFreshness.Expired
                : DateTime.UtcNow > latestActiveCrl.NextUpdate.AddDays(-7)
                    ? CrlFreshness.ExpiringSoon
                    : CrlFreshness.Fresh;
        }

        return node;
    }

    private static string? MixedPqcChainWarning(string? keyAlgorithm, int keySize, IReadOnlyList<PqcChainMember> issuers) =>
        PqcChainRule.FindClassicalIssuer(keyAlgorithm, issuers, keySize) is { } classical
            ? PqcChainRule.DescribeExisting(keyAlgorithm, classical)
            : null;

    public static CertificateStatus DeriveStatus(
        string thumbprint, DateTime notAfter, bool isRevoked,
        Dictionary<string, ChainValidationResult> validationResults)
    {
        if (isRevoked) return CertificateStatus.Revoked;
        if (DateTime.UtcNow > notAfter) return CertificateStatus.Expired;

        if (validationResults.TryGetValue(thumbprint, out var result))
        {
            if (!result.IsValid)
            {
                var hasRevocation = result.ChainLinks
                    .Any(l => l.CrlStatus == CrlCheckStatus.Revoked);
                if (hasRevocation) return CertificateStatus.Revoked;

                return CertificateStatus.Untrusted;
            }
        }

        if (DateTime.UtcNow > notAfter.AddDays(-30)) return CertificateStatus.Expiring;
        return CertificateStatus.Valid;
    }

    public async Task<List<ImpactItem>> GetCaDeletionImpactAsync(int caId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates
            .Include(c => c.Children)
            .Include(c => c.IssuedCertificates)
            .Include(c => c.Crls).ThenInclude(c => c.Revocations)
            .FirstOrDefaultAsync(c => c.Id == caId, ct);

        var impacts = new List<ImpactItem>();
        if (ca == null) return impacts;

        if (ca.Children.Count > 0)
            impacts.Add(new ImpactItem(ca.Children.Count, "child CA(s)", ImpactSeverity.Critical));
        if (ca.IssuedCertificates.Count > 0)
            impacts.Add(new ImpactItem(ca.IssuedCertificates.Count, "issued certificate(s)", ImpactSeverity.Critical));
        var nonArchivedCrls = ca.Crls.Count(c => !c.IsArchived);
        if (nonArchivedCrls > 0)
            impacts.Add(new ImpactItem(nonArchivedCrls, "CRL(s)", ImpactSeverity.Warning));
        var revocations = ca.Crls.Sum(c => c.Revocations.Count);
        if (revocations > 0)
            impacts.Add(new ImpactItem(revocations, "revocation record(s)", ImpactSeverity.Info));

        return impacts;
    }

    public async Task<List<ImpactItem>> GetIssuedDeletionImpactAsync(int issuedId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var issued = await db.IssuedCertificates.FindAsync([issuedId], ct);
        var impacts = new List<ImpactItem>();
        if (issued == null) return impacts;

        if (issued.IsRevoked)
            impacts.Add(new ImpactItem(1, "revocation record will remain on CRL", ImpactSeverity.Info));

        return impacts;
    }

    public async Task<List<ImpactItem>> GetCaRevokeImpactAsync(int caId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var ca = await db.CaCertificates
            .Include(c => c.Children)
            .Include(c => c.IssuedCertificates)
            .FirstOrDefaultAsync(c => c.Id == caId, ct);

        var impacts = new List<ImpactItem>();
        if (ca == null) return impacts;

        var activeIssued = ca.IssuedCertificates.Count(i => !i.IsRevoked);
        if (activeIssued > 0)
            impacts.Add(new ImpactItem(activeIssued, "issued certificate(s) will become untrusted", ImpactSeverity.Critical));
        if (ca.Children.Count > 0)
            impacts.Add(new ImpactItem(ca.Children.Count, "child CA(s) will become untrusted", ImpactSeverity.Critical));

        return impacts;
    }
}
