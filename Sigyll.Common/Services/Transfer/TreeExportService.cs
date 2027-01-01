#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Signing;

namespace Sigyll.Common.Services.Transfer;

/// <summary>What to export: a whole trust domain, or one of its CAs with everything under it.</summary>
public sealed record TreeExportScope(int TrustDomainId, int? CaCertificateId = null);

/// <summary>What an export would hold, shown to the operator before they start it.</summary>
/// <param name="CaName">The exported CA, for a CA export.</param>
/// <param name="IssuerCount">CAs above the exported CA, included as certificates only.</param>
/// <param name="KeyCount">Certificates whose key Sigyll holds and could include.</param>
/// <param name="KeysHeldElsewhere">Certificates whose key is in Vault Transit, KMS or an HSM, which can't be exported.</param>
public sealed record TreeExportPlan(
    string TrustDomainName,
    string? CaName,
    int CaCount,
    int IssuerCount,
    int CertificateCount,
    int CrlCount,
    int KeyCount,
    IReadOnlyList<string> KeysHeldElsewhere);

public sealed record TreeExportFile(byte[] Bytes, string FileName, TreeExportPlan Plan, bool IncludesKeys);

/// <summary>
/// Exports a trust domain, or one CA and what is under it, as a zip another Sigyll instance can import
/// (<see cref="TreeArchive"/>): certificates, the current CRLs with their numbers, revocations, the profiles the
/// certificates were issued from and the trust domain's settings. Private keys are included only when asked for.
/// </summary>
public class TreeExportService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<TreeExportService> _logger;
    private readonly AuditTrail _audit;

    public TreeExportService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<TreeExportService> logger,
        AuditTrail? audit = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    }

    /// <summary>Counts what an export of <paramref name="scope"/> would hold.</summary>
    /// <exception cref="InvalidOperationException">The trust domain or CA doesn't exist.</exception>
    public async Task<TreeExportPlan> PlanAsync(TreeExportScope scope, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Operate);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return (await LoadAsync(db, scope, ct)).Plan;
    }

    /// <summary>
    /// Builds the export. With <paramref name="includeKeys"/>, every key Sigyll holds for the exported
    /// certificates is included, encrypted with <paramref name="password"/>; that needs the right to export keys
    /// and a recent confirmation that the operator is who they say.
    /// </summary>
    /// <exception cref="ArgumentException">Keys were asked for without a password.</exception>
    /// <exception cref="InvalidOperationException">The trust domain or CA doesn't exist.</exception>
    public async Task<TreeExportFile> ExportAsync(
        TreeExportScope scope, bool includeKeys, string? password, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Operate);
        if (includeKeys)
        {
            await _operator.DemandAsync(Permission.ExportKeys);
            await _operator.DemandRecentVerificationAsync();
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Type a password for the keys in the file.", nameof(password));
        }

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var tree = await LoadAsync(db, scope, ct);

        var manifest = new TreeManifest
        {
            ExportedAt = DateTime.UtcNow,
            Scope = tree.ExportedCa == null ? TreeArchive.TrustDomainScope : TreeArchive.CaScope,
            ExportedCaThumbprint = tree.ExportedCa?.Thumbprint,
            TrustDomain = new ManifestTrustDomain
            {
                Name = tree.TrustDomain.Name,
                Description = tree.TrustDomain.Description,
                CrlValidityDays = tree.TrustDomain.CrlValidityDays,
                Enabled = tree.TrustDomain.Enabled,
                RequireHardwareKeys = tree.TrustDomain.RequireHardwareKeys,
                PqcChainPolicy = tree.TrustDomain.PqcChainPolicy,
                ApiSoftwareP12 = tree.TrustDomain.ApiSoftwareP12,
                ApiP12IncludesRoot = tree.TrustDomain.ApiP12IncludesRoot,
                Frameworks = (await db.TrustDomainFrameworks.AsNoTracking()
                        .Where(f => f.TrustDomainId == tree.TrustDomain.Id)
                        .OrderBy(f => f.AdoptedAt).ThenBy(f => f.Id)
                        .Select(f => new { f.FrameworkId, f.Settings }).ToListAsync(ct))
                    .Select(f => new ManifestFramework { Id = f.FrameworkId, Settings = TreeArchive.SettingsElement(f.Settings) })
                    .ToList(),
                CertificateProfiles = await TrustDomainProfiles.OfferedIn(db, tree.TrustDomain.Id)
                    .OrderBy(p => p.Name).Select(p => p.Name).ToListAsync(ct),
                BaseUrls = tree.TrustDomain.BaseUrls.OrderBy(u => u.SortOrder).Select(u => u.Url).ToList()
            }
        };

        byte[]? key = null;
        if (includeKeys)
        {
            (key, manifest.KeyProtection) = TreeKeyEnvelope.Create(password!);
        }

        var files = new List<KeyValuePair<string, byte[]>>();
        var thumbprintById = tree.Issuers.Concat(tree.Cas).ToDictionary(c => c.Id, c => c.Thumbprint);
        var issuedThumbprintById = tree.Certificates.ToDictionary(c => c.Id, c => c.Thumbprint);
        var keysWritten = 0;
        var caIds = tree.Cas.Select(c => c.Id).ToList();
        var supersededByCa = (await db.SupersededCaCertificates.AsNoTracking()
                .Where(s => caIds.Contains(s.CaCertificateId)).OrderBy(s => s.SupersededAt).ToListAsync(ct))
            .ToLookup(s => s.CaCertificateId, s => s.X509CertificatePem);
        var addressesByCa = (await db.CaPublishedAddresses.AsNoTracking()
                .Where(a => caIds.Contains(a.CaCertificateId))
                .OrderBy(a => a.Kind).ThenBy(a => a.SortOrder).ThenBy(a => a.Id)
                .ToListAsync(ct))
            .ToLookup(a => a.CaCertificateId, a => new ManifestCaAddress { Kind = a.Kind, Url = a.Url, IsWritten = a.IsWritten });

        bool WriteKey(string thumbprint, byte[]? pfx, string? pfxPassword)
        {
            if (key == null || pfx == null) return false;
            files.Add(new(TreeArchive.KeyPath(thumbprint),
                TreeKeyEnvelope.SealKey(key, thumbprint, new TreeStoredKey(pfx, pfxPassword))));
            keysWritten++;
            return true;
        }

        foreach (var (ca, issuerOnly) in tree.Issuers.Select(c => (c, true)).Concat(tree.Cas.Select(c => (c, false))))
        {
            files.Add(new(TreeArchive.CertificatePath(ca.Thumbprint), Encoding.UTF8.GetBytes(ca.X509CertificatePem)));
            manifest.Cas.Add(new ManifestCa
            {
                Thumbprint = ca.Thumbprint,
                ParentThumbprint = ca.ParentId is int parentId ? thumbprintById.GetValueOrDefault(parentId) : null,
                RenewalOfThumbprint = !issuerOnly && ca.RenewalOfId is int renewedId ? thumbprintById.GetValueOrDefault(renewedId) : null,
                IssuerOnly = issuerOnly,
                ProfileName = issuerOnly ? null : ca.Profile?.Name,
                Name = ca.Name,
                Subject = ca.Subject,
                KeyAlgorithm = ca.KeyAlgorithm,
                KeySize = ca.KeySize,
                CrlDistributionPoint = ca.CrlDistributionPoint,
                AuthorityInfoAccessUri = ca.AuthorityInfoAccessUri,
                PublishedAddresses = issuerOnly || ca.AddressesSetAt == null ? null : addressesByCa[ca.Id].ToList(),
                SupersededCertificates = issuerOnly ? null : supersededByCa[ca.Id].ToList(),
                SignatureHash = CaSignatureHash.NameOf(ca),
                CertSecurityLevel = issuerOnly ? CertSecurityLevel.Software : ca.CertSecurityLevel,
                StoreProviderHint = issuerOnly ? null : ca.StoreProviderHint,
                HasKey = !issuerOnly && WriteKey(ca.Thumbprint, ca.EncryptedPfxBytes, ca.PfxPassword),
                IsRevoked = ca.IsRevoked,
                RevokedAt = ca.RevokedAt,
                RevocationReason = ca.RevocationReason,
                Version = ca.Version,
                Enabled = ca.Enabled,
                AutoRenew = ca.AutoRenew,
                IsArchived = ca.IsArchived,
                ArchivedAt = ca.ArchivedAt,
                CreatedAt = ca.CreatedAt
            });
        }

        foreach (var issued in tree.Certificates)
        {
            files.Add(new(TreeArchive.CertificatePath(issued.Thumbprint), Encoding.UTF8.GetBytes(issued.X509CertificatePem)));
            manifest.Certificates.Add(new ManifestCertificate
            {
                Thumbprint = issued.Thumbprint,
                IssuerThumbprint = thumbprintById[issued.IssuingCaCertificateId],
                RenewalOfThumbprint = issued.RenewalOfId is int renewedId ? issuedThumbprintById.GetValueOrDefault(renewedId) : null,
                ProfileName = issued.Profile?.Name,
                Name = issued.Name,
                Subject = issued.Subject,
                SubjectAltNames = issued.SubjectAltNames,
                KeyAlgorithm = issued.KeyAlgorithm,
                KeySize = issued.KeySize,
                CertSecurityLevel = issued.CertSecurityLevel,
                StoreProviderHint = issued.StoreProviderHint,
                HasKey = WriteKey(issued.Thumbprint, issued.EncryptedPfxBytes, issued.PfxPassword),
                IsRevoked = issued.IsRevoked,
                RevokedAt = issued.RevokedAt,
                RevocationReason = issued.RevocationReason,
                Version = issued.Version,
                Enabled = issued.Enabled,
                AutoRenew = issued.AutoRenew,
                IsArchived = issued.IsArchived,
                ArchivedAt = issued.ArchivedAt,
                CreatedAt = issued.CreatedAt
            });
        }

        manifest.Profiles = tree.Certificates.Select(c => c.Profile).Concat(tree.Cas.Select(c => c.Profile))
            .Where(p => p != null).Select(p => p!).DistinctBy(p => p.Id).OrderBy(p => p.Name).ToList();

        foreach (var crl in tree.Crls)
        {
            var caThumbprint = thumbprintById[crl.CaCertificateId];
            files.Add(new(TreeArchive.CrlPath(caThumbprint, crl.CrlNumber), crl.RawBytes));
            manifest.Crls.Add(new ManifestCrl
            {
                CaThumbprint = caThumbprint,
                CrlNumber = crl.CrlNumber,
                ThisUpdate = crl.ThisUpdate,
                NextUpdate = crl.NextUpdate,
                SignatureAlgorithm = crl.SignatureAlgorithm,
                FileName = crl.FileName,
                SignatureValid = crl.SignatureValid,
                ImportedAt = crl.ImportedAt,
                Revocations = crl.Revocations.Select(r => new ManifestRevocation
                {
                    SerialNumber = r.RevokedCertSerialNumber,
                    Thumbprint = r.RevokedCertThumbprint,
                    RevocationDate = r.RevocationDate,
                    RevocationReason = r.RevocationReason
                }).ToList()
            });
        }

        var bytes = TreeArchive.Write(manifest, files);
        var exportedName = tree.ExportedCa?.Name ?? tree.TrustDomain.Name;
        var fileName = $"{FileSlug(exportedName)}-sigyll-export-{manifest.ExportedAt:yyyyMMdd-HHmm}.zip";

        var target = tree.ExportedCa != null ? AuditTarget.Of(tree.ExportedCa) : AuditTarget.Of(tree.TrustDomain);
        var summary = $"{tree.Cas.Count} CAs, {tree.Certificates.Count} certificates, {tree.Crls.Count} CRLs";
        await _audit.RecordAsync(identity, AuditActions.TreeExported, target,
            $"Exported {summary} as {fileName}{(includeKeys ? $", with {keysWritten} private keys" : ", without private keys")}.", ct: ct);
        if (keysWritten > 0)
            await _audit.RecordAsync(identity, AuditActions.KeyExported, target,
                $"{keysWritten} private keys in {fileName}, encrypted with a password the operator typed.", ct: ct);

        _logger.LogInformation("Exported {Scope} '{Name}': {Summary}, {Keys} keys",
            manifest.Scope, exportedName, summary, keysWritten);
        return new TreeExportFile(bytes, fileName, tree.Plan, includeKeys);
    }

    private sealed record LoadedTree(
        TrustDomain TrustDomain,
        CaCertificate? ExportedCa,
        List<CaCertificate> Issuers,
        List<CaCertificate> Cas,
        List<IssuedCertificate> Certificates,
        List<Crl> Crls,
        TreeExportPlan Plan);

    private static async Task<LoadedTree> LoadAsync(SigyllDbContext db, TreeExportScope scope, CancellationToken ct)
    {
        var trustDomain = await db.TrustDomains.AsNoTracking().Include(t => t.BaseUrls)
            .FirstOrDefaultAsync(t => t.Id == scope.TrustDomainId, ct)
            ?? throw new InvalidOperationException("The trust domain was not found.");

        var all = await db.CaCertificates.AsNoTracking().Include(c => c.Profile)
            .Where(c => c.TrustDomainId == trustDomain.Id).OrderBy(c => c.Id).ToListAsync(ct);
        var byId = all.ToDictionary(c => c.Id);

        CaCertificate? exportedCa = null;
        var issuers = new List<CaCertificate>();
        var cas = all;
        if (scope.CaCertificateId is int caId)
        {
            exportedCa = byId.GetValueOrDefault(caId)
                ?? throw new InvalidOperationException("The CA was not found in this trust domain.");

            var inSubtree = new HashSet<int> { caId };
            bool grew;
            do
            {
                grew = false;
                foreach (var ca in all)
                {
                    if (ca.ParentId is int parent && inSubtree.Contains(parent) && inSubtree.Add(ca.Id))
                        grew = true;
                }
            } while (grew);
            cas = all.Where(c => inSubtree.Contains(c.Id)).ToList();

            // The chain above the exported CA, root first, so it can be rebuilt before the CA that hangs from it.
            var seen = new HashSet<int>(inSubtree);
            for (var next = exportedCa.ParentId; next is int id && seen.Add(id) && byId.TryGetValue(id, out var issuer); next = issuer.ParentId)
                issuers.Insert(0, issuer);
        }

        var caIds = cas.Select(c => c.Id).ToList();
        var certificates = await db.IssuedCertificates.AsNoTracking().Include(c => c.Profile)
            .Where(c => caIds.Contains(c.IssuingCaCertificateId)).OrderBy(c => c.Id).ToListAsync(ct);
        // The CRL in force for each CA: it carries the number the next one must exceed. Earlier ones are history.
        var crls = await db.Crls.AsNoTracking().Include(c => c.Revocations)
            .Where(c => caIds.Contains(c.CaCertificateId) && !c.IsArchived).OrderBy(c => c.Id).ToListAsync(ct);

        var keyCount = cas.Count(c => c.EncryptedPfxBytes != null) + certificates.Count(c => c.EncryptedPfxBytes != null);
        var heldElsewhere = cas.Where(c => c.EncryptedPfxBytes == null && !string.IsNullOrEmpty(c.StoreProviderHint)).Select(c => c.Name)
            .Concat(certificates.Where(c => c.EncryptedPfxBytes == null && !string.IsNullOrEmpty(c.StoreProviderHint)).Select(c => c.Name))
            .ToList();

        var plan = new TreeExportPlan(trustDomain.Name, exportedCa?.Name, cas.Count, issuers.Count,
            certificates.Count, crls.Count, keyCount, heldElsewhere);
        return new LoadedTree(trustDomain, exportedCa, issuers, cas, certificates, crls, plan);
    }

    private static string FileSlug(string name)
    {
        var slug = new string(name.Trim().ToLowerInvariant()
            .Select(ch => char.IsAsciiLetterOrDigit(ch) ? ch : '-').ToArray()).Trim('-');
        while (slug.Contains("--", StringComparison.Ordinal)) slug = slug.Replace("--", "-", StringComparison.Ordinal);
        return slug.Length == 0 ? "sigyll" : slug;
    }
}
