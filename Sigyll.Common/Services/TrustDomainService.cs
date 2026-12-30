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
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

public class TrustDomainService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<TrustDomainService> _logger;

    public TrustDomainService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<TrustDomainService> logger,
        AuditTrail? audit = null)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
        _audit = audit ?? new AuditTrail(dbFactory, operatorContext);
    }

    private readonly AuditTrail _audit;

    public async Task<List<TrustDomainViewModel>> GetAllAsync(CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        return await db.TrustDomains
            .Select(ToViewModel)
            .OrderBy(c => c.Name)
            .ToListAsync(ct);
    }

    /// <summary>One trust domain with its settings and certificate counts, or null when there is none with that id.</summary>
    public async Task<TrustDomainViewModel?> GetAsync(int id, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        return await db.TrustDomains
            .Where(c => c.Id == id)
            .Select(ToViewModel)
            .FirstOrDefaultAsync(ct);
    }

    private static readonly Expression<Func<TrustDomain, TrustDomainViewModel>> ToViewModel = c => new TrustDomainViewModel
    {
        Id = c.Id,
        PublicId = c.PublicId,
        Name = c.Name,
        Description = c.Description,
        BaseUrls = c.BaseUrls.OrderBy(bu => bu.SortOrder)
            .Select(bu => new BaseUrlViewModel { Url = bu.Url, PublishingBasePath = bu.PublishingBasePath })
            .ToList(),
        CrlValidityDays = c.CrlValidityDays,
        Enabled = c.Enabled,
        CreatedAt = c.CreatedAt,
        RootCaCount = c.CaCertificates.Count(ca => ca.ParentId == null),
        TotalCertCount = c.CaCertificates.Count()
            + c.CaCertificates.SelectMany(ca => ca.IssuedCertificates).Count(),
        RequireHardwareKeys = c.RequireHardwareKeys,
        ApiSoftwareP12 = c.ApiSoftwareP12,
        ApiP12IncludesRoot = c.ApiP12IncludesRoot,
        UsesExchangePurposes = c.UsesExchangePurposes,
        OrderIssuingCaId = c.OrderIssuingCaId,
        OrderIssuers = c.CaCertificates
            .Where(ca => ca.Enabled && !ca.IsArchived && !ca.IsRevoked
                && (ca.EncryptedPfxBytes != null || ca.StoreProviderHint != null))
            .OrderByDescending(ca => ca.ParentId != null).ThenBy(ca => ca.Name)
            .Select(ca => new OrderIssuerChoice { Id = ca.Id, Name = ca.Name, IsIntermediate = ca.ParentId != null })
            .ToList(),
        PqcChainPolicy = c.PqcChainPolicy,
        NonHardwareCaKeyCount = c.CaCertificates.Count(ca =>
            (ca.EncryptedPfxBytes != null || ca.StoreProviderHint != null)
            && ca.CertSecurityLevel != CertSecurityLevel.Fips1403
            && ca.CertSecurityLevel != CertSecurityLevel.CloudHsm),
    };

    public async Task<TrustDomain> CreateAsync(
        string name,
        string? description,
        List<(string Url, string? PublishingBasePath)> baseUrls,
        int crlValidityDays = 7,
        CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        if (await TrustDomainNames.TakenAsync(db, name.Trim(), exceptId: 0, ct) is { } taken)
            throw new InvalidOperationException(taken);

        var trustDomain = new TrustDomain
        {
            Name = name.Trim(),
            Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim(),
            CrlValidityDays = crlValidityDays > 0 ? crlValidityDays : 7,
            Enabled = true
        };

        var sortOrder = 0;
        foreach (var (url, publishPath) in baseUrls)
        {
            if (!string.IsNullOrWhiteSpace(url))
            {
                trustDomain.BaseUrls.Add(new TrustDomainBaseUrl
                {
                    Url = url.Trim().TrimEnd('/'),
                    SortOrder = sortOrder++,
                    PublishingBasePath = string.IsNullOrWhiteSpace(publishPath) ? null : publishPath.Trim()
                });
            }
        }

        db.TrustDomains.Add(trustDomain);
        await db.SaveChangesAsync(ct);
        return trustDomain;
    }

    public async Task UpdateAsync(
        int id,
        string name,
        string? description,
        List<(string Url, string? PublishingBasePath)> baseUrls,
        int crlValidityDays = 7,
        CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains
            .Include(c => c.BaseUrls)
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (entity == null) return;

        // Renamed: everything that refers to it does so by its id, so nothing else has to change.
        var newName = name.Trim();
        var renamedFrom = string.Equals(entity.Name, newName, StringComparison.Ordinal) ? null : entity.Name;
        if (renamedFrom is not null)
        {
            if (await TrustDomainNames.TakenAsync(db, newName, id, ct) is { } taken)
                throw new InvalidOperationException(taken);
            db.AuditEvents.Add(new AuditEvent
            {
                Actor = identity.Name, ActorIsSystem = identity.IsSystem, Action = AuditActions.TrustDomainRenamed,
                Succeeded = true, EntityType = "TrustDomain", EntityId = id, EntityName = newName,
                Detail = $"Trust domain '{renamedFrom}' renamed '{newName}'. Its id {entity.PublicId} stays, so what refers to it still does.",
            });
        }

        entity.Name = newName;
        entity.Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
        entity.CrlValidityDays = crlValidityDays > 0 ? crlValidityDays : 7;

        entity.BaseUrls.Clear();
        var sortOrder = 0;
        foreach (var (url, publishPath) in baseUrls)
        {
            if (!string.IsNullOrWhiteSpace(url))
            {
                entity.BaseUrls.Add(new TrustDomainBaseUrl
                {
                    Url = url.Trim().TrimEnd('/'),
                    SortOrder = sortOrder++,
                    PublishingBasePath = string.IsNullOrWhiteSpace(publishPath) ? null : publishPath.Trim()
                });
            }
        }

        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Turns the "CA keys in an HSM" rule on or off for a trust domain. With it on, a new root or intermediate needs
    /// an HSM-held key, and CAs whose keys are held elsewhere can no longer issue or re-sign; CRLs are still signed
    /// so existing certificates keep a revocation status.
    /// </summary>
    public async Task SetRequireHardwareKeysAsync(int id, bool required, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        if (entity.RequireHardwareKeys == required) return;
        if (required && entity.PqcChainPolicy == PqcChainPolicy.Require)
            throw new InvalidOperationException(PqcChainRule.HardwareConflict);

        entity.RequireHardwareKeys = required;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.TrustDomainKeyPolicyChanged, AuditTarget.Of(entity),
            required ? "CA keys must now be held in an HSM." : "CA keys no longer need to be held in an HSM.", ct: ct);
    }

    /// <summary>
    /// Sets what happens when a post-quantum certificate would be issued under a classical CA in this trust domain
    /// (<see cref="PqcChainPolicy"/>). <see cref="PqcChainPolicy.Require"/> is refused while the trust domain requires
    /// CA keys in an HSM, because no HSM provider makes post-quantum keys yet.
    /// </summary>
    public async Task SetPqcChainPolicyAsync(int id, PqcChainPolicy policy, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        if (entity.PqcChainPolicy == policy) return;
        if (policy == PqcChainPolicy.Require && entity.RequireHardwareKeys)
            throw new InvalidOperationException(PqcChainRule.HardwareConflict);

        var previous = entity.PqcChainPolicy;
        entity.PqcChainPolicy = policy;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.TrustDomainPqcPolicyChanged, AuditTarget.Of(entity),
            $"Post-quantum chain policy changed from {previous} to {policy}.", ct: ct);
    }

    /// <summary>
    /// Sets whether the CA makes the key and returns a P12 when an API client of the portal asks for a certificate
    /// in this trust domain, and whether that P12 holds the root certificate.
    /// </summary>
    public async Task SetApiSoftwareP12Async(int id, bool allowed, bool includesRoot, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        if (entity.ApiSoftwareP12 == allowed && entity.ApiP12IncludesRoot == includesRoot) return;

        entity.ApiSoftwareP12 = allowed;
        entity.ApiP12IncludesRoot = includesRoot;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.TrustDomainKeyPolicyChanged, AuditTarget.Of(entity),
            allowed
                ? $"API clients may now be given a key made by Sigyll, as a P12 {(includesRoot ? "with" : "without")} the root certificate."
                : "API clients must now send a CSR; Sigyll no longer makes keys for them.", ct: ct);
    }

    /// <summary>
    /// Sets whether names in this trust domain's certificates may carry an exchange purpose. Off, issuance refuses
    /// such a name on every route.
    /// </summary>
    public async Task SetUsesExchangePurposesAsync(int id, bool used, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        if (entity.UsesExchangePurposes == used) return;

        entity.UsesExchangePurposes = used;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.TrustDomainExchangePurposesChanged, AuditTarget.Of(entity),
            used
                ? "Names in its certificates may now carry an exchange purpose the requester is authorized for."
                : "Names in its certificates may no longer carry an exchange purpose.", ct: ct);
    }

    /// <summary>
    /// Sets the CA that signs orders from the portal and its API in this trust domain, or with <c>null</c> leaves
    /// it to the only CA that can sign.
    /// </summary>
    public async Task SetOrderIssuingCaAsync(int id, int? caCertificateId, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        if (entity.OrderIssuingCaId == caCertificateId) return;

        string? name = null;
        if (caCertificateId is { } caId)
        {
            name = await OrderIssuer.Candidates(db, id).Where(c => c.Id == caId).Select(c => c.Name).FirstOrDefaultAsync(ct)
                ?? throw new ArgumentException("That CA is not in this trust domain or cannot sign.");
        }

        entity.OrderIssuingCaId = caCertificateId;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.TrustDomainOrderIssuerChanged, AuditTarget.Of(entity),
            name != null
                ? $"Orders from the portal and its API are now signed by '{name}'."
                : "No CA is chosen to sign orders from the portal and its API; the only CA that can sign does.", ct: ct);
    }

    /// <summary>
    /// Every certificate profile, each with whether this trust domain offers it, by certificate type and name.
    /// </summary>
    public async Task<List<OfferedProfileViewModel>> GetOfferedProfilesAsync(int id, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var offered = TrustDomainProfiles.OfferedIn(db, id);
        return await db.CertificateProfiles
            .OrderBy(p => p.CertificateType).ThenBy(p => p.Name)
            .Select(p => new OfferedProfileViewModel(p.Id, p.Name, p.Description, p.CertificateType, offered.Any(o => o.Id == p.Id)))
            .ToListAsync(ct);
    }

    /// <summary>
    /// Sets the certificate profiles a trust domain offers. From then on a certificate is issued in it only from
    /// one of them, by an operator or for the portal.
    /// </summary>
    public async Task SetOfferedProfilesAsync(int id, IEnumerable<int> profileIds, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        var (added, removed) = await TrustDomainProfiles.SetAsync(db, id, profileIds, ct);
        if (added.Count == 0 && removed.Count == 0) return;

        await db.SaveChangesAsync(ct);
        var changes = new List<string>();
        if (added.Count > 0) changes.Add($"Now offered: {string.Join(", ", added)}.");
        if (removed.Count > 0) changes.Add($"No longer offered: {string.Join(", ", removed)}.");
        await _audit.RecordAsync(identity, AuditActions.TrustDomainProfilesChanged, AuditTarget.Of(entity),
            "Certificate profiles changed. " + string.Join(" ", changes), ct: ct);
    }

    public async Task DeleteAsync(int id, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.TrustDomains.FindAsync([id], ct);
        if (entity != null)
        {
            var cas = await db.CaCertificates.CountAsync(c => c.TrustDomainId == id, ct);
            var issued = await db.IssuedCertificates.CountAsync(i => i.IssuingCaCertificate.TrustDomainId == id, ct);
            // Its certificates go with it, and with them the private keys Sigyll holds.
            if (cas + issued > 0)
                await _operator.DemandRecentVerificationAsync();
            db.TrustDomains.Remove(entity);
            await db.SaveChangesAsync(ct);
            await _audit.RecordAsync(identity, AuditActions.TrustDomainDeleted, AuditTarget.Of(entity),
                $"Held {cas} CA certificate(s) and {issued} issued certificate(s) when deleted.", ct: ct);
        }
    }

    public async Task<List<ImpactItem>> GetDeletionImpactAsync(int trustDomainId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var impacts = new List<ImpactItem>();

        var caCount = await db.CaCertificates.CountAsync(c => c.TrustDomainId == trustDomainId, ct);
        if (caCount > 0)
            impacts.Add(new ImpactItem(caCount, "CA certificate(s)", ImpactSeverity.Critical));

        var issuedCount = await db.IssuedCertificates
            .CountAsync(i => i.IssuingCaCertificate.TrustDomainId == trustDomainId, ct);
        if (issuedCount > 0)
            impacts.Add(new ImpactItem(issuedCount, "issued certificate(s)", ImpactSeverity.Critical));

        var crlCount = await db.Crls
            .CountAsync(c => c.CaCertificate.TrustDomainId == trustDomainId && !c.IsArchived, ct);
        if (crlCount > 0)
            impacts.Add(new ImpactItem(crlCount, "CRL(s)", ImpactSeverity.Warning));

        return impacts;
    }
}
