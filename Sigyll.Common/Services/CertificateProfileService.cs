#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sigyll.Common.Data;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services;

public class CertificateProfileService
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory;
    private readonly IOperatorContext _operator;
    private readonly ILogger<CertificateProfileService> _logger;

    public CertificateProfileService(
        IDbContextFactory<SigyllDbContext> dbFactory,
        IOperatorContext operatorContext,
        ILogger<CertificateProfileService> logger)
    {
        _dbFactory = dbFactory;
        _operator = operatorContext;
        _logger = logger;
    }

    public async Task<List<CertificateProfile>> GetAllAsync(CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.CertificateProfiles
            .Include(t => t.FormerNames)
            .OrderByDescending(t => t.IsPreset)
            .ThenBy(t => t.CertificateType)
            .ThenBy(t => t.Name)
            .ToListAsync(ct);
    }

    /// <summary>
    /// Writes a profile's certificate policies and allowed keys the one way they are stored, and says why the
    /// profile can't be stored; null when it can. Every profile goes through here, saved from the editor or
    /// brought by an import.
    /// </summary>
    internal static string? Settle(CertificateProfile entity)
    {
        var invalidPolicies = CertificatePolicyExtension.FindInvalid(entity.CertificatePolicyOids);
        if (invalidPolicies.Count > 0)
            return $"Certificate policies must be dotted-decimal OIDs such as 2.23.140.1.2.1; not valid:{string.Join(", ", invalidPolicies)}";
        entity.CertificatePolicyOids = CertificatePolicyExtension.Normalize(entity.CertificatePolicyOids);

        if (ProfileAuthority.Problem(entity) is { } signsOthers)
            return signsOthers;

        // Written one way, and without the default: the default is always allowed.
        var defaultKey = ProfileKeys.DefaultOf(entity);
        var listed = (entity.AllowedKeys ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (listed.FirstOrDefault(k => ProfileKeys.Parse(k) is null) is { } unknownKey)
            return $"'{unknownKey}' is not a key Sigyll knows.";
        entity.AllowedKeys = ProfileKeys.Join(listed, defaultKey);
        return entity.AllowedKeys != null && ProfileKeys.ListProblem(
                ProfileKeys.AllowedBy(entity), (System.Security.Cryptography.X509Certificates.X509KeyUsageFlags)entity.KeyUsageFlags,
                entity.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa) is { } keyProblem
            ? $"The profile's keys do not fit together. {keyProblem}"
            : null;
    }

    /// <exception cref="ArgumentException">A certificate policy entry is not a dotted-decimal OID.</exception>
    public async Task<CertificateProfile> SaveAsync(CertificateProfile entity, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Administer);

        if (Settle(entity) is { } problem)
            throw new ArgumentException(problem, nameof(entity));

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        if (entity.Id > 0)
        {
            var existing = await db.CertificateProfiles.FindAsync([entity.Id], ct);
            if (existing != null)
            {
                // The edit form does not carry these; a profile keeps them through an edit.
                entity.PublicId = existing.PublicId;
                entity.IsPreset = existing.IsPreset;
                entity.AllowAutoIssue = existing.AllowAutoIssue;
                entity.RequiresRaApproval = existing.RequiresRaApproval;
                entity.CreatedAt = existing.CreatedAt;
                db.Entry(existing).CurrentValues.SetValues(entity);
                await db.SaveChangesAsync(ct);
                return existing;
            }
        }

        db.CertificateProfiles.Add(entity);
        await db.SaveChangesAsync(ct);
        return entity;
    }

    public async Task UpdateSanListsAsync(int profileId, HashSet<int> sanListIds, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var profile = await db.CertificateProfiles
            .Include(t => t.SanLists)
            .FirstOrDefaultAsync(t => t.Id == profileId, ct);
        if (profile == null) return;

        profile.SanLists.Clear();
        if (sanListIds.Count > 0)
        {
            var sanLists = await db.SanLists
                .Where(s => sanListIds.Contains(s.Id))
                .ToListAsync(ct);
            foreach (var sl in sanLists)
                profile.SanLists.Add(sl);
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task<List<CertificateProfile>> GetAllWithSanListsAsync(CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.CertificateProfiles
            .Include(t => t.SanLists)
            .Include(t => t.FormerNames)
            .OrderByDescending(t => t.IsPreset)
            .ThenBy(t => t.CertificateType)
            .ThenBy(t => t.Name)
            .ToListAsync(ct);
    }

    public async Task DeleteAsync(int id, CancellationToken ct = default)
    {
        var identity = await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.CertificateProfiles.FindAsync([id], ct);
        if (entity == null)
            return;

        // A profile something was made from, or a recipe makes from, is moved to another profile, not deleted
        // from under it. A preset goes like any other, and is not made again at the next start.
        var uses = await UsesAsync(db, id, ct);
        if (uses.Recipes.Count > 0)
            throw new InvalidOperationException(
                $"Certificate profile '{entity.Name}' is used by {(uses.Recipes.Count == 1 ? "recipe" : "recipes")} " +
                $"{string.Join(", ", uses.Recipes)}. Move what uses it to another profile, or take it out of " +
                $"{(uses.Recipes.Count == 1 ? "that recipe" : "those recipes")} first.");
        if (uses.IssuedCertificates > 0)
            throw new InvalidOperationException(
                $"{uses.IssuedCertificates} issued {(uses.IssuedCertificates == 1 ? "certificate was" : "certificates were")} " +
                $"made from certificate profile '{entity.Name}'. Move them to another profile first.");

        // Said here, not left to the database: the trust domains stop offering it in the same save.
        db.TrustDomainCertificateProfiles.RemoveRange(
            await db.TrustDomainCertificateProfiles.Where(o => o.CertificateProfileId == id).ToListAsync(ct));
        db.CertificateProfiles.Remove(entity);
        var detail = $"Certificate Profile '{entity.Name}'{(entity.IsPreset ? " (a preset)" : "")} deleted."
            + (uses.TrustDomains.Count > 0 ? $" No longer offered in: {string.Join(", ", uses.TrustDomains)}." : "");
        db.AuditEvents.Add(new AuditEvent
        {
            Actor = identity.Name, ActorIsSystem = identity.IsSystem, Action = AuditActions.CertificateProfileDeleted,
            Succeeded = true, EntityType = "CertificateProfile", EntityId = id, EntityName = entity.Name,
            Detail = detail.Length > 4000 ? detail[..4000] : detail,
        });
        await db.SaveChangesAsync(ct);
    }

    /// <summary>What uses a profile: what stops it being deleted, and the trust domains that would stop offering it.</summary>
    public async Task<ProfileUses> GetUsesAsync(int profileId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await UsesAsync(db, profileId, ct);
    }

    private static async Task<ProfileUses> UsesAsync(SigyllDbContext db, int profileId, CancellationToken ct) =>
        new(await db.IssuedCertificates.CountAsync(i => i.ProfileId == profileId, ct)
                + await db.CaCertificates.CountAsync(c => c.ProfileId == profileId, ct),
            await RecipesUsingAsync(db, profileId, ct),
            await db.TrustDomainCertificateProfiles.Where(o => o.CertificateProfileId == profileId)
                .Select(o => o.TrustDomain.Name).OrderBy(n => n).ToListAsync(ct));

    private static Task<List<string>> RecipesUsingAsync(SigyllDbContext db, int profileId, CancellationToken ct) =>
        db.CertificateRecipeEntries.Where(e => e.CertificateProfileId == profileId)
            .Select(e => e.CertificateRecipe.Name).Distinct().OrderBy(n => n).ToListAsync(ct);

    public async Task<List<ImpactItem>> GetDeletionImpactAsync(int profileId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var impacts = new List<ImpactItem>();

        var issuedCount = await db.IssuedCertificates.CountAsync(i => i.ProfileId == profileId, ct)
            + await db.CaCertificates.CountAsync(c => c.ProfileId == profileId, ct);
        if (issuedCount > 0)
            impacts.Add(new ImpactItem(issuedCount,
                "issued certificate(s) were made from this profile; it can't be deleted until they are moved to another",
                ImpactSeverity.Critical));

        var recipes = await RecipesUsingAsync(db, profileId, ct);
        if (recipes.Count > 0)
            impacts.Add(new ImpactItem(recipes.Count,
                $"recipe(s) make a certificate from this profile ({string.Join(", ", recipes)}); it can't be deleted until they no longer do",
                ImpactSeverity.Critical));

        return impacts;
    }
}

/// <summary>What uses a certificate profile.</summary>
/// <param name="IssuedCertificates">Certificates made from it, CA certificates among them.</param>
/// <param name="Recipes">Recipes with an entry made from it, by name.</param>
/// <param name="TrustDomains">Trust domains that offer it, by name. Every trust domain offers a new profile, so this alone does not keep one.</param>
public sealed record ProfileUses(int IssuedCertificates, IReadOnlyList<string> Recipes, IReadOnlyList<string> TrustDomains)
{
    /// <summary>True when it can't be deleted: something was made from it, or a recipe makes from it.</summary>
    public bool InUse => IssuedCertificates > 0 || Recipes.Count > 0;
}
