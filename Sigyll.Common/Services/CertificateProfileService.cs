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

    /// <exception cref="ArgumentException">A certificate policy entry is not a dotted-decimal OID.</exception>
    public async Task<CertificateProfile> SaveAsync(CertificateProfile entity, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.Administer);

        var invalidPolicies = CertificatePolicyExtension.FindInvalid(entity.CertificatePolicyOids);
        if (invalidPolicies.Count > 0)
            throw new ArgumentException(
                $"Certificate policies must be dotted-decimal OIDs such as 2.23.140.1.2.1; not valid:{string.Join(", ", invalidPolicies)}",
                nameof(entity));
        entity.CertificatePolicyOids = CertificatePolicyExtension.Normalize(entity.CertificatePolicyOids);

        // Written one way, and without the default: the default is always allowed.
        var defaultKey = ProfileKeys.DefaultOf(entity);
        var listed = (entity.AllowedKeys ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (listed.FirstOrDefault(k => ProfileKeys.Parse(k) is null) is { } unknownKey)
            throw new ArgumentException($"'{unknownKey}' is not a key Sigyll knows.", nameof(entity));
        entity.AllowedKeys = ProfileKeys.Join(listed, defaultKey);
        if (entity.AllowedKeys != null && ProfileKeys.ListProblem(
                ProfileKeys.AllowedBy(entity), (System.Security.Cryptography.X509Certificates.X509KeyUsageFlags)entity.KeyUsageFlags,
                entity.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa) is { } keyProblem)
            throw new ArgumentException($"The profile's keys do not fit together. {keyProblem}", nameof(entity));

        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        // A name a merged profile had still leads to the profile it was merged into.
        if (await CertificateProfileNames.TakenAsync(db, entity.Name, ct) is { } nameTaken)
            throw new ArgumentException(nameTaken, nameof(entity));

        if (entity.Id > 0)
        {
            var existing = await db.CertificateProfiles.FindAsync([entity.Id], ct);
            if (existing != null)
            {
                // The edit form does not carry these; a profile keeps them through an edit.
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
        await _operator.DemandAsync(Permission.Administer);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var entity = await db.CertificateProfiles.FindAsync([id], ct);
        if (entity != null && !entity.IsPreset)
        {
            // A recipe names the profile each of its certificates is issued from; it is not left without one.
            var recipes = await RecipesUsingAsync(db, id, ct);
            if (recipes.Count > 0)
                throw new InvalidOperationException(
                    $"Certificate profile '{entity.Name}' is used by {(recipes.Count == 1 ? "recipe" : "recipes")} " +
                    $"{string.Join(", ", recipes)}. Take it out of {(recipes.Count == 1 ? "that recipe" : "those recipes")} first.");
            db.CertificateProfiles.Remove(entity);
            await db.SaveChangesAsync(ct);
        }
    }

    private static Task<List<string>> RecipesUsingAsync(SigyllDbContext db, int profileId, CancellationToken ct) =>
        db.CertificateRecipeEntries.Where(e => e.CertificateProfileId == profileId)
            .Select(e => e.CertificateRecipe.Name).Distinct().OrderBy(n => n).ToListAsync(ct);

    public async Task<List<ImpactItem>> GetDeletionImpactAsync(int profileId, CancellationToken ct = default)
    {
        await _operator.DemandAsync(Permission.View);

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var impacts = new List<ImpactItem>();

        var issuedCount = await db.IssuedCertificates.CountAsync(i => i.ProfileId == profileId, ct);
        if (issuedCount > 0)
            impacts.Add(new ImpactItem(issuedCount, "issued certificate(s) reference this profile", ImpactSeverity.Info));

        var recipes = await RecipesUsingAsync(db, profileId, ct);
        if (recipes.Count > 0)
            impacts.Add(new ImpactItem(recipes.Count,
                $"recipe(s) make a certificate from this profile ({string.Join(", ", recipes)}); it can't be deleted until they no longer do",
                ImpactSeverity.Critical));

        return impacts;
    }
}
