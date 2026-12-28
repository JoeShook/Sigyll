#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Recipes;

/// <summary>A recipe as it is listed: with how many trust domains offer it.</summary>
public sealed record RecipeListing(CertificateRecipe Recipe, IReadOnlyList<RecipeTrustDomain> OfferedInTrustDomains)
{
    /// <summary>The names of the trust domains that offer it.</summary>
    public IReadOnlyList<string> OfferedIn { get; } = [.. OfferedInTrustDomains.Select(t => t.Name)];
}

/// <summary>A trust domain that offers a recipe: enough to name it and to go to it.</summary>
public sealed record RecipeTrustDomain(int Id, string Name);

/// <summary>A recipe, with whether one trust domain offers it.</summary>
public sealed record OfferedRecipeViewModel(int Id, string Name, string? Description, int Certificates, bool Offered);

/// <summary>Something about a recipe an operator has to put right before it is saved.</summary>
public sealed class RecipeException(string message) : Exception(message);

/// <summary>
/// Recipes as operators keep them: defining one, and saying which trust domains offer it. Running one is
/// <see cref="RecipeRunService"/>. Changing a recipe or where it is offered needs the Admin role and is in the
/// audit trail.
/// </summary>
public sealed partial class CertificateRecipeService(
    IDbContextFactory<SigyllDbContext> dbFactory, IOperatorContext operatorContext, AuditTrail? audit = null)
{
    public const int MaxEntries = 25;
    public const int MaxLabelLength = 64;

    private readonly AuditTrail _audit = audit ?? new AuditTrail(dbFactory, operatorContext);

    [GeneratedRegex("^[a-z0-9]+(-[a-z0-9]+)*$")]
    private static partial Regex LabelShape();

    /// <summary>Every recipe with its entries, by name, and the trust domains that offer each.</summary>
    public async Task<List<RecipeListing>> GetAllAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var recipes = await db.CertificateRecipes.AsNoTracking()
            .Include(r => r.Entries.OrderBy(e => e.Position)).ThenInclude(e => e.CertificateProfile)
            .Include(r => r.FormerNames)
            .OrderBy(r => r.Name).ToListAsync(ct);
        var offered = (await db.TrustDomainCertificateRecipes.AsNoTracking()
                .Select(o => new { o.CertificateRecipeId, o.TrustDomainId, o.TrustDomain.Name }).ToListAsync(ct))
            .ToLookup(o => o.CertificateRecipeId, o => new RecipeTrustDomain(o.TrustDomainId, o.Name));
        return [.. recipes.Select(r => new RecipeListing(r, [.. offered[r.Id].OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase)]))];
    }

    /// <summary>
    /// The keys a recipe's certificate can have from <paramref name="profile"/>: those Sigyll makes for an API
    /// client that the profile allows, the profile's default first when it is one of them.
    /// </summary>
    public static IReadOnlyList<string> KeysFor(CertificateProfile profile) =>
        [.. ProfileKeys.AllowedBy(profile).Where(k => ClientKeyAlgorithms.All.Contains(k, StringComparer.OrdinalIgnoreCase))];

    /// <summary>The end-entity profiles a recipe's certificates can be issued from, by name.</summary>
    public async Task<List<CertificateProfile>> GetProfilesAsync(CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.CertificateProfiles.AsNoTracking()
            .Where(p => p.CertificateType == CertificateType.EndEntityClient || p.CertificateType == CertificateType.EndEntityServer)
            .OrderBy(p => p.Name).ToListAsync(ct);
    }

    /// <summary>
    /// Creates the recipe (<c>Id</c> 0) or replaces the stored one and its entries. The entries are taken in the
    /// order given.
    /// </summary>
    /// <exception cref="RecipeException">The recipe can't be saved as it is; the message says what to change.</exception>
    public async Task<CertificateRecipe> SaveAsync(CertificateRecipe recipe, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        var name = (recipe.Name ?? "").Trim();
        if (name.Length is 0 or > 200)
            throw new RecipeException("Give the recipe a name of up to 200 characters.");
        if (recipe.Entries.Count == 0)
            throw new RecipeException("A recipe needs at least one certificate.");
        if (recipe.Entries.Count > MaxEntries)
            throw new RecipeException($"A recipe can make at most {MaxEntries} certificates.");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.CertificateRecipes.AnyAsync(r => r.Name == name && r.Id != recipe.Id, ct))
            throw new RecipeException($"There is already a recipe named '{name}'.");
        // A name another recipe had still leads to that recipe: grants made under it are that recipe's.
        if (await db.CertificateRecipeFormerNames.Where(f => f.Name == name && f.CertificateRecipeId != recipe.Id)
                .Select(f => f.CertificateRecipe.Name).FirstOrDefaultAsync(ct) is { } answersTo)
            throw new RecipeException(
                $"'{name}' was the name of the recipe now called '{answersTo}', and grants made under it still lead there. Choose another name.");

        var profileIds = recipe.Entries.Select(e => e.CertificateProfileId).Distinct().ToList();
        var profiles = await db.CertificateProfiles.Where(p => profileIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);

        var entries = new List<CertificateRecipeEntry>();
        foreach (var (given, position) in recipe.Entries.Select((e, i) => (e, i)))
        {
            var label = (given.Label ?? "").Trim();
            var called = label.Length == 0 ? $"Certificate {position + 1}" : $"'{label}'";
            if (label.Length is 0 or > MaxLabelLength || !LabelShape().IsMatch(label))
                throw new RecipeException(
                    $"{called} needs a label of lowercase letters, digits and hyphens, up to {MaxLabelLength} characters. It names the P12 file.");
            if (entries.Any(e => e.Label == label))
                throw new RecipeException($"Two certificates are labelled '{label}'. Each label is used once.");
            if (!profiles.TryGetValue(given.CertificateProfileId, out var profile)
                || profile.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa)
                throw new RecipeException($"{called} needs an end-entity certificate profile.");
            var algorithm = ClientKeyAlgorithms.All.FirstOrDefault(a => a.Equals(given.KeyAlgorithm?.Trim(), StringComparison.OrdinalIgnoreCase))
                ?? throw new RecipeException($"{called} needs a key: one of {string.Join(", ", ClientKeyAlgorithms.All)}.");
            if (ProfileKeys.Refusal(profile, algorithm) is { } keyNotAllowed)
                throw new RecipeException($"{called} can't have a {algorithm} key. {keyNotAllowed}");
            if (given.ValidityDays is { } days && (days < 1 || days > profile.ValidityDays))
                throw new RecipeException(
                    $"{called} can be valid for 1 to {profile.ValidityDays} days, the most profile '{profile.Name}' allows.");
            var fault = string.IsNullOrWhiteSpace(given.Fault) ? null : given.Fault.Trim();
            if (fault is not null && RecipeFault.Find(fault) is null)
                throw new RecipeException($"{called} has an unknown fault '{fault}'.");
            var description = string.IsNullOrWhiteSpace(given.Description) ? null : given.Description.Trim();
            if (description is { Length: > 500 })
                throw new RecipeException($"The description of {called} is longer than 500 characters.");

            entries.Add(new CertificateRecipeEntry
            {
                Position = position,
                Label = label,
                Description = description,
                CertificateProfileId = profile.Id,
                KeyAlgorithm = algorithm,
                ValidityDays = given.ValidityDays,
                Fault = fault,
            });
        }

        var now = DateTime.UtcNow;
        var said = string.IsNullOrWhiteSpace(recipe.Description) ? null : recipe.Description.Trim();
        CertificateRecipe stored;
        var created = recipe.Id == 0;
        var changed = true;
        if (created)
        {
            stored = new CertificateRecipe { CreatedAt = now, UpdatedAt = now };
            db.CertificateRecipes.Add(stored);
        }
        else
        {
            stored = await db.CertificateRecipes.Include(r => r.Entries).Include(r => r.FormerNames)
                    .FirstOrDefaultAsync(r => r.Id == recipe.Id, ct)
                ?? throw new RecipeException("That recipe no longer exists.");
            // Saved as it was, it is still the same version.
            changed = stored.Name != name || stored.Description != said
                || !stored.Entries.OrderBy(e => e.Position).Select(Said).SequenceEqual(entries.Select(Said));
            db.CertificateRecipeEntries.RemoveRange(stored.Entries);
            stored.Entries.Clear();
            // The old rows go first: a label may move from one entry to another.
            await db.SaveChangesAsync(ct);
        }

        // Renamed: it goes on answering to the name it had. Named back to one of them, that one is its name again.
        var renamedFrom = !created && !string.Equals(stored.Name, name, StringComparison.Ordinal) ? stored.Name : null;
        if (renamedFrom is not null)
        {
            foreach (var again in stored.FormerNames.Where(f => f.Name == name).ToList())
            {
                stored.FormerNames.Remove(again);
                db.CertificateRecipeFormerNames.Remove(again);
            }
            stored.FormerNames.Add(new CertificateRecipeFormerName { Name = renamedFrom, RenamedAt = now, RenamedBy = identity.Name });
        }

        stored.Name = name;
        stored.Description = said;
        if (changed && !created)
        {
            stored.Version++;
            stored.UpdatedAt = now;
        }
        stored.Entries.AddRange(entries);
        await db.SaveChangesAsync(ct);

        await _audit.RecordAsync(identity, created ? AuditActions.RecipeCreated : AuditActions.RecipeChanged, Target(stored),
            (renamedFrom is null ? "" : $"Renamed from '{renamedFrom}'; it still answers to that name. ")
            + $"Makes {entries.Count} certificate(s): " + string.Join("; ", entries.Select(e =>
                $"{e.Label} ({profiles[e.CertificateProfileId].Name}, {e.KeyAlgorithm}{(e.Fault is null ? "" : $", {e.Fault}")})")) + ".", ct: ct);
        return stored;
    }

    public async Task DeleteAsync(int id, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var recipe = await db.CertificateRecipes.FindAsync([id], ct);
        if (recipe is null) return;

        var offeredIn = await db.TrustDomainCertificateRecipes.Where(o => o.CertificateRecipeId == id)
            .Select(o => o.TrustDomain.Name).OrderBy(n => n).ToListAsync(ct);
        db.CertificateRecipes.Remove(recipe);
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(identity, AuditActions.RecipeDeleted, Target(recipe),
            offeredIn.Count == 0 ? "No trust domain offered it." : $"Was offered in: {string.Join(", ", offeredIn)}.", ct: ct);
    }

    /// <summary>Every recipe, each with whether this trust domain offers it, by name.</summary>
    public async Task<List<OfferedRecipeViewModel>> GetOfferedAsync(int trustDomainId, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.CertificateRecipes.AsNoTracking().OrderBy(r => r.Name)
            .Select(r => new OfferedRecipeViewModel(r.Id, r.Name, r.Description, r.Entries.Count,
                r.OfferedIn.Any(o => o.TrustDomainId == trustDomainId)))
            .ToListAsync(ct);
    }

    /// <summary>
    /// Makes <paramref name="recipeIds"/> the recipes the trust domain offers. From then on only those can be run
    /// in it for an API client.
    /// </summary>
    public async Task SetOfferedAsync(int trustDomainId, IEnumerable<int> recipeIds, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var trustDomain = await db.TrustDomains.FindAsync([trustDomainId], ct)
            ?? throw new ArgumentException("Trust domain not found.");
        var wanted = recipeIds.ToHashSet();
        var names = await db.CertificateRecipes.ToDictionaryAsync(r => r.Id, r => r.Name, ct);
        var current = await db.TrustDomainCertificateRecipes.Where(o => o.TrustDomainId == trustDomainId).ToListAsync(ct);

        var removed = current.Where(o => !wanted.Contains(o.CertificateRecipeId)).ToList();
        var held = current.Select(o => o.CertificateRecipeId).ToHashSet();
        var added = wanted.Where(id => names.ContainsKey(id) && !held.Contains(id)).ToList();
        if (removed.Count == 0 && added.Count == 0) return;

        db.TrustDomainCertificateRecipes.RemoveRange(removed);
        db.TrustDomainCertificateRecipes.AddRange(added.Select(id =>
            new TrustDomainCertificateRecipe { TrustDomainId = trustDomainId, CertificateRecipeId = id }));
        await db.SaveChangesAsync(ct);

        var changes = new List<string>();
        if (added.Count > 0) changes.Add($"Now offered: {Named(added)}.");
        if (removed.Count > 0) changes.Add($"No longer offered: {Named(removed.Select(o => o.CertificateRecipeId))}.");
        await _audit.RecordAsync(identity, AuditActions.TrustDomainRecipesChanged, AuditTarget.Of(trustDomain),
            "Recipes changed. " + string.Join(" ", changes), ct: ct);

        string Named(IEnumerable<int> ids) =>
            string.Join(", ", ids.Select(id => names.GetValueOrDefault(id)).OfType<string>().Order(StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>Everything an entry says, for telling whether a save changed it.</summary>
    private static (string Label, string? Description, int ProfileId, string Key, int? ValidityDays, string? Fault) Said(
        CertificateRecipeEntry e) => (e.Label, e.Description, e.CertificateProfileId, e.KeyAlgorithm, e.ValidityDays, e.Fault);

    internal static AuditTarget Target(CertificateRecipe recipe) => new("CertificateRecipe", recipe.Id, recipe.Name);
}
