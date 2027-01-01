#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Common.Services;

/// <summary>What merging one certificate profile into another would do, worked out without changing anything.</summary>
/// <param name="From">The profile that would go.</param>
/// <param name="Into">The profile that would stay.</param>
/// <param name="Differences">
/// What the two make differently in a certificate, or handle differently for a requester, one sentence each. Any
/// of these and the two are not the same profile: they can't be merged.
/// </param>
/// <param name="ValidityDiffers">The two are valid for different lengths of time; merging needs that accepted.</param>
/// <param name="KeysToAdd">Keys <paramref name="From"/> allows and <paramref name="Into"/> does not.</param>
/// <param name="KeysProblem">Why <paramref name="KeysToAdd"/> can't be added to <paramref name="Into"/>; null when they can.</param>
/// <param name="RecipeEntriesNeedingKeys">Recipe entries that ask for a key <paramref name="Into"/> does not allow, as "recipe: label (key)".</param>
/// <param name="TrustDomainOffers">Trust domains that offer <paramref name="From"/>.</param>
/// <param name="TrustDomainsGaining">Those of them that do not offer <paramref name="Into"/> yet, and would.</param>
/// <param name="FormerNames">What the profiles <paramref name="Into"/> would stand in for are called: the one merged now and those merged before.</param>
public sealed record ProfileMergePreview(
    CertificateProfile From, CertificateProfile Into, IReadOnlyList<string> Differences, bool ValidityDiffers,
    IReadOnlyList<string> KeysToAdd, string? KeysProblem, IReadOnlyList<string> RecipeEntriesNeedingKeys,
    int TrustDomainOffers, int TrustDomainsGaining, int RecipeEntries, int SanListsGained, int IssuedCertificates,
    IReadOnlyList<string> FormerNames)
{
    /// <summary>
    /// Why the merge can't go ahead with these choices, or null when it can.
    /// </summary>
    public string? Refusal(bool addKeys, bool acceptValidity)
    {
        if (Differences.Count > 0)
            return $"'{From.Name}' and '{Into.Name}' make different certificates, so they can't be merged. {string.Join(" ", Differences)}";
        if (ValidityDiffers && !acceptValidity)
            return $"'{From.Name}' is valid for {From.ValidityDays} days and '{Into.Name}' for {Into.ValidityDays}. Merge only if {Into.ValidityDays} days is right for both.";
        if (addKeys && KeysProblem != null)
            return $"The keys '{From.Name}' allows can't be added to '{Into.Name}'. {KeysProblem}";
        if (!addKeys && RecipeEntriesNeedingKeys.Count > 0)
            return $"A recipe asks for a key '{Into.Name}' does not allow: {string.Join("; ", RecipeEntriesNeedingKeys)}. Add the keys '{From.Name}' allows, or change the recipe first.";
        return null;
    }
}

/// <summary>What a merge did.</summary>
public sealed record ProfileMergeResult(string? Error, ProfileMergePreview? Done = null)
{
    public bool Merged => Error == null;
}

/// <summary>
/// Merges one certificate profile into another that makes the same certificates: everything that pointed at the
/// first points at the second, the first's id leads to the second, and the first is removed. For profiles that
/// differ only in the key they were made for, now that one profile can allow several keys.
/// </summary>
public class CertificateProfileMergeService(
    IDbContextFactory<SigyllDbContext> dbFactory,
    IOperatorContext operatorContext)
{
    /// <summary>What merging <paramref name="fromId"/> into <paramref name="intoId"/> would do; null when either is not there or they are the same.</summary>
    public async Task<ProfileMergePreview?> PreviewAsync(int fromId, int intoId, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.View);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await PreviewAsync(db, fromId, intoId, tracked: false, ct);
    }

    /// <summary>
    /// Merges <paramref name="fromId"/> into <paramref name="intoId"/>. Trust domains that offered the first offer
    /// the second, recipe entries and issued certificates of the first belong to the second, the second gains the
    /// first's SAN lists and stands in for it wherever its id is used, and the first is removed, a preset included. With
    /// <paramref name="addKeys"/> the second also allows every key the first did. Nothing is changed unless all of
    /// it is.
    /// </summary>
    public async Task<ProfileMergeResult> MergeAsync(
        int fromId, int intoId, bool addKeys, bool acceptValidity, CancellationToken ct = default)
    {
        var identity = await operatorContext.DemandAsync(Permission.Administer);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var preview = await PreviewAsync(db, fromId, intoId, tracked: true, ct);
        if (preview == null)
            return new ProfileMergeResult("Choose two different Certificate Profiles that both still exist.");
        if (preview.Refusal(addKeys, acceptValidity) is { } refusal)
            return new ProfileMergeResult(refusal);

        var (from, into) = (preview.From, preview.Into);
        if (addKeys && preview.KeysToAdd.Count > 0)
            into.AllowedKeys = ProfileKeys.Join(ProfileKeys.AllowedBy(into).Concat(preview.KeysToAdd), ProfileKeys.DefaultOf(into));

        // Trust domains: the one that stays is offered wherever the one that goes was.
        var offers = await db.TrustDomainCertificateProfiles
            .Where(o => o.CertificateProfileId == fromId || o.CertificateProfileId == intoId).ToListAsync(ct);
        var alreadyOffering = offers.Where(o => o.CertificateProfileId == intoId).Select(o => o.TrustDomainId).ToHashSet();
        foreach (var offer in offers.Where(o => o.CertificateProfileId == fromId))
        {
            if (alreadyOffering.Add(offer.TrustDomainId))
                db.TrustDomainCertificateProfiles.Add(new TrustDomainCertificateProfile { TrustDomainId = offer.TrustDomainId, CertificateProfileId = intoId });
            db.TrustDomainCertificateProfiles.Remove(offer);
        }

        foreach (var entry in await db.CertificateRecipeEntries.Where(e => e.CertificateProfileId == fromId).ToListAsync(ct))
            entry.CertificateProfileId = intoId;

        foreach (var sanList in from.SanLists.Where(s => into.SanLists.All(mine => mine.Id != s.Id)).ToList())
            into.SanLists.Add(sanList);
        from.SanLists.Clear();

        // Issued certificates: only the column that points at the profile is written, not each certificate read.
        foreach (var id in await db.IssuedCertificates.Where(c => c.ProfileId == fromId).Select(c => c.Id).ToListAsync(ct))
        {
            db.Attach(new IssuedCertificate { Id = id, ProfileId = intoId }).Property(c => c.ProfileId).IsModified = true;
        }

        // CA certificates the same way.
        foreach (var id in await db.CaCertificates.Where(c => c.ProfileId == fromId).Select(c => c.Id).ToListAsync(ct))
        {
            db.Attach(new CaCertificate { Id = id, ProfileId = intoId }).Property(c => c.ProfileId).IsModified = true;
        }

        // The id of the one that goes, and of any merged into it before, leads to the one that stays.
        var now = DateTime.UtcNow;
        foreach (var former in from.FormerNames.ToList())
            former.CertificateProfile = into;
        db.CertificateProfileFormerNames.Add(new CertificateProfileFormerName
        {
            Name = from.Name, PublicId = from.PublicId, CertificateProfileId = intoId, MergedAt = now, MergedBy = identity.Name,
        });

        // Everything is seen to point at the one that stays before the other is removed, so nothing goes with it.
        db.ChangeTracker.DetectChanges();
        db.CertificateProfiles.Remove(from);
        db.AuditEvents.Add(new AuditEvent
        {
            Actor = identity.Name, ActorIsSystem = identity.IsSystem, Action = AuditActions.CertificateProfileMerged,
            Succeeded = true, EntityType = "CertificateProfile", EntityId = intoId, EntityName = into.Name,
            Detail = Describe(preview, addKeys),
        });

        // One save: all of it or none of it.
        await db.SaveChangesAsync(ct);
        return new ProfileMergeResult(null, preview);
    }

    private static string Describe(ProfileMergePreview preview, bool addKeys)
    {
        var detail = $"Certificate Profile '{preview.From.Name}' merged into '{preview.Into.Name}' and removed. "
            + $"Moved: {preview.IssuedCertificates} issued certificate(s), {preview.RecipeEntries} recipe entry(ies), "
            + $"{preview.TrustDomainOffers} trust domain offer(s) ({preview.TrustDomainsGaining} trust domain(s) now offer '{preview.Into.Name}' that did not), "
            + $"{preview.SanListsGained} SAN list(s). '{preview.Into.Name}' stands in for: {string.Join(", ", preview.FormerNames)}.";
        if (addKeys && preview.KeysToAdd.Count > 0)
            detail += $" Keys added to those it allows: {string.Join(", ", preview.KeysToAdd)}.";
        else if (preview.KeysToAdd.Count > 0)
            detail += $" Keys '{preview.From.Name}' allowed that it does not: {string.Join(", ", preview.KeysToAdd)}.";
        if (preview.ValidityDiffers)
            detail += $" '{preview.From.Name}' was valid for {preview.From.ValidityDays} days; '{preview.Into.Name}' stays at {preview.Into.ValidityDays}.";
        return detail.Length > 4000 ? detail[..4000] : detail;
    }

    private static async Task<ProfileMergePreview?> PreviewAsync(
        SigyllDbContext db, int fromId, int intoId, bool tracked, CancellationToken ct)
    {
        if (fromId == intoId)
            return null;

        var query = db.CertificateProfiles.Include(p => p.SanLists).Include(p => p.FormerNames)
            .Where(p => p.Id == fromId || p.Id == intoId);
        var both = await (tracked ? query : query.AsNoTracking()).ToListAsync(ct);
        var from = both.FirstOrDefault(p => p.Id == fromId);
        var into = both.FirstOrDefault(p => p.Id == intoId);
        if (from == null || into == null)
            return null;

        var keysToAdd = ProfileKeys.AllowedBy(from).Where(k => !ProfileKeys.Allows(into, k)).ToList();
        var keysProblem = keysToAdd.Count == 0
            ? null
            : ProfileKeys.ListProblem([.. ProfileKeys.AllowedBy(into), .. keysToAdd], (X509KeyUsageFlags)into.KeyUsageFlags,
                into.CertificateType is CertificateType.RootCa or CertificateType.IntermediateCa);

        var entries = await db.CertificateRecipeEntries.AsNoTracking().Where(e => e.CertificateProfileId == fromId)
            .OrderBy(e => e.CertificateRecipe.Name).ThenBy(e => e.Position)
            .Select(e => new { Recipe = e.CertificateRecipe.Name, e.Label, e.KeyAlgorithm }).ToListAsync(ct);
        var offeredIn = await db.TrustDomainCertificateProfiles.AsNoTracking()
            .Where(o => o.CertificateProfileId == fromId || o.CertificateProfileId == intoId)
            .Select(o => new { o.TrustDomainId, o.CertificateProfileId }).ToListAsync(ct);
        var intoDomains = offeredIn.Where(o => o.CertificateProfileId == intoId).Select(o => o.TrustDomainId).ToHashSet();
        var fromDomains = offeredIn.Where(o => o.CertificateProfileId == fromId).Select(o => o.TrustDomainId).ToList();

        return new ProfileMergePreview(
            from, into, Differences(from, into), from.ValidityDays != into.ValidityDays, keysToAdd, keysProblem,
            entries.Where(e => ProfileKeys.Normalize(e.KeyAlgorithm) is not { } key || !ProfileKeys.Allows(into, key))
                .Select(e => $"{e.Recipe}: {e.Label} ({e.KeyAlgorithm})").ToList(),
            fromDomains.Count, fromDomains.Count(id => !intoDomains.Contains(id)), entries.Count,
            from.SanLists.Count(s => into.SanLists.All(mine => mine.Id != s.Id)),
            await db.IssuedCertificates.CountAsync(c => c.ProfileId == fromId, ct),
            [.. into.FormerNames.Select(f => f.Name), from.Name, .. from.FormerNames.Select(f => f.Name)]);
    }

    /// <summary>
    /// What two profiles make differently in a certificate or handle differently for a requester. The key is not
    /// here (a profile allows several), nor the validity (the operator may accept the survivor's), nor what no
    /// longer decides anything (the hash and the address layouts, which are the issuing CA's).
    /// </summary>
    internal static List<string> Differences(CertificateProfile a, CertificateProfile b)
    {
        var differences = new List<string>();
        Compare("Certificate type", a.CertificateType.ToString(), b.CertificateType.ToString());
        Compare("Key usage", ((X509KeyUsageFlags)a.KeyUsageFlags).ToString(), ((X509KeyUsageFlags)b.KeyUsageFlags).ToString());
        Compare("Key usage critical", YesNo(a.IsKeyUsageCritical), YesNo(b.IsKeyUsageCritical));
        Compare("Extended key usage", Set(a.ExtendedKeyUsageOids), Set(b.ExtendedKeyUsageOids));
        Compare("Extended key usage critical", YesNo(a.IsExtendedKeyUsageCritical), YesNo(b.IsExtendedKeyUsageCritical));
        Compare("Certificate policies", Set(a.CertificatePolicyOids), Set(b.CertificatePolicyOids));
        Compare("CA (basic constraints)", YesNo(a.IsBasicConstraintsCa), YesNo(b.IsBasicConstraintsCa));
        Compare("Basic constraints critical", YesNo(a.IsBasicConstraintsCritical), YesNo(b.IsBasicConstraintsCritical));
        Compare("Path length", a.PathLengthConstraint?.ToString() ?? "none", b.PathLengthConstraint?.ToString() ?? "none");
        Compare("SAN types", Set(a.SubjectAltNameTypes), Set(b.SubjectAltNameTypes));
        Compare("Subject template", a.SubjectTemplate?.Trim() is { Length: > 0 } at ? at : "none", b.SubjectTemplate?.Trim() is { Length: > 0 } bt ? bt : "none");
        Compare("CRL address included", YesNo(a.IncludeCdp), YesNo(b.IncludeCdp));
        Compare("Issuer address included", YesNo(a.IncludeAia), YesNo(b.IncludeAia));
        Compare("Issued without review", YesNo(a.AllowAutoIssue), YesNo(b.AllowAutoIssue));
        Compare("Needs RA approval", YesNo(a.RequiresRaApproval), YesNo(b.RequiresRaApproval));
        if (PqcKind(a) != PqcKind(b))
            differences.Add($"Keys: '{a.Name}' is for {PqcKind(a)} and '{b.Name}' for {PqcKind(b)}.");
        return differences;

        void Compare(string field, string mine, string theirs)
        {
            if (!string.Equals(mine, theirs, StringComparison.Ordinal))
                differences.Add($"{field}: '{a.Name}' has {mine}, '{b.Name}' has {theirs}.");
        }

        static string YesNo(bool value) => value ? "yes" : "no";

        // A list is the same list in any order, however it was spaced and in either case.
        static string Set(string? list)
        {
            var items = (list ?? string.Empty).Split([';', ',', ' ', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(i => i.ToUpperInvariant()).Distinct().OrderBy(i => i, StringComparer.Ordinal).ToList();
            return items.Count == 0 ? "none" : string.Join(", ", items);
        }

        static string PqcKind(CertificateProfile profile) =>
            Pqc.PqcAlgorithms.IsKem(profile.KeyAlgorithm, profile.KeySize) ? "keys that only encrypt" : "keys that sign";
    }
}
