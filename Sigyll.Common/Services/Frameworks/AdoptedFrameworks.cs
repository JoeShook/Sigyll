#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.ViewModels;

namespace Sigyll.Common.Services.Frameworks;

/// <summary>A framework a trust domain adopted, with its settings there as the framework read them.</summary>
public sealed record AdoptedFramework(TrustFramework Framework, object Settings)
{
    /// <summary>The rules the framework adds to the issuance gate in this trust domain.</summary>
    public IReadOnlyList<IssuanceRule> Rules { get; } = Framework.Rules(Settings);
}

/// <summary>
/// The frameworks one trust domain adopted, as the issuance gate is told them: the ones this Sigyll knows, in the
/// order of <see cref="TrustFrameworks.All"/>, and what it could not make sense of. An adopted framework this
/// Sigyll does not know, or settings it cannot read, is never skipped: it is a <see cref="Problems">problem</see>,
/// and the gate refuses to issue while there is one.
/// </summary>
public sealed class AdoptedFrameworks
{
    private AdoptedFrameworks(IReadOnlyList<AdoptedFramework> known, IReadOnlyDictionary<string, string> unusable)
    {
        Known = known;
        _unusable = unusable;
        Problems = [.. unusable.Values];
    }

    private readonly IReadOnlyDictionary<string, string> _unusable;

    /// <summary>A trust domain that adopted no framework: only the gate's own rules apply.</summary>
    public static AdoptedFrameworks None { get; } = new([], new Dictionary<string, string>());

    public IReadOnlyList<AdoptedFramework> Known { get; }

    /// <summary>The types of name any certificate here may carry (<see cref="TrustFramework.OptionalSanTypes"/>).</summary>
    public IReadOnlyCollection<SanType> OptionalSanTypes => [.. Known.SelectMany(a => a.Framework.OptionalSanTypes).Distinct()];

    /// <summary>Why an adopted framework cannot be applied, one sentence each; empty when all can.</summary>
    public IReadOnlyList<string> Problems { get; }

    /// <summary>
    /// The settings of framework <paramref name="frameworkId"/> here, or null when the trust domain has not
    /// adopted it (or its settings could not be read, which <see cref="Problems"/> says).
    /// </summary>
    public TSettings? SettingsOf<TSettings>(string frameworkId) where TSettings : class =>
        Known.FirstOrDefault(a => string.Equals(a.Framework.Id, frameworkId, StringComparison.Ordinal))?.Settings as TSettings;

    /// <summary>
    /// Why framework <paramref name="frameworkId"/> is adopted here and cannot be applied, or null: it tells
    /// settings that cannot be read apart from a framework that was never adopted.
    /// </summary>
    public string? ProblemWith(string frameworkId) => _unusable.GetValueOrDefault(frameworkId);

    /// <summary>Reads what a trust domain's rows say: each a framework's id and its settings JSON.</summary>
    public static AdoptedFrameworks From(IEnumerable<(string FrameworkId, string? Settings)> adopted)
    {
        var known = new List<AdoptedFramework>();
        var problems = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (id, settings) in adopted.OrderBy(a => TrustFrameworks.Order(a.FrameworkId)).ThenBy(a => a.FrameworkId, StringComparer.Ordinal))
        {
            if (TrustFrameworks.Find(id) is not { } framework)
            {
                problems[id] = $"It adopted a framework this Sigyll does not know ('{id}'); a newer Sigyll may have set it.";
                continue;
            }

            var read = framework.ReadSettings(settings);
            if (read.Usable)
                known.Add(new AdoptedFramework(framework, read.Settings!));
            else
                problems[id] = read.Error!;
        }
        return new AdoptedFrameworks(known, problems);
    }

    /// <summary>Reads it from a trust domain's rows, in a query of its own: no caller has to have loaded them.</summary>
    public static async Task<AdoptedFrameworks> LoadAsync(SigyllDbContext db, int trustDomainId, CancellationToken ct = default)
    {
        var rows = await db.TrustDomainFrameworks.AsNoTracking()
            .Where(f => f.TrustDomainId == trustDomainId)
            .Select(f => new { f.FrameworkId, f.Settings })
            .ToListAsync(ct);
        return From(rows.Select(r => (r.FrameworkId, (string?)r.Settings)));
    }

    /// <summary>Why nothing is issued in <paramref name="trustDomain"/> while a framework it adopted cannot be applied, or null.</summary>
    public string? Refusal(TrustDomain trustDomain) => Problems.Count == 0 ? null
        : $"Trust Domain '{trustDomain.Name}' cannot issue: {string.Join(" ", Problems)} " +
          "An Admin can put it right under Frameworks in the trust domain's editor.";

    /// <summary>
    /// The TEFCA settings of the trust domain a stored certificate was issued in, or null when that trust domain
    /// has not adopted TEFCA: a name is read for an exchange purpose only where this is not null.
    /// </summary>
    public static async Task<Sigyll.Contracts.TefcaFrameworkSettings?> TefcaOfTrustDomainAsync(
        SigyllDbContext db, int trustDomainId, CancellationToken ct = default) =>
        (await LoadAsync(db, trustDomainId, ct)).SettingsOf<Sigyll.Contracts.TefcaFrameworkSettings>(TefcaFramework.FrameworkId);
}
