#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Services.Frameworks;

/// <summary>
/// Every trust framework this Sigyll knows. A framework is added here and nowhere else; the trust domain editor,
/// the issuance gate, the catalogue and imports all read this list.
/// </summary>
public static class TrustFrameworks
{
    /// <summary>The frameworks, in the order their rules run and the editor lists them.</summary>
    public static IReadOnlyList<TrustFramework> All { get; } =
    [
        new TefcaFramework(),
    ];

    /// <summary>The framework with this id, or null when this Sigyll knows none by it. Ids are compared exactly.</summary>
    public static TrustFramework? Find(string? id) =>
        id is null ? null : All.FirstOrDefault(f => string.Equals(f.Id, id, StringComparison.Ordinal));

    /// <summary>Where a framework stands in <see cref="All"/>; one this Sigyll does not know comes last.</summary>
    public static int Order(string id)
    {
        for (var i = 0; i < All.Count; i++)
            if (string.Equals(All[i].Id, id, StringComparison.Ordinal))
                return i;
        return int.MaxValue;
    }

    /// <summary>
    /// The first of <paramref name="adopted"/> that <paramref name="framework"/> cannot be followed together
    /// with, or null. A pair conflicts when either names the other.
    /// </summary>
    public static TrustFramework? Conflict(TrustFramework framework, IEnumerable<TrustFramework> adopted) =>
        adopted.FirstOrDefault(other => !string.Equals(other.Id, framework.Id, StringComparison.Ordinal)
            && (framework.ConflictsWith.Contains(other.Id, StringComparer.Ordinal)
                || other.ConflictsWith.Contains(framework.Id, StringComparer.Ordinal)));

    /// <summary>Why a trust domain cannot follow <paramref name="framework"/> and <paramref name="other"/> together.</summary>
    public static string ConflictMessage(TrustFramework framework, TrustFramework other) =>
        $"A trust domain cannot follow the {framework.Name} framework and the {other.Name} framework together. " +
        $"Stop using {other.Name} first.";
}
