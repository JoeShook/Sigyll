#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Frameworks;

/// <summary>
/// TEFCA: names in a certificate may carry an exchange purpose (an XP code such as <c>T-TRTMNT</c>), and a
/// subscriber gets only the ones it is authorized for. Where a purpose sits in a name is read by
/// <see cref="ExchangePurposeSan"/>; the query parameter that may carry one is this framework's setting, per trust
/// domain.
/// </summary>
public sealed partial class TefcaFramework : TrustFramework<TefcaFrameworkSettings>
{
    /// <summary>The framework's id. It never changes.</summary>
    public const string FrameworkId = TefcaFrameworkSettings.FrameworkId;

    /// <summary>The id of the rule this framework adds to the issuance gate.</summary>
    public const string ExchangePurposesRule = "exchange-purposes";

    /// <summary>The longest query parameter name the setting takes.</summary>
    public const int MaxQueryParameterLength = 64;

    public override string Id => FrameworkId;

    public override string Name => "TEFCA";

    public override string Description =>
        "URI names in this trust domain's certificates may carry a TEFCA exchange purpose (an XP code such as " +
        "T-TRTMNT). A name never carries two that conflict, and a requester from the portal gets only the " +
        "purposes its organization is authorized for.";

    // Letters, digits and the marks a URI takes anywhere without escaping (RFC 3986 "unreserved").
    [GeneratedRegex("^[A-Za-z0-9._~-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex QueryParameterName();

    protected override string? Check(TefcaFrameworkSettings settings)
    {
        var name = settings.ExchangePurposeQueryParameter?.Trim();
        settings.ExchangePurposeQueryParameter = string.IsNullOrEmpty(name) ? null : name;
        if (settings.ExchangePurposeQueryParameter is not { } parameter) return null;

        if (parameter.Length > MaxQueryParameterLength)
            return $"The query parameter name is longer than {MaxQueryParameterLength} characters.";
        return QueryParameterName().IsMatch(parameter) ? null
            : "The query parameter name may hold only letters, digits, '-', '.', '_' and '~' (for example: purpose).";
    }

    protected override IReadOnlyList<IssuanceRule> Rules(TefcaFrameworkSettings settings) =>
    [
        new(ExchangePurposesRule,
            "A name never carries two exchange purposes that conflict, and, where a subscriber is behind the order, only a purpose the subscriber is authorized for.",
            facts => ExchangePurposes(facts.SubjectAltNames, facts.Evidence.Purposes, settings)),
    ];

    /// <summary>
    /// The exchange-purposes rule by itself: why these names may not be issued in a trust domain with these
    /// settings, or null. The gate's rule is this, and a recipe run asks it of its names before it makes anything.
    /// </summary>
    public static string? ExchangePurposes(IEnumerable<SanEntry> names, PurposeAuthority purposes, TefcaFrameworkSettings settings)
    {
        var scan = ExchangePurposeSan.Scan(
            names.Where(s => s.Type == SanType.Uri).Select(s => (string?)s.Value), settings.ExchangePurposeQueryParameter);
        if (scan.AmbiguousSans.Count > 0)
            return $"SAN(s) carry conflicting exchange purposes: {string.Join(", ", scan.AmbiguousSans)}";
        if (scan.Codes.Count == 0) return null;

        if (purposes is not PurposeAuthority.Subscriber subscriber) return null;
        var authorized = subscriber.AuthorizedCodes
            .Select(ExchangePurposeSan.Normalize).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var unauthorized = scan.Codes.Where(code => !authorized.Contains(code)).Order(StringComparer.Ordinal).ToList();
        return unauthorized.Count == 0 ? null
            : $"The subscriber is not authorized for exchange purpose(s): {string.Join(", ", unauthorized)}";
    }
}
