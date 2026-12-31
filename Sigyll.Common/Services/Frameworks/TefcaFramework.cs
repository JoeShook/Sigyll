#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.RegularExpressions;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Frameworks;

/// <summary>
/// TEFCA: names in a certificate carry an exchange purpose (an XP code such as <c>T-TRTMNT</c>). A client
/// certificate carries at least one, every one carried is on TEFCA's list, and a subscriber gets only the ones it
/// is authorized for. Where a purpose sits in a name is read by
/// <see cref="ExchangePurposeSan"/>; the query parameter that may carry one is this framework's setting, per trust
/// domain.
/// </summary>
public sealed partial class TefcaFramework : TrustFramework<TefcaFrameworkSettings>
{
    /// <summary>The framework's id. It never changes.</summary>
    public const string FrameworkId = TefcaFrameworkSettings.FrameworkId;

    /// <summary>The id of the rule that a name carries only an exchange purpose on TEFCA's list.</summary>
    public const string ExchangePurposeListedRule = "exchange-purpose-listed";

    /// <summary>The id of the rule that purposes never conflict and a subscriber gets only its own.</summary>
    public const string ExchangePurposesRule = "exchange-purposes";

    /// <summary>The id of the rule that a client certificate carries an exchange purpose.</summary>
    public const string ExchangePurposeRequiredRule = "exchange-purpose-required";

    /// <summary>The longest query parameter name the setting takes.</summary>
    public const int MaxQueryParameterLength = 64;

    public override string Id => FrameworkId;

    public override string Name => "TEFCA";

    public override string Description =>
        "URI names in this trust domain's certificates carry a TEFCA exchange purpose (an XP code such as " +
        "T-TRTMNT). A client certificate must carry at least one, every code must be on TEFCA's list, a name " +
        "never carries two that conflict, and a requester from the portal gets only the purposes its " +
        "organization is authorized for.";

    // An NPI beside the URI names is optional in TEFCA's certificate requirements.
    public override IReadOnlyList<SanType> OptionalSanTypes => [SanType.Npi];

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
        new(ExchangePurposeListedRule,
            "A name carries only an exchange purpose that is on TEFCA's list, whoever asks.",
            facts => ExchangePurposeListed(facts.SubjectAltNames, settings)),
        new(ExchangePurposesRule,
            "A name never carries two exchange purposes that conflict, and, where a subscriber is behind the order, only a purpose the subscriber is authorized for.",
            facts => ExchangePurposes(facts.SubjectAltNames, facts.Evidence.Purposes, settings)),
        new(ExchangePurposeRequiredRule,
            "A client certificate carries at least one exchange purpose in a URI name, whoever asks.",
            facts => ExchangePurposeRequired(facts.SubjectAltNames, facts.Profile.CertificateType, settings)),
    ];

    /// <summary>
    /// Every rule of this framework that can be asked of names alone, in the gate's order: why these names may
    /// not be issued from a profile of this type in a trust domain with these settings, or null. A recipe run
    /// asks it of its names before it makes anything.
    /// </summary>
    public static string? NamesRefusal(IEnumerable<SanEntry> names, PurposeAuthority purposes, CertificateType type,
        TefcaFrameworkSettings settings)
    {
        var all = names as IReadOnlyCollection<SanEntry> ?? [.. names];
        return ExchangePurposeListed(all, settings)
            ?? ExchangePurposes(all, purposes, settings)
            ?? ExchangePurposeRequired(all, type, settings);
    }

    private static IEnumerable<string?> Uris(IEnumerable<SanEntry> names) =>
        names.Where(s => s.Type == SanType.Uri).Select(s => (string?)s.Value);

    private static ExchangePurposeScan Scan(IEnumerable<SanEntry> names, TefcaFrameworkSettings settings) =>
        ExchangePurposeSan.Scan(Uris(names), settings.ExchangePurposeQueryParameter);

    /// <summary>The exchange-purpose-listed rule by itself: a code a name carries that TEFCA does not list refuses the order.</summary>
    public static string? ExchangePurposeListed(IEnumerable<SanEntry> names, TefcaFrameworkSettings settings) =>
        TefcaNames.Unlisted(Uris(names), settings);

    /// <summary>
    /// The exchange-purpose-required rule by itself: a client certificate with no exchange purpose in any URI
    /// name is refused. A server certificate's name is its address and is left alone.
    /// </summary>
    public static string? ExchangePurposeRequired(IEnumerable<SanEntry> names, CertificateType type, TefcaFrameworkSettings settings) =>
        type == CertificateType.EndEntityClient ? TefcaNames.Missing(Uris(names), settings) : null;

    /// <summary>
    /// The exchange-purposes rule by itself: why these names may not be issued in a trust domain with these
    /// settings, or null. The gate's rule is this, and a recipe run asks it of its names before it makes anything.
    /// </summary>
    public static string? ExchangePurposes(IEnumerable<SanEntry> names, PurposeAuthority purposes, TefcaFrameworkSettings settings)
    {
        var scan = Scan(names, settings);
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
