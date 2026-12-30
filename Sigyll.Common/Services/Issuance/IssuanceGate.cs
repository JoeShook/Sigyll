#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Common.Services.Issuance;

/// <summary>What the gate is told about one order for an end-entity certificate.</summary>
public sealed class IssuanceFacts
{
    public required IssuanceEvidence Evidence { get; init; }
    public required TrustDomain TrustDomain { get; init; }
    public required CertificateProfile Profile { get; init; }
    public required IReadOnlyList<SanEntry> SubjectAltNames { get; init; }

    /// <summary>The subject the certificate will carry.</summary>
    public required X500DistinguishedName Subject { get; init; }
    public required DateTimeOffset NotBefore { get; init; }
    public required DateTimeOffset NotAfter { get; init; }

    /// <summary>The query parameter that carries an exchange purpose in a URI name, when one is configured.</summary>
    public string? ExchangePurposeQueryParameter { get; init; }
}

/// <summary>One rule of the gate: null when the order passes it, otherwise why it is refused.</summary>
public sealed record IssuanceRule(string Id, string Says, Func<IssuanceFacts, string?> Refusal);

/// <summary>
/// The rules every end-entity certificate passes before it is signed, whichever way it was asked for: an
/// operator's order and every route from the portal are checked by this one list, in this order, inside the
/// issuance core. A rule that belongs to issuing goes here, not into a page, an endpoint or one route's service,
/// so it cannot hold on one route and be missing on another.
/// </summary>
public static class IssuanceGate
{
    public static IReadOnlyList<IssuanceRule> Rules { get; } =
    [
        new("evidence-fits-route",
            "The names and exchange purposes are vouched for in a way the route allows.",
            EvidenceFitsRoute),
        new("requester-named",
            "Who asked is named, and goes into the audit trail.",
            f => string.IsNullOrWhiteSpace(f.Evidence.Requester) ? "The order does not say who asked for the certificate." : null),
        new("trust-domain-enabled",
            "The trust domain is enabled.",
            f => f.TrustDomain.Enabled ? null : $"Trust Domain '{f.TrustDomain.Name}' is disabled. Enable it to issue from it."),
        new("validity-within-profile",
            "The certificate is valid for no longer than the profile allows.",
            ValidityWithinProfile),
        new("review-honoured",
            "A certificate is issued on domain validation alone only from a profile that allows it.",
            ReviewHonoured),
        new("names-validated",
            "Where names stand on domain validation, every name is a DNS name that was validated.",
            NamesValidated),
        new("subject-vouched-for",
            "The subject is the one staff approved or, on domain validation, empty or one validated name.",
            SubjectVouchedFor),
        new("exchange-purposes",
            "A name carries an exchange purpose only where the trust domain uses them, and only one the subscriber is authorized for.",
            ExchangePurposes),
    ];

    /// <summary>The first rule the order fails, with why; null when it passes them all.</summary>
    public static (IssuanceRule Rule, string Why)? Refusal(IssuanceFacts facts)
    {
        foreach (var rule in Rules)
            if (rule.Refusal(facts) is { } why)
                return (rule, why);
        return null;
    }

    private static string? EvidenceFitsRoute(IssuanceFacts facts)
    {
        var evidence = facts.Evidence;
        var fits = evidence.Route switch
        {
            IssuanceRoute.Operator => evidence is { Names: NameAuthority.Operator, Purposes: PurposeAuthority.Operator },
            IssuanceRoute.PortalRequest => evidence is
                { Names: NameAuthority.DomainValidation or NameAuthority.StaffApproval, Purposes: PurposeAuthority.Subscriber },
            IssuanceRoute.Acme => evidence is { Names: NameAuthority.DomainValidation, Purposes: PurposeAuthority.Subscriber },
            IssuanceRoute.ApiOrder or IssuanceRoute.ApiRenewal or IssuanceRoute.Recipe => evidence is
                { Names: NameAuthority.StaffGrant, Purposes: PurposeAuthority.Subscriber },
            _ => false,
        };
        return fits ? null
            : $"An order by the {IssuanceEvidence.RouteName(evidence.Route)} route cannot have its names taken {evidence.Names.Describe()} " +
              $"and its exchange purposes {evidence.Purposes.Describe()}.";
    }

    private static string? ValidityWithinProfile(IssuanceFacts facts)
    {
        if (facts.NotAfter <= facts.NotBefore)
            return "The certificate would end before it starts.";
        return facts.NotAfter - facts.NotBefore > TimeSpan.FromDays(facts.Profile.ValidityDays)
            ? $"The certificate would be valid for longer than the {facts.Profile.ValidityDays} days Certificate Profile '{facts.Profile.Name}' allows."
            : null;
    }

    private static string? ReviewHonoured(IssuanceFacts facts)
    {
        if (facts.Evidence.Names is not NameAuthority.DomainValidation) return null;
        if (facts.Profile.RequiresRaApproval)
            return $"Certificate Profile '{facts.Profile.Name}' requires Registration Authority approval, and none is present.";
        return facts.Profile.AllowAutoIssue ? null
            : $"Certificate Profile '{facts.Profile.Name}' does not allow a certificate to be issued on domain validation alone.";
    }

    private static string? NamesValidated(IssuanceFacts facts)
    {
        if (facts.Evidence.Names is not NameAuthority.DomainValidation proven) return null;
        var notDns = facts.SubjectAltNames.Where(s => s.Type != SanType.Dns).Select(s => $"{s.Type}:{s.Value}").ToList();
        if (notDns.Count > 0)
            return $"Only a DNS name can be domain-validated, and no RA approval is present: {string.Join(", ", notDns)}";
        var validated = new HashSet<string>(proven.ValidatedDnsNames, StringComparer.OrdinalIgnoreCase);
        var unvalidated = facts.SubjectAltNames.Where(s => !validated.Contains(s.Value)).Select(s => s.Value).ToList();
        return unvalidated.Count == 0 ? null
            : $"Identifiers are not domain-validated and no RA approval is present: {string.Join(", ", unvalidated)}";
    }

    private static string? SubjectVouchedFor(IssuanceFacts facts)
    {
        switch (facts.Evidence.Names)
        {
            case NameAuthority.DomainValidation proven:
            {
                // Nobody looked at this subject, so it may say only what was proven: nothing, or one validated name.
                if (Parts(facts.Subject) is not { } parts)
                    return "The CSR's subject could not be read, and no RA approval is present.";
                if (parts.Count == 0) return null;
                var validated = new HashSet<string>(proven.ValidatedDnsNames, StringComparer.OrdinalIgnoreCase);
                return parts is [{ Oid: CommonNameOid } commonName] && validated.Contains(commonName.Value) ? null
                    : $"The CSR's subject is '{facts.Subject.Name}'. Without RA approval it may be empty or one common name that is a validated DNS name.";
            }
            case NameAuthority.StaffApproval approval:
            {
                X500DistinguishedName approved;
                try
                {
                    approved = new X500DistinguishedName(approval.ApprovedSubject);
                }
                catch (CryptographicException)
                {
                    return "The subject staff approved could not be read as an X.500 name.";
                }
                return Parts(facts.Subject) is { } asked && Parts(approved) is { } seen && asked.SequenceEqual(seen) ? null
                    : $"The CSR's subject is '{facts.Subject.Name}', and staff approved '{approved.Name}'.";
            }
            default:
                return null;
        }
    }

    private const string CommonNameOid = "2.5.4.3";

    /// <summary>
    /// The subject's parts in order, each an attribute and its value, so two names are compared by what they say
    /// and not by how each was written down. A multi-valued part stays one part, with its attributes in one order.
    /// Null for a name with a part this cannot read.
    /// </summary>
    private static List<(string Oid, string Value)>? Parts(X500DistinguishedName name)
    {
        try
        {
            return [.. name.EnumerateRelativeDistinguishedNames().Select(part => part.HasMultipleElements
                ? MultiValued(part.RawData)
                : (part.GetSingleElementType().Value ?? "", part.GetSingleElementValue() ?? ""))];
        }
        catch (Exception ex) when (ex is InvalidOperationException or CryptographicException or AsnContentException)
        {
            return null;
        }
    }

    // RelativeDistinguishedName ::= SET OF SEQUENCE { type OBJECT IDENTIFIER, value ANY }. The length before each
    // value keeps two different lists of attributes from reading the same.
    private static (string Oid, string Value) MultiValued(ReadOnlyMemory<byte> part)
    {
        var set = new AsnReader(part, AsnEncodingRules.BER).ReadSetOf(skipSortOrderValidation: true);
        var attributes = new List<(string Oid, string Value)>();
        while (set.HasData)
        {
            var attribute = set.ReadSequence();
            var oid = attribute.ReadObjectIdentifier();
            attributes.Add((oid, attribute.ReadCharacterString((UniversalTagNumber)attribute.PeekTag().TagValue)));
        }
        attributes.Sort();
        return (string.Join("+", attributes.Select(a => a.Oid)), string.Concat(attributes.Select(a => $"{a.Value.Length}:{a.Value}")));
    }

    private static string? ExchangePurposes(IssuanceFacts facts) =>
        ExchangePurposes(facts.TrustDomain, facts.SubjectAltNames, facts.Evidence.Purposes, facts.ExchangePurposeQueryParameter);

    /// <summary>The exchange-purposes rule by itself, for a recipe run to ask about its names before it makes anything.</summary>
    internal static string? ExchangePurposes(
        TrustDomain trustDomain, IEnumerable<SanEntry> names, PurposeAuthority purposes, string? queryParameter)
    {
        var scan = ExchangePurposeSan.Scan(
            names.Where(s => s.Type == SanType.Uri).Select(s => (string?)s.Value), queryParameter);
        if (scan.AmbiguousSans.Count > 0)
            return $"SAN(s) carry conflicting exchange purposes: {string.Join(", ", scan.AmbiguousSans)}";
        if (scan.Codes.Count == 0) return null;

        if (!trustDomain.UsesExchangePurposes)
            return $"Trust Domain '{trustDomain.Name}' does not use exchange purposes, so a name may not carry one: " +
                   $"{string.Join(", ", scan.Codes.Order(StringComparer.Ordinal))}.";

        if (purposes is not PurposeAuthority.Subscriber subscriber) return null;
        var authorized = subscriber.AuthorizedCodes
            .Select(ExchangePurposeSan.Normalize).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var unauthorized = scan.Codes.Where(code => !authorized.Contains(code)).Order(StringComparer.Ordinal).ToList();
        return unauthorized.Count == 0 ? null
            : $"The subscriber is not authorized for exchange purpose(s): {string.Join(", ", unauthorized)}";
    }
}
