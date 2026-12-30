#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.ViewModels;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The rules of the issuance gate one at a time: what each lets through and what it refuses. That every way of
/// asking for a certificate passes them is in <see cref="IssuanceRoutesTests"/>.
/// </summary>
public class IssuanceGateTests
{
    private const string Purpose = "T-TRTMNT";
    private const string PurposeUri = "https://fhir.example.test/r4/T-TRTMNT";
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    // Every authority there is, one of each kind. TheListsOfAuthorities_AreComplete keeps them so.
    private static readonly NameAuthority[] NameAuthorities =
    [
        new NameAuthority.Operator(), new NameAuthority.DomainValidation([]), new NameAuthority.StaffApproval("approval-1"),
        new NameAuthority.StaffGrant("client-1"),
    ];

    private static readonly PurposeAuthority[] PurposeAuthorities =
        [new PurposeAuthority.Operator(), new PurposeAuthority.Subscriber([])];

    /// <summary>The only combinations each route allows. Every other one is refused.</summary>
    private static readonly (IssuanceRoute Route, Type Names, Type Purposes)[] Allowed =
    [
        (IssuanceRoute.Operator, typeof(NameAuthority.Operator), typeof(PurposeAuthority.Operator)),
        (IssuanceRoute.PortalRequest, typeof(NameAuthority.DomainValidation), typeof(PurposeAuthority.Subscriber)),
        (IssuanceRoute.PortalRequest, typeof(NameAuthority.StaffApproval), typeof(PurposeAuthority.Subscriber)),
        (IssuanceRoute.Acme, typeof(NameAuthority.DomainValidation), typeof(PurposeAuthority.Subscriber)),
        (IssuanceRoute.ApiOrder, typeof(NameAuthority.StaffGrant), typeof(PurposeAuthority.Subscriber)),
        (IssuanceRoute.ApiRenewal, typeof(NameAuthority.StaffGrant), typeof(PurposeAuthority.Subscriber)),
        (IssuanceRoute.Recipe, typeof(NameAuthority.StaffGrant), typeof(PurposeAuthority.Subscriber)),
    ];

    public static TheoryData<IssuanceRoute, string, string> EveryCombination()
    {
        var all = new TheoryData<IssuanceRoute, string, string>();
        foreach (var route in Enum.GetValues<IssuanceRoute>())
            foreach (var names in NameAuthorities)
                foreach (var purposes in PurposeAuthorities)
                    all.Add(route, names.GetType().Name, purposes.GetType().Name);
        return all;
    }

    private static IssuanceEvidence Evidence(IssuanceRoute route, NameAuthority names, PurposeAuthority purposes) =>
        new() { Route = route, Requester = "someone", Names = names, Purposes = purposes };

    private static IssuanceFacts Facts(
        IssuanceEvidence evidence, IReadOnlyList<SanEntry>? names = null, bool enabled = true, bool usesPurposes = false,
        DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, string? queryParameter = null) => new()
    {
        Evidence = evidence,
        TrustDomain = new TrustDomain { Name = "Labs", Enabled = enabled, UsesExchangePurposes = usesPurposes },
        Profile = new CertificateProfile { Name = "Client", CertificateType = CertificateType.EndEntityClient, ValidityDays = 90 },
        SubjectAltNames = names ?? [],
        NotBefore = notBefore ?? Now,
        NotAfter = notAfter ?? Now.AddDays(90),
        ExchangePurposeQueryParameter = queryParameter,
    };

    private static void ShouldBeRefusedBy(IssuanceFacts facts, string ruleId, string why)
    {
        var refusal = IssuanceGate.Refusal(facts).ShouldNotBeNull();
        refusal.Rule.Id.ShouldBe(ruleId);
        refusal.Why.ShouldBe(why);
    }

    private static SanEntry Uri(string value) => new(SanType.Uri, value);
    private static SanEntry Dns(string value) => new(SanType.Dns, value);

    [Fact]
    public void TheRules_AreTheseInThisOrder()
    {
        IssuanceGate.Rules.Select(r => r.Id).ShouldBe(
        [
            "evidence-fits-route", "requester-named", "trust-domain-enabled", "validity-within-profile",
            "dns-names-validated", "exchange-purposes",
        ]);
        IssuanceGate.Rules.ShouldAllBe(r => r.Says.Length > 0);
    }

    [Fact]
    public void AnOrderThatFailsSeveralRules_IsToldOfTheFirst()
    {
        var evidence = new IssuanceEvidence
        {
            Route = IssuanceRoute.Acme, Requester = "", Names = new NameAuthority.DomainValidation([]),
            Purposes = new PurposeAuthority.Subscriber([]),
        };
        IssuanceGate.Refusal(Facts(evidence, [Dns("a.example.test"), Uri(PurposeUri)], enabled: false, notAfter: Now.AddDays(91)))
            .ShouldNotBeNull().Rule.Id.ShouldBe("requester-named");
    }

    // ---- evidence-fits-route ----

    [Theory]
    [MemberData(nameof(EveryCombination))]
    public void EvidenceFitsRoute_ForTheCombinationsTheRouteAllows_AndNoOther(IssuanceRoute route, string names, string purposes)
    {
        var name = NameAuthorities.Single(n => n.GetType().Name == names);
        var purpose = PurposeAuthorities.Single(p => p.GetType().Name == purposes);

        var refusal = IssuanceGate.Refusal(Facts(Evidence(route, name, purpose)));

        if (Allowed.Contains((route, name.GetType(), purpose.GetType())))
            refusal.ShouldBeNull();
        else
        {
            refusal.ShouldNotBeNull().Rule.Id.ShouldBe("evidence-fits-route");
            refusal.Value.Why.ShouldContain($"by the {IssuanceEvidence.RouteName(route)} route");
        }
    }

    [Fact]
    public void EveryRoute_IsDecidedAbout()
    {
        // A route added without a line in evidence-fits-route accepts nothing; one added with "anything goes" refuses nothing.
        foreach (var route in Enum.GetValues<IssuanceRoute>())
        {
            var refused = NameAuthorities.SelectMany(n => PurposeAuthorities.Select(p => IssuanceGate.Refusal(Facts(Evidence(route, n, p))) != null)).ToList();
            refused.ShouldContain(false, $"{route}: no evidence is accepted, so evidence-fits-route does not decide about it");
            refused.ShouldContain(true, $"{route}: any evidence is accepted");
            // The audit trail has a name of its own for it.
            IssuanceEvidence.RouteName(route).ShouldBe(IssuanceEvidence.RouteName(route).ToLowerInvariant(), $"{route} has no name for the audit trail");
        }
        IssuanceGate.Refusal(Facts(Evidence((IssuanceRoute)999, new NameAuthority.Operator(), new PurposeAuthority.Operator())))
            .ShouldNotBeNull().Rule.Id.ShouldBe("evidence-fits-route");
    }

    [Fact]
    public void TheListsOfAuthorities_AreComplete()
    {
        NameAuthorities.Select(n => n.GetType()).ShouldBe(Kinds(typeof(NameAuthority)), ignoreOrder: true);
        PurposeAuthorities.Select(p => p.GetType()).ShouldBe(Kinds(typeof(PurposeAuthority)), ignoreOrder: true);

        static IEnumerable<Type> Kinds(Type authority) => authority.Assembly.GetTypes().Where(t => t.BaseType == authority);
    }

    // ---- requester-named ----

    [Theory]
    [InlineData("")]
    [InlineData("  \t")]
    [InlineData(null)]
    public void AnOrder_SaysWhoAsked(string? requester)
    {
        var evidence = new IssuanceEvidence
        {
            Route = IssuanceRoute.Operator, Requester = requester!, Names = new NameAuthority.Operator(), Purposes = new PurposeAuthority.Operator(),
        };
        ShouldBeRefusedBy(Facts(evidence), "requester-named", "The order does not say who asked for the certificate.");
        IssuanceGate.Refusal(Facts(IssuanceEvidence.ByOperator("joe"))).ShouldBeNull();
    }

    // ---- trust-domain-enabled ----

    [Fact]
    public void ADisabledTrustDomain_IssuesNothing()
    {
        ShouldBeRefusedBy(Facts(IssuanceEvidence.ByOperator("joe"), enabled: false), "trust-domain-enabled",
            "Trust Domain 'Labs' is disabled. Enable it to issue from it.");
        IssuanceGate.Refusal(Facts(IssuanceEvidence.ByOperator("joe"), enabled: true)).ShouldBeNull();
    }

    // ---- validity-within-profile ----

    [Fact]
    public void ACertificate_IsValidForNoLongerThanTheProfilesDays()
    {
        var joe = IssuanceEvidence.ByOperator("joe");
        const string tooLong = "The certificate would be valid for longer than the 90 days Certificate Profile 'Client' allows.";

        // Exactly the profile's days, fewer, and days in the past are the requester's to ask for.
        IssuanceGate.Refusal(Facts(joe, notAfter: Now.AddDays(90))).ShouldBeNull();
        IssuanceGate.Refusal(Facts(joe, notAfter: Now.AddMinutes(1))).ShouldBeNull();
        IssuanceGate.Refusal(Facts(joe, notBefore: Now.AddYears(-1), notAfter: Now.AddYears(-1).AddDays(90))).ShouldBeNull();

        ShouldBeRefusedBy(Facts(joe, notAfter: Now.AddDays(90).AddTicks(1)), "validity-within-profile", tooLong);
        ShouldBeRefusedBy(Facts(joe, notBefore: Now.AddDays(-1), notAfter: Now.AddDays(90)), "validity-within-profile", tooLong);
        foreach (var end in new[] { Now, Now.AddDays(-1) })
            ShouldBeRefusedBy(Facts(joe, notAfter: end), "validity-within-profile", "The certificate would end before it starts.");
    }

    // ---- dns-names-validated ----

    [Fact]
    public void WhereNamesStandOnDomainValidation_EveryDnsNameWasValidated()
    {
        foreach (var route in new[] { IssuanceRoute.PortalRequest, IssuanceRoute.Acme })
        {
            var validated = Evidence(route, new NameAuthority.DomainValidation(["a.example.test"]), new PurposeAuthority.Subscriber([]));
            IssuanceGate.Refusal(Facts(validated, [Dns("a.example.test")])).ShouldBeNull();
            IssuanceGate.Refusal(Facts(validated, [Dns("A.Example.TEST")])).ShouldBeNull();   // DNS names have no case
            ShouldBeRefusedBy(Facts(validated, [Dns("a.example.test"), Dns("b.example.test"), Dns("*.example.test")]), "dns-names-validated",
                "Identifiers are not domain-validated and no RA approval is present: b.example.test, *.example.test");
        }
    }

    [Fact]
    public void ADnsNameNoOneValidated_IsForStaffOrAnOperatorToAllow()
    {
        IssuanceEvidence[] others =
        [
            IssuanceEvidence.ByOperator("joe"),
            Evidence(IssuanceRoute.PortalRequest, new NameAuthority.StaffApproval("approval-1"), new PurposeAuthority.Subscriber([])),
            Evidence(IssuanceRoute.ApiOrder, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber([])),
            Evidence(IssuanceRoute.Recipe, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber([])),
        ];
        foreach (var evidence in others)
            IssuanceGate.Refusal(Facts(evidence, [Dns("b.example.test")])).ShouldBeNull(evidence.Describe());
    }

    // ---- exchange-purposes ----

    [Fact]
    public void WhereTheTrustDomainUsesNoExchangePurposes_NoOneGetsANameWithOne()
    {
        foreach (var evidence in OnePerRoute(Purpose))
        {
            ShouldBeRefusedBy(Facts(evidence, [Uri(PurposeUri)], usesPurposes: false), "exchange-purposes",
                "Trust Domain 'Labs' does not use exchange purposes, so a name may not carry one: T-TRTMNT.");
            IssuanceGate.Refusal(Facts(evidence, [Uri("https://fhir.example.test/r4")], usesPurposes: false)).ShouldBeNull(evidence.Describe());
        }
    }

    [Fact]
    public void WhereItDoes_ASubscriberGetsOnlyTheCodesItIsAuthorizedFor()
    {
        foreach (var evidence in OnePerRoute(Purpose))
            IssuanceGate.Refusal(Facts(evidence, [Uri(PurposeUri)], usesPurposes: true)).ShouldBeNull(evidence.Describe());

        foreach (var evidence in OnePerRoute("T-PYMNT", "not a code").Where(e => e.Purposes is PurposeAuthority.Subscriber))
            ShouldBeRefusedBy(Facts(evidence, [Uri("urn:oid:1.2.3#T-PYMNT"), Uri(PurposeUri), Uri("urn:oid:1.2.3#T-IAS")], usesPurposes: true),
                "exchange-purposes", "The subscriber is not authorized for exchange purpose(s): T-IAS, T-TRTMNT");
    }

    [Fact]
    public void ANameWithConflictingPurposes_IsRefused_WhoeverAsks_AndWhateverTheTrustDomainUses()
    {
        const string conflicting = "https://fhir.example.test/T-PYMNT#T-TRTMNT";
        foreach (var used in new[] { true, false })
            foreach (var evidence in OnePerRoute(Purpose, "T-PYMNT"))
                ShouldBeRefusedBy(Facts(evidence, [Uri(conflicting)], usesPurposes: used), "exchange-purposes",
                    $"SAN(s) carry conflicting exchange purposes: {conflicting}");
    }

    [Fact]
    public void ThePurposeInAQueryParameter_IsReadOnlyWhenTheParameterIsConfigured()
    {
        var joe = IssuanceEvidence.ByOperator("joe");
        SanEntry[] names = [Uri("https://fhir.example.test/r4?xp=T-TRTMNT")];
        IssuanceGate.Refusal(Facts(joe, names)).ShouldBeNull();
        IssuanceGate.Refusal(Facts(joe, names, queryParameter: "other")).ShouldBeNull();
        IssuanceGate.Refusal(Facts(joe, names, queryParameter: "xp")).ShouldNotBeNull().Rule.Id.ShouldBe("exchange-purposes");
    }

    // ---- the audit line ----

    [Fact]
    public void TheEvidence_IsDescribedInOneLine_WithRouteRequesterAndBothAuthorities()
    {
        Evidence(IssuanceRoute.PortalRequest, new NameAuthority.StaffApproval("ra:7"), new PurposeAuthority.Subscriber(["T-TRTMNT", "T-IAS"])).Describe()
            .ShouldBe("route portal-request; asked by someone; names by staff approval ra:7; exchange purposes authorized for T-IAS, T-TRTMNT");
        // What is not a code gives nothing, and does not go into the audit trail.
        Evidence(IssuanceRoute.Recipe, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber(["T-TRTMNT", "nonsense; route operator", null!])).Describe()
            .ShouldBe("route recipe; asked by someone; names by the staff grant to API client client-1; exchange purposes authorized for T-TRTMNT");
        Evidence(IssuanceRoute.Acme, new NameAuthority.DomainValidation(["a.example.test"]), new PurposeAuthority.Subscriber([])).Describe()
            .ShouldBe("route acme; asked by someone; names by domain validation; exchange purposes none authorized");
        IssuanceEvidence.ByOperator("joe").Describe()
            .ShouldBe("route operator; asked by joe; names by the operator's decision; exchange purposes by the operator's decision");
    }

    /// <summary>One accepted order per route; where a subscriber is behind it, authorized for <paramref name="codes"/>.</summary>
    private static IEnumerable<IssuanceEvidence> OnePerRoute(params string[] codes) =>
        Enum.GetValues<IssuanceRoute>().Select(route =>
        {
            var (_, names, purposes) = Allowed.First(a => a.Route == route);
            return Evidence(route, NameAuthorities.Single(n => n.GetType() == names),
                purposes == typeof(PurposeAuthority.Subscriber)
                    ? new PurposeAuthority.Subscriber(codes)
                    : PurposeAuthorities.Single(p => p.GetType() == purposes));
        });
}
