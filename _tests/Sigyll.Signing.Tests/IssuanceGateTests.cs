#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Frameworks;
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
        new NameAuthority.Operator(), new NameAuthority.DomainValidation([]), new NameAuthority.StaffApproval("approval-1", ""),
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
        IssuanceEvidence evidence, IReadOnlyList<SanEntry>? names = null, bool enabled = true, bool tefca = false,
        DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, string? queryParameter = null,
        X500DistinguishedName? subject = null, bool autoIssue = true, bool raApproval = false,
        AdoptedFrameworks? frameworks = null, bool server = false) => new()
    {
        Evidence = evidence,
        TrustDomain = new TrustDomain { Name = "Labs", Enabled = enabled },
        Frameworks = frameworks ?? (tefca ? Tefca(queryParameter) : AdoptedFrameworks.None),
        Profile = new CertificateProfile
        {
            Name = "Client", CertificateType = server ? CertificateType.EndEntityServer : CertificateType.EndEntityClient, ValidityDays = 90,
            AllowAutoIssue = autoIssue, RequiresRaApproval = raApproval,
        },
        SubjectAltNames = names ?? [],
        Subject = subject ?? new X500DistinguishedName(""),
        NotBefore = notBefore ?? Now,
        NotAfter = notAfter ?? Now.AddDays(90),
    };

    /// <summary>What a trust domain that adopted TEFCA, with this query parameter set, tells the gate.</summary>
    private static AdoptedFrameworks Tefca(string? queryParameter = null) => AdoptedFrameworks.From(
    [
        (TefcaFramework.FrameworkId,
            TefcaFramework.Write(new Sigyll.Contracts.TefcaFrameworkSettings { ExchangePurposeQueryParameter = queryParameter })),
    ]);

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
            "name-types-listed", "review-honoured", "names-validated", "subject-vouched-for", "frameworks-understood",
        ]);
        IssuanceGate.Rules.ShouldAllBe(r => r.Says.Length > 0);
    }

    [Fact]
    public void EveryRuleThereIs_IsTheGatesOwn_ThenEachFrameworks()
    {
        IssuanceGate.AllRules.Select(r => r.Id).ShouldBe(
            [.. IssuanceGate.Rules.Select(r => r.Id), "exchange-purpose-listed", "exchange-purposes", "exchange-purpose-required"]);
        IssuanceGate.AllRules.Select(r => r.Id).ShouldBeUnique();
        IssuanceGate.AllRules.ShouldAllBe(r => r.Says.Length > 0);
    }

    [Fact]
    public void AnOrderPassesTheGatesOwnRules_ThenTheRulesOfTheFrameworksItsTrustDomainAdopted_AndNoOthers()
    {
        var joe = IssuanceEvidence.ByOperator("joe");

        IssuanceGate.RulesFor(Facts(joe)).Select(r => r.Id).ShouldBe(IssuanceGate.Rules.Select(r => r.Id));
        IssuanceGate.RulesFor(Facts(joe, tefca: true)).Select(r => r.Id)
            .ShouldBe([.. IssuanceGate.Rules.Select(r => r.Id), "exchange-purpose-listed", "exchange-purposes", "exchange-purpose-required"]);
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

    // ---- review-honoured ----

    [Theory]
    [InlineData(true, false, null)]
    [InlineData(false, false, "Certificate Profile 'Client' does not allow a certificate to be issued on domain validation alone.")]
    [InlineData(false, true, "Certificate Profile 'Client' requires Registration Authority approval, and none is present.")]
    [InlineData(true, true, "Certificate Profile 'Client' requires Registration Authority approval, and none is present.")]
    public void DomainValidationAlone_IsEnoughOnlyForAProfileThatAllowsIt(bool autoIssue, bool raApproval, string? why)
    {
        foreach (var route in ByDomainValidation)
        {
            var facts = Facts(Validated(route, "a.example.test"), [Dns("a.example.test")], autoIssue: autoIssue, raApproval: raApproval);
            if (why is null) IssuanceGate.Refusal(facts).ShouldBeNull();
            else ShouldBeRefusedBy(facts, "review-honoured", why);
        }

        // Where a person decided, now or when the client was given the profile, the flags say nothing.
        foreach (var evidence in OnePerRoute().Where(e => e.Names is not NameAuthority.DomainValidation))
            IssuanceGate.Refusal(Facts(evidence, [Dns("a.example.test")], autoIssue: autoIssue, raApproval: raApproval)).ShouldBeNull(evidence.Describe());
    }

    // ---- names-validated ----

    [Fact]
    public void WhereNamesStandOnDomainValidation_EveryDnsNameWasValidated()
    {
        foreach (var route in new[] { IssuanceRoute.PortalRequest, IssuanceRoute.Acme })
        {
            var validated = Evidence(route, new NameAuthority.DomainValidation(["a.example.test"]), new PurposeAuthority.Subscriber([]));
            IssuanceGate.Refusal(Facts(validated, [Dns("a.example.test")])).ShouldBeNull();
            IssuanceGate.Refusal(Facts(validated, [Dns("A.Example.TEST")])).ShouldBeNull();   // DNS names have no case
            ShouldBeRefusedBy(Facts(validated, [Dns("a.example.test"), Dns("b.example.test"), Dns("*.example.test")]), "names-validated",
                "Identifiers are not domain-validated and no RA approval is present: b.example.test, *.example.test");
        }
    }

    [Fact]
    public void WhereNamesStandOnDomainValidation_ThereAreOnlyDnsNames()
    {
        foreach (var route in ByDomainValidation)
        {
            // Not even when the portal says it validated just that value.
            var validated = Validated(route, "a.example.test", "https://a.example.test/r4", "192.0.2.1");
            ShouldBeRefusedBy(Facts(validated, [Dns("a.example.test"), Uri("https://a.example.test/r4"), new(SanType.IpAddress, "192.0.2.1")]),
                "names-validated", "Only a DNS name can be domain-validated, and no RA approval is present: Uri:https://a.example.test/r4, IpAddress:192.0.2.1");
        }
    }

    [Fact]
    public void ADnsNameNoOneValidated_IsForStaffOrAnOperatorToAllow()
    {
        IssuanceEvidence[] others =
        [
            IssuanceEvidence.ByOperator("joe"),
            Evidence(IssuanceRoute.PortalRequest, new NameAuthority.StaffApproval("approval-1", ""), new PurposeAuthority.Subscriber([])),
            Evidence(IssuanceRoute.ApiOrder, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber([])),
            Evidence(IssuanceRoute.Recipe, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber([])),
        ];
        foreach (var evidence in others)
            IssuanceGate.Refusal(Facts(evidence, [Dns("b.example.test")])).ShouldBeNull(evidence.Describe());
    }

    // ---- subject-vouched-for: domain validation ----

    public static TheoryData<string, X500DistinguishedName, bool> SubjectsOnDomainValidation() => new()
    {
        { "none", Name(), true },
        { "a validated name", Name([Cn("a.example.test")]), true },
        { "the other validated name", Name([Cn("b.example.test")]), true },
        { "a validated name in another case", Name([Cn("A.Example.TEST")]), true },
        { "a name not validated", Name([Cn("c.example.test")]), false },
        { "a validated name and more", Name([Cn("a.example.test.evil.test")]), false },
        { "a validated name, a NUL and more", Name([Cn("a.example.test\0.evil.test")]), false },
        { "an empty common name", Name([Cn("")]), false },
        { "a common name and an organization", Name([O("Some Bank")], [Cn("a.example.test")]), false },
        { "an organization", Name([O("Some Bank")]), false },
        { "a validated name as an organization", Name([O("a.example.test")]), false },
        { "two common names, both validated", Name([Cn("a.example.test")], [Cn("b.example.test")]), false },
        { "a common name and an organization in one part", Name([Cn("a.example.test"), O("Some Bank")]), false },
    };

    [Theory]
    [MemberData(nameof(SubjectsOnDomainValidation))]
    public void OnDomainValidation_TheSubjectSaysNothing_OrOneValidatedName(string what, X500DistinguishedName subject, bool issued)
    {
        foreach (var route in ByDomainValidation)
        {
            var facts = Facts(Validated(route, "a.example.test", "b.example.test"), [Dns("a.example.test"), Dns("b.example.test")], subject: subject);
            if (issued) IssuanceGate.Refusal(facts).ShouldBeNull(what);
            else ShouldBeRefusedBy(facts, "subject-vouched-for",
                $"The CSR's subject is '{subject.Name}'. Without RA approval it may be empty or one common name that is a validated DNS name.");
        }
    }

    [Fact]
    public void ASubjectThatCannotBeRead_NeedsStaff()
    {
        // A common name that is a number, not text.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("2.5.4.3");
            writer.WriteOctetString([1, 2, 3]);
        }
        var refusal = IssuanceGate.Refusal(Facts(Validated(IssuanceRoute.Acme, "a.example.test"), [Dns("a.example.test")],
            subject: new X500DistinguishedName(writer.Encode()))).ShouldNotBeNull();
        refusal.Rule.Id.ShouldBe("subject-vouched-for");
    }

    // ---- subject-vouched-for: staff approval ----

    public static TheoryData<string, X500DistinguishedName, string, bool> SubjectsStaffApproved() => new()
    {
        { "none, and none approved", Name(), "", true },
        { "none, and one approved", Name(), "CN=app", false },
        { "one, and none approved", Name([Cn("app")]), "", false },
        { "the same", Name([O("Clinic")], [Cn("app")]), "CN=app, O=Clinic", true },
        { "the same, spaced otherwise", Name([O("Clinic")], [Cn("app")]), "CN=app,O=Clinic", true },
        { "the same, with quotes", Name([O("Clinic")], [Cn("app")]), "CN=\"app\",   O=\"Clinic\"", true },
        { "the same, as printable strings", Name([O("Clinic", UniversalTagNumber.PrintableString)], [Cn("app", UniversalTagNumber.PrintableString)]), "CN=app, O=Clinic", true },
        { "the same, as BMP strings", Name([O("Clinic", UniversalTagNumber.BMPString)], [Cn("app")]), "CN=app, O=Clinic", true },
        { "the same, by OID", Name([O("Clinic")], [Cn("app")]), "OID.2.5.4.3=app, OID.2.5.4.10=Clinic", true },
        { "the parts in another order", Name([O("Clinic")], [Cn("app")]), "O=Clinic, CN=app", false },
        { "another value", Name([O("Clinic")], [Cn("app")]), "CN=app, O=Some Bank", false },
        { "a value in another case", Name([O("Clinic")], [Cn("app")]), "CN=app, O=CLINIC", false },
        { "a part fewer than approved", Name([Cn("app")]), "CN=app, O=Clinic", false },
        { "a part more than approved", Name([O("Some Bank")], [Cn("app")]), "CN=app", false },
        { "a value that reads like two parts", Name([Cn("app, O=Clinic")]), "CN=app, O=Clinic", false },
        // Read back as one part only where the platform reads "+" in a written name that way (Windows does, Linux does
        // not); elsewhere such a subject is refused, which errs on the side of not issuing.
        { "two attributes in one part", Name([Cn("app"), O("Clinic")]), "CN=app + O=Clinic", ReadsPlusAsOnePart },
        { "two attributes in one part, approved as two", Name([Cn("app"), O("Clinic")]), "CN=app, O=Clinic", false },
        { "two attributes in one part, one of them another", Name([Cn("app"), O("Some Bank")]), "CN=app + O=Clinic", false },
    };

    private static bool ReadsPlusAsOnePart =>
        new X500DistinguishedName("CN=app + O=Clinic").EnumerateRelativeDistinguishedNames().First().HasMultipleElements;

    [Theory]
    [MemberData(nameof(SubjectsStaffApproved))]
    public void OnStaffApproval_TheSubjectIsTheOneApproved(string what, X500DistinguishedName subject, string approved, bool issued)
    {
        // The names do not matter: staff may approve any.
        var facts = Facts(Approved(approved), [Dns("no-one-validated.example.test")], subject: subject);
        if (issued) IssuanceGate.Refusal(facts).ShouldBeNull(what);
        else ShouldBeRefusedBy(facts, "subject-vouched-for",
            $"The CSR's subject is '{subject.Name}', and staff approved '{new X500DistinguishedName(approved).Name}'.");
    }

    /// <summary>The portal sends the subject as .NET prints it, so what it prints must read back as the same subject.</summary>
    [Fact]
    public void ASubject_ReadsBackTheSame_FromTheTextThePortalSends()
    {
        string[] awkward = ["Acme, Inc.", "Acme \"X\" Inc", "A+B", "a=b", "#1 Clinic", "a;b", "a\\b", " lead", "trail ", "O'Brien <x>",
            "Cl\u00ednica \u00d1and\u00fa", "x, O=Good", "Two  spaces"];
        X500DistinguishedName[] subjects =
        [
            .. awkward.Select(value => Name([O(value)], [Cn("app")])),
            // Email address, serial number, user id, domain component, organization identifier, state.
            .. new[] { "1.2.840.113549.1.9.1", "2.5.4.5", "0.9.2342.19200300.100.1.1", "0.9.2342.19200300.100.1.25", "2.5.4.97", "2.5.4.8" }
                .Select(oid => Name([(oid, "value", UniversalTagNumber.UTF8String)], [Cn("app")])),
        ];
        foreach (var subject in subjects)
            IssuanceGate.Refusal(Facts(Approved(subject.Name), subject: subject)).ShouldBeNull(subject.Name);
    }

    [Fact]
    public void AnApprovedSubjectThatCannotBeRead_ApprovesNothing()
    {
        foreach (var unreadable in new[] { "not a name", "CN=app, nonsense" })
            foreach (var subject in new[] { Name(), Name([Cn("app")]) })
                ShouldBeRefusedBy(Facts(Approved(unreadable), subject: subject), "subject-vouched-for",
                    "The subject staff approved could not be read as an X.500 name.");
    }

    [Fact]
    public void TheSubject_IsAnOperatorsOrAnApiClientsOwn()
    {
        foreach (var evidence in OnePerRoute().Where(e => e.Names is NameAuthority.Operator or NameAuthority.StaffGrant))
            IssuanceGate.Refusal(Facts(evidence, subject: Name([O("Clinic")], [Cn("app")]))).ShouldBeNull(evidence.Describe());
    }

    // ---- exchange-purposes ----

    [Fact]
    public void WhereTheTrustDomainHasNotAdoptedTefca_ANameIsNotReadForAnExchangePurpose()
    {
        const string conflicting = "https://fhir.example.test/T-PYMNT#T-TRTMNT";
        // Nobody here is authorized for anything, and the names carry a purpose, two that conflict, and none.
        foreach (var evidence in WithAnyName())
            foreach (var name in new[] { PurposeUri, conflicting, "https://fhir.example.test/r4" })
                IssuanceGate.Refusal(Facts(evidence, [Uri(name)])).ShouldBeNull($"{evidence.Describe()}; {name}");
    }

    [Fact]
    public void WhereItHas_ASubscriberGetsOnlyTheCodesItIsAuthorizedFor()
    {
        foreach (var evidence in WithAnyName(Purpose))
            IssuanceGate.Refusal(Facts(evidence, [Uri(PurposeUri)], tefca: true)).ShouldBeNull(evidence.Describe());

        foreach (var evidence in WithAnyName("T-PYMNT", "not a code").Where(e => e.Purposes is PurposeAuthority.Subscriber))
            ShouldBeRefusedBy(Facts(evidence, [Uri("urn:oid:1.2.3#T-PYMNT"), Uri(PurposeUri), Uri("urn:oid:1.2.3#T-IAS")], tefca: true),
                "exchange-purposes", "The subscriber is not authorized for exchange purpose(s): T-IAS, T-TRTMNT");

        // An operator's own order is the operator's decision.
        IssuanceGate.Refusal(Facts(IssuanceEvidence.ByOperator("joe"), [Uri(PurposeUri)], tefca: true)).ShouldBeNull();
    }

    [Fact]
    public void WhereItHas_ANameWithConflictingPurposes_IsRefused_WhoeverAsks()
    {
        const string conflicting = "https://fhir.example.test/T-PYMNT#T-TRTMNT";
        foreach (var evidence in WithAnyName(Purpose, "T-PYMNT"))
            ShouldBeRefusedBy(Facts(evidence, [Uri(conflicting)], tefca: true), "exchange-purposes",
                $"SAN(s) carry conflicting exchange purposes: {conflicting}");
    }

    [Fact]
    public void ThePurposeInAQueryParameter_IsReadOnlyWhenTheTrustDomainsTefcaSettingsNameTheParameter()
    {
        var client = Evidence(IssuanceRoute.ApiOrder, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber([]));
        SanEntry[] names = [Uri("https://fhir.example.test/r4?xp=T-TRTMNT")];
        IssuanceGate.Refusal(Facts(client, names)).ShouldBeNull();
        // Not read, so a server's certificate passes and a client's has no purpose.
        IssuanceGate.Refusal(Facts(client, names, tefca: true, server: true)).ShouldBeNull();
        IssuanceGate.Refusal(Facts(client, names, tefca: true, queryParameter: "other", server: true)).ShouldBeNull();
        ShouldBeRefusedBy(Facts(client, names, tefca: true), "exchange-purpose-required",
            "A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does. " +
            "Add a code such as T-TRTMNT as the fragment or the last path segment of a URI name.");
        ShouldBeRefusedBy(Facts(client, names, tefca: true, queryParameter: "other"), "exchange-purpose-required",
            "A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does. " +
            "Add a code such as T-TRTMNT as the fragment, the last path segment or the 'other' query parameter of a URI name.");
        ShouldBeRefusedBy(Facts(client, names, tefca: true, queryParameter: "xp"), "exchange-purposes",
            "The subscriber is not authorized for exchange purpose(s): T-TRTMNT");
    }

    // ---- exchange-purpose-listed and exchange-purpose-required ----

    [Fact]
    public void WhereItHas_ACodeTefcaDoesNotList_IsRefused_WhoeverAsks_OnAnyCertificate()
    {
        foreach (var evidence in WithAnyName("T-NOTONE", Purpose))
            foreach (var server in new[] { false, true })
                ShouldBeRefusedBy(Facts(evidence, [Uri("urn:oid:1.2.3#T-NOTONE"), Uri(PurposeUri), Uri("https://fhir.example.test/T-ALSONOT")], tefca: true, server: server),
                    "exchange-purpose-listed", "Not a TEFCA exchange purpose: T-ALSONOT, T-NOTONE. A name may carry only a code on TEFCA's list.");

        foreach (var code in Sigyll.Contracts.ExchangePurposeSan.ListedCodes)
            IssuanceGate.Refusal(Facts(IssuanceEvidence.ByOperator("joe"), [Uri($"urn:oid:1.2.3#{code}")], tefca: true)).ShouldBeNull(code);
    }

    [Fact]
    public void WhereItHas_AClientCertificateWithNoExchangePurpose_IsRefused_WhoeverAsks()
    {
        foreach (var evidence in WithAnyName(Purpose))
            foreach (var names in new SanEntry[][] { [], [Uri("https://fhir.example.test/r4")], [Dns("fhir.example.test")] })
            {
                // An ACME order's or a domain-validated request's names are refused before this for what they are.
                if (evidence.Names is NameAuthority.DomainValidation && names.Any(n => n.Type == SanType.Uri)) continue;
                var facts = Facts(evidence, names, tefca: true);
                if (IssuanceGate.Refusal(facts) is { Rule.Id: "names-validated" }) continue;
                ShouldBeRefusedBy(facts, "exchange-purpose-required",
                    "A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does. " +
                    "Add a code such as T-TRTMNT as the fragment or the last path segment of a URI name.");
            }

        // One name with a purpose is enough, beside others with none; and a server's certificate needs none.
        var joe = IssuanceEvidence.ByOperator("joe");
        IssuanceGate.Refusal(Facts(joe, [Uri("https://fhir.example.test/r4"), Uri(PurposeUri), Dns("fhir.example.test")], tefca: true)).ShouldBeNull();
        IssuanceGate.Refusal(Facts(joe, [Uri("https://fhir.example.test/r4")], tefca: true, server: true)).ShouldBeNull();
        IssuanceGate.Refusal(Facts(joe, [Uri("https://fhir.example.test/r4")])).ShouldBeNull();
    }

    // ---- frameworks-understood ----

    [Fact]
    public void AnAdoptedFrameworkThisSigyllDoesNotKnow_RefusesEveryOrder_NotJustTheOnesItsRulesWouldTouch()
    {
        var adopted = AdoptedFrameworks.From([(TefcaFramework.FrameworkId, "{}"), ("from-a-newer-sigyll", "{}")]);
        adopted.Known.Select(a => a.Framework.Id).ShouldBe(["tefca"]);

        foreach (var evidence in WithAnyName(Purpose))
            ShouldBeRefusedBy(Facts(evidence, [Uri("https://fhir.example.test/r4")], frameworks: adopted), "frameworks-understood",
                "Trust Domain 'Labs' cannot issue: It adopted a framework this Sigyll does not know ('from-a-newer-sigyll'); " +
                "a newer Sigyll may have set it. An Admin can put it right under Frameworks in the trust domain's editor.");
    }

    [Theory]
    [InlineData("""{"exchangePurposeQueryParameter":"a b"}""")]
    [InlineData("""{"aSettingFromANewerSigyll":true}""")]
    [InlineData("not json")]
    public void AnAdoptedFrameworkWhoseSettingsCannotBeRead_RefusesEveryOrder(string settings)
    {
        var adopted = AdoptedFrameworks.From([(TefcaFramework.FrameworkId, settings)]);
        adopted.Known.ShouldBeEmpty();

        IssuanceGate.Refusal(Facts(IssuanceEvidence.ByOperator("joe"), [Uri("https://fhir.example.test/r4")], frameworks: adopted))
            .ShouldNotBeNull().Rule.Id.ShouldBe("frameworks-understood");
    }

    // ---- the audit line ----

    [Fact]
    public void TheEvidence_IsDescribedInOneLine_WithRouteRequesterAndBothAuthorities()
    {
        Evidence(IssuanceRoute.PortalRequest, new NameAuthority.StaffApproval("ra:7", "CN=app"), new PurposeAuthority.Subscriber(["T-TRTMNT", "T-IAS"])).Describe()
            .ShouldBe("route portal-request; asked by someone; names by staff approval ra:7; exchange purposes authorized for T-IAS, T-TRTMNT");
        // What is not a code gives nothing, and does not go into the audit trail.
        Evidence(IssuanceRoute.Recipe, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber(["T-TRTMNT", "nonsense; route operator", null!])).Describe()
            .ShouldBe("route recipe; asked by someone; names by the staff grant to API client client-1; exchange purposes authorized for T-TRTMNT");
        Evidence(IssuanceRoute.Acme, new NameAuthority.DomainValidation(["a.example.test"]), new PurposeAuthority.Subscriber([])).Describe()
            .ShouldBe("route acme; asked by someone; names by domain validation; exchange purposes none authorized");
        IssuanceEvidence.ByOperator("joe").Describe()
            .ShouldBe("route operator; asked by joe; names by the operator's decision; exchange purposes by the operator's decision");
    }

    /// <summary>The routes that may stand on domain validation.</summary>
    private static readonly IssuanceRoute[] ByDomainValidation =
        [.. Allowed.Where(a => a.Names == typeof(NameAuthority.DomainValidation)).Select(a => a.Route)];

    private static IssuanceEvidence Validated(IssuanceRoute route, params string[] dnsNames) =>
        Evidence(route, new NameAuthority.DomainValidation(dnsNames), new PurposeAuthority.Subscriber([]));

    private static IssuanceEvidence Approved(string subject) =>
        Evidence(IssuanceRoute.PortalRequest, new NameAuthority.StaffApproval("approval-1", subject), new PurposeAuthority.Subscriber([]));

    private static (string Oid, string Value, UniversalTagNumber Type) Cn(string value, UniversalTagNumber type = UniversalTagNumber.UTF8String) => ("2.5.4.3", value, type);
    private static (string Oid, string Value, UniversalTagNumber Type) O(string value, UniversalTagNumber type = UniversalTagNumber.UTF8String) => ("2.5.4.10", value, type);

    /// <summary>A subject as a CSR carries it: its parts in the order they are encoded, which .NET prints last first.</summary>
    private static X500DistinguishedName Name(params (string Oid, string Value, UniversalTagNumber Type)[][] parts)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
            foreach (var part in parts)
                using (writer.PushSetOf())
                    foreach (var (oid, value, type) in part)
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(oid);
                            writer.WriteCharacterString(type, value);
                        }
        return new X500DistinguishedName(writer.Encode());
    }

    /// <summary>
    /// One accepted order per route whose names may be of any type, which leaves out the ones on domain validation;
    /// where a subscriber is behind it, authorized for <paramref name="codes"/>.
    /// </summary>
    private static IEnumerable<IssuanceEvidence> WithAnyName(params string[] codes) =>
        OnePerRoute(codes).Where(e => e.Names is not NameAuthority.DomainValidation)
            .Append(Evidence(IssuanceRoute.PortalRequest, new NameAuthority.StaffApproval("approval-1", ""), new PurposeAuthority.Subscriber(codes)));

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
