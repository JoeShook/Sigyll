#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Recipes;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Every way an end-entity certificate is asked for, through the services that issue it: each is held to the rules
/// of the issuance gate, and issues when the order passes them.
/// </summary>
public partial class IssuanceRoutesTests
{
    private const string Password = "routes-test-pw";
    private const string TrustDomainId = "td_routes";
    private const string ProfileId = "prof_routes-client";
    private const string PlainName = "https://fhir.example.test/r4";
    private const string PurposeName = "https://fhir.example.test/r4/T-TRTMNT";

    private const string NotAuthorized = "The subscriber is not authorized for exchange purpose(s): T-TRTMNT";
    private const string TooLong = "The certificate would be valid for longer than the 90 days Certificate Profile 'Client' allows.";

    private readonly TestDbContextFactory _dbFactory = new();
    private int _trustDomainId, _profileId, _rootProfileId, _caId;

    /// <summary>The id orders name their trust domain by: the seeded one's, until another is added.</summary>
    private string _trustDomainPublicId = TrustDomainId;

    private static IOperatorContext Portal => TestOperators.With(Permission.IssueFromRa, Permission.RevokeFromRa);

    public static TheoryData<IssuanceRoute> EveryRoute => [.. Enum.GetValues<IssuanceRoute>()];

    /// <summary>The routes that reach the core as a CSR with evidence.</summary>
    public static TheoryData<IssuanceRoute> EveryPortalRoute => [.. Enum.GetValues<IssuanceRoute>().Where(r => r != IssuanceRoute.Operator)];

    /// <summary>The routes whose names may be URIs: every one but ACME, which stands on domain validation.</summary>
    public static TheoryData<IssuanceRoute> EveryRouteThatTakesUris => [.. Enum.GetValues<IssuanceRoute>().Where(r => r != IssuanceRoute.Acme)];

    /// <summary>A name the route may ask for.</summary>
    private static string NameFor(IssuanceRoute route) => route == IssuanceRoute.Acme ? TestEvidence.AcmeName : PlainName;

    private sealed record Outcome(bool Success, bool Refused, string? Error);

    // ---- every route ----

    [Theory]
    [MemberData(nameof(EveryRoute))]
    public async Task AnOrderThatPassesTheRules_IsIssued(IssuanceRoute route)
    {
        await SeedAsync();

        (await AskAsync(route, NameFor(route))).ShouldBe(new Outcome(true, false, null));

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(1);
    }

    [Theory]
    [MemberData(nameof(EveryRoute))]
    public async Task ADisabledTrustDomain_IssuesNothing(IssuanceRoute route)
    {
        await SeedAsync();
        await ChangeAsync(t => t.Enabled = false);

        var outcome = await AskAsync(route, NameFor(route));

        outcome.Success.ShouldBeFalse();
        // The services for API clients look the trust domain up by its id among the enabled ones, so they never get as far as the gate.
        if (route is IssuanceRoute.ApiOrder or IssuanceRoute.ApiRenewal or IssuanceRoute.Recipe)
            outcome.Error.ShouldBe($"Unknown or disabled trust domain '{TrustDomainId}'.");
        else
            outcome.ShouldBe(new Outcome(false, true, "Trust Domain 'Routes' is disabled. Enable it to issue from it."));
        await NothingIsIssuedAsync();
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task ANameWithAnExchangePurpose_IsIssuedUnread_WhereTheTrustDomainHasNotAdoptedTefca(IssuanceRoute route)
    {
        await SeedAsync();

        // Nobody is authorized for the code; here the name is not read for one.
        (await AskAsync(route, PurposeName)).ShouldBe(new Outcome(true, false, null));
    }

    [Theory]
    [MemberData(nameof(EveryRoute))]
    public async Task ATrustDomainThatAdoptedAFrameworkThisSigyllDoesNotKnow_IssuesNothing(IssuanceRoute route)
    {
        await SeedAsync();
        await AdoptAsync("from-a-newer-sigyll", "{}");

        var outcome = await AskAsync(route, NameFor(route));

        (outcome.Success, outcome.Refused).ShouldBe((false, true));
        outcome.Error!.ShouldStartWith("Trust Domain 'Routes' cannot issue: It adopted a framework this Sigyll does not know ('from-a-newer-sigyll')");
        await NothingIsIssuedAsync();
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task ANameWithConflictingPurposes_IsRefused_WhereTheTrustDomainAdoptedTefca(IssuanceRoute route)
    {
        await SeedAsync(tefca: true);
        const string conflicting = "https://fhir.example.test/T-PYMNT#T-TRTMNT";

        (await AskAsync(route, conflicting, "T-PYMNT", "T-TRTMNT"))
            .ShouldBe(new Outcome(false, true, $"SAN(s) carry conflicting exchange purposes: {conflicting}"));
        await NothingIsIssuedAsync();
    }

    [Theory]
    [InlineData(IssuanceRoute.PortalRequest)]
    [InlineData(IssuanceRoute.ApiOrder)]
    [InlineData(IssuanceRoute.ApiRenewal)]
    [InlineData(IssuanceRoute.Recipe)]
    public async Task ASubscriber_GetsANameWithAnExchangePurpose_OnlyWhenAuthorizedForTheCode(IssuanceRoute route)
    {
        await SeedAsync(tefca: true);

        // None is what the portal sends for an app that acts for no organization.
        (await AskAsync(route, PurposeName)).ShouldBe(new Outcome(false, true, NotAuthorized));
        (await AskAsync(route, PurposeName, "T-PYMNT")).ShouldBe(new Outcome(false, true, NotAuthorized));
        await NothingIsIssuedAsync();

        (await AskAsync(route, PurposeName, "T-PYMNT", "T-TRTMNT")).ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task AnOperator_MayUseANameWithAnExchangePurpose_WhereTheTrustDomainDoes()
    {
        await SeedAsync(tefca: true);

        (await AskAsync(IssuanceRoute.Operator, PurposeName)).ShouldBe(new Outcome(true, false, null));
    }

    [Theory]
    [InlineData("https://fhir.example.test/r4/T-TRTMNT")]
    [InlineData("https://fhir.example.test/r4#T-TRTMNT")]
    public async Task ARecipeRun_WithANameTheClientIsNotAuthorizedFor_MakesNothing_AlsoNotItsFaultyCertificates(string name)
    {
        await SeedAsync(tefca: true);
        // The name of a certificate that is wrong on purpose gets its label added, which no longer reads as a code.
        await SaveRecipeAsync(fault: "expired", alsoAGoodOne: true);

        var refused = await RunRecipeAsync(name);

        (refused.Success, refused.Refused, refused.NamesRefused, refused.Error).ShouldBe((false, true, true, NotAuthorized));
        refused.Entries.ShouldBeEmpty();
        await NothingIsIssuedAsync();
        await using var db = _dbFactory.CreateDbContext();
        var onRecord = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.RecipeRun);
        onRecord.Succeeded.ShouldBeFalse();
        onRecord.Detail!.ShouldContain(NotAuthorized);
        onRecord.Detail!.ShouldContain("client-1");

        var made = await RunRecipeAsync(name, authorizedCodes: "T-TRTMNT");
        made.Entries.Select(e => (e.Label, e.Certificate.Success, e.Certificate.Error)).ShouldBe([("client", true, null), ("good", true, null)]);
    }

    [Fact]
    public async Task ACertificateOfARecipe_IsRenewed_OnlyWhileTheClientIsAuthorizedForItsName()
    {
        await SeedAsync(tefca: true);
        await SaveRecipeAsync();

        foreach (var codes in new string[][] { [], ["T-PYMNT"] })
        {
            var refused = await RunRecipeAsync(PurposeName, onlyEntry: "client", codes);
            (refused.Success, refused.Refused, refused.NamesRefused, refused.Error).ShouldBe((false, true, true, NotAuthorized));
        }
        await NothingIsIssuedAsync();

        ToOutcome((await RunRecipeAsync(PurposeName, onlyEntry: "client", "T-TRTMNT")).Entries.ShouldHaveSingleItem().Certificate)
            .ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task ARecipeRun_WithoutAnApiClient_OrWithoutTheClientsPurposes_IsNotTaken()
    {
        await SeedAsync(tefca: true);
        await SaveRecipeAsync();
        foreach (var client in new[] { null, "", " " })
        {
            var noClient = await RunRecipeAsync(PlainName, change: r => r.ClientRef = client!);
            (noClient.Success, noClient.Refused, noClient.Error).ShouldBe((false, false, "The run does not say which API client it is for (clientRef)."));
            var noClientId = await RunRecipeAsync(PlainName, change: r => r.ClientId = client!);
            (noClientId.Success, noClientId.Refused, noClientId.Error).ShouldBe((false, false, "The run does not say which API client it is for (clientId)."));
        }
        var noPurposes = await RunRecipeAsync(PlainName, change: r => r.AuthorizedExchangePurposes = null);
        (noPurposes.Success, noPurposes.Refused).ShouldBe((false, false));
        noPurposes.Error!.ShouldContain("authorizedExchangePurposes");
        await NothingIsIssuedAsync();
    }

    // ---- how long ----

    [Fact]
    public async Task AnOperatorsEndEntityCertificate_IsHeldToTheProfilesDays()
    {
        await SeedAsync();
        var start = DateTimeOffset.UtcNow;

        var request = OperatorRequest(PlainName);
        (request.NotBefore, request.NotAfter) = (start, start.AddDays(91));
        ToOutcome(await Core().IssueCertificateAsync(request)).ShouldBe(new Outcome(false, true, TooLong));

        // Only an end given: the certificate starts now.
        (request.NotBefore, request.NotAfter) = (null, start.AddDays(91));
        ToOutcome(await Core().IssueCertificateAsync(request)).ShouldBe(new Outcome(false, true, TooLong));

        (request.NotBefore, request.NotAfter) = (start, start.AddDays(-1));
        ToOutcome(await Core().IssueCertificateAsync(request)).ShouldBe(new Outcome(false, true, "The certificate would end before it starts."));
        await NothingIsIssuedAsync();

        // The dates the admin page fills in: from now, for exactly the profile's days.
        (request.NotBefore, request.NotAfter) = (start, start.AddDays(90));
        ToOutcome(await Core().IssueCertificateAsync(request)).ShouldBe(new Outcome(true, false, null));

        await using var db = _dbFactory.CreateDbContext();
        (await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CertificateIssued && !e.Succeeded && e.Detail!.Contains(TooLong))).ShouldBe(2);
    }

    [Theory]
    [MemberData(nameof(EveryPortalRoute))]
    public async Task AnOrderThatReachesTheCore_IsHeldToTheProfilesDays(IssuanceRoute route)
    {
        await SeedAsync();
        var start = DateTimeOffset.UtcNow;

        var tooLong = CsrRequest(TestEvidence.For(route), NameFor(route));
        (tooLong.NotBefore, tooLong.NotAfter) = (start, start.AddDays(91));
        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(tooLong)).ShouldBe(new Outcome(false, true, TooLong));

        var asLongAsAllowed = CsrRequest(TestEvidence.For(route), NameFor(route));
        (asLongAsAllowed.NotBefore, asLongAsAllowed.NotAfter) = (start, start.AddDays(90));
        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(asLongAsAllowed)).ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task ARecipesDates_AreHeldToTheProfileAsItIsNow()
    {
        await SeedAsync();
        await SaveRecipeAsync(validityDays: 60, fault: "expired");
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId)).ValidityDays = 30;
            await db.SaveChangesAsync();
        }

        ToOutcome((await RunRecipeAsync(PlainName)).Entries.Single().Certificate).ShouldBe(new Outcome(false, true,
            "The certificate would be valid for longer than the 30 days Certificate Profile 'Client' allows."));
        await NothingIsIssuedAsync();
    }

    // ---- who asked, and on whose word ----

    [Theory]
    [MemberData(nameof(EveryPortalRoute))]
    public async Task AnOrder_SaysWhoAsked(IssuanceRoute route)
    {
        await SeedAsync();
        var known = TestEvidence.For(route);
        var unnamed = new IssuanceEvidence { Route = route, Requester = " ", Names = known.Names, Purposes = known.Purposes };

        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(unnamed, PlainName)))
            .ShouldBe(new Outcome(false, true, "The order does not say who asked for the certificate."));
        await NothingIsIssuedAsync();
    }

    [Fact]
    public async Task AnOrderWithoutAnApiClient_OrWithoutTheClientsPurposes_IsNotTaken()
    {
        await SeedAsync(tefca: true);
        foreach (var renewal in new[] { false, true })
        {
            var noClient = Order(PlainName, renewal);
            noClient.ClientRef = " ";
            ToOutcome(await Orders().IssueAsync(noClient)).ShouldBe(new Outcome(false, false, "The order does not say which API client it is for (clientRef)."));
            var noClientId = Order(PlainName, renewal);
            noClientId.ClientId = " ";
            ToOutcome(await Orders().IssueAsync(noClientId)).ShouldBe(new Outcome(false, false, "The order does not say which API client it is for (clientId)."));

            var noPurposes = Order(PlainName, renewal);
            noPurposes.AuthorizedExchangePurposes = null;
            var refused = ToOutcome(await Orders().IssueAsync(noPurposes));
            (refused.Success, refused.Refused).ShouldBe((false, false));
            refused.Error!.ShouldContain("authorizedExchangePurposes");
        }
        await NothingIsIssuedAsync();
    }

    [Theory]
    [MemberData(nameof(EveryPortalRoute))]
    public async Task EvidenceOfAnotherRoute_IsRefusedByTheCore(IssuanceRoute route)
    {
        await SeedAsync();
        // The operator's word, borrowed by an order that is not an operator's.
        var borrowed = new IssuanceEvidence
        {
            Route = route, Requester = "someone", Names = new NameAuthority.Operator(), Purposes = new PurposeAuthority.Operator(),
        };

        var outcome = ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(borrowed, PlainName)));

        outcome.Refused.ShouldBeTrue();
        outcome.Error!.ShouldContain($"An order by the {IssuanceEvidence.RouteName(route)} route cannot have its names taken by the operator's decision");
        await NothingIsIssuedAsync();
    }

    [Theory]
    [InlineData(IssuanceRoute.PortalRequest)]
    [InlineData(IssuanceRoute.Acme)]
    public async Task ADnsNameNoOneValidated_IsRefused(IssuanceRoute route)
    {
        await SeedAsync();
        IssuanceEvidence Evidence() => route == IssuanceRoute.Acme ? TestEvidence.Acme(["a.example.test"]) : TestEvidence.Validated("a.example.test");

        var request = CsrRequest(Evidence(), "a.example.test");
        request.SubjectAltNames = [new SanEntry(SanType.Dns, "a.example.test"), new SanEntry(SanType.Dns, "b.example.test")];
        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(request)).ShouldBe(new Outcome(false, true,
            "Identifiers are not domain-validated and no RA approval is present: b.example.test"));
        await NothingIsIssuedAsync();

        request = CsrRequest(Evidence(), "a.example.test");
        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(request)).ShouldBe(new Outcome(true, false, null));
    }

    // ---- the profile's review ----

    [Theory]
    [InlineData(IssuanceRoute.PortalRequest, false, false)]
    [InlineData(IssuanceRoute.PortalRequest, true, true)]
    [InlineData(IssuanceRoute.Acme, false, false)]
    [InlineData(IssuanceRoute.Acme, true, true)]
    [InlineData(IssuanceRoute.Acme, false, true)]
    public async Task DomainValidationAlone_DoesNotIssue_FromAProfileThatWantsMore(IssuanceRoute route, bool autoIssue, bool raApproval)
    {
        await SeedAsync();
        await ChangeProfileAsync(p => (p.AllowAutoIssue, p.RequiresRaApproval) = (autoIssue, raApproval));

        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(OnDomainValidation(route), "a.example.test"))).ShouldBe(new Outcome(false, true,
            raApproval ? "Certificate Profile 'Client' requires Registration Authority approval, and none is present."
                : "Certificate Profile 'Client' does not allow a certificate to be issued on domain validation alone."));
        await NothingIsIssuedAsync();

        await ChangeProfileAsync(p => (p.AllowAutoIssue, p.RequiresRaApproval) = (true, false));
        ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(OnDomainValidation(route), "a.example.test"))).ShouldBe(new Outcome(true, false, null));
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task EveryOtherRoute_IssuesFromAProfileThatWantsReview(IssuanceRoute route)
    {
        await SeedAsync();
        await ChangeProfileAsync(p => (p.AllowAutoIssue, p.RequiresRaApproval) = (false, true));

        (await AskAsync(route, PlainName)).ShouldBe(new Outcome(true, false, null));
    }

    // ---- the subject ----

    [Theory]
    [InlineData(IssuanceRoute.PortalRequest)]
    [InlineData(IssuanceRoute.Acme)]
    public async Task OnDomainValidation_TheCsrsSubjectSaysNoMoreThanWasValidated(IssuanceRoute route)
    {
        await SeedAsync();
        foreach (var subject in new[] { "CN=a.example.test, O=Some Bank", "O=Some Bank", "CN=b.example.test", "CN=a.example.test, CN=b.example.test" })
            ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(OnDomainValidation(route), "a.example.test", subject))).ShouldBe(new Outcome(false, true,
                $"The CSR's subject is '{subject}'. Without RA approval it may be empty or one common name that is a validated DNS name."));
        await NothingIsIssuedAsync();

        foreach (var subject in new[] { "", "CN=a.example.test", "CN=A.EXAMPLE.TEST" })
        {
            var issued = await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(OnDomainValidation(route), "a.example.test", subject));
            issued.Success.ShouldBeTrue(issued.Error);
            using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
            certificate.Subject.ShouldBe(subject);
        }
    }

    [Fact]
    public async Task AnApprovedRequest_IsIssuedOnlyWithTheSubjectStaffApproved()
    {
        await SeedAsync();
        const string csrSubject = "CN=app, O=Some Bank";
        Task<CsrIssuanceResult> AskAsync(string approved) =>
            Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(TestEvidence.StaffApprovedFor(approved), PlainName, csrSubject));

        foreach (var approved in new[] { "CN=app, O=Clinic", "CN=app", "" })
            ToOutcome(await AskAsync(approved)).ShouldBe(new Outcome(false, true, $"The CSR's subject is '{csrSubject}', and staff approved '{approved}'."));
        ToOutcome(await AskAsync("not a name")).ShouldBe(new Outcome(false, true, "The subject staff approved could not be read as an X.500 name."));
        await NothingIsIssuedAsync();

        ToOutcome(await AskAsync("CN=\"app\",O=Some Bank")).ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task AnApiClientsCsr_KeepsItsOwnSubject()
    {
        await SeedAsync();
        var order = Order(PlainName);
        (order.KeyAlgorithm, order.P12Password) = (null, null);
        order.CsrPem = CsrRequest(TestEvidence.StaffApproved(), PlainName, "CN=app, O=Clinic").CsrPem;

        var issued = await Orders().IssueAsync(order);

        issued.Success.ShouldBeTrue(issued.Error);
        issued.Subject.ShouldBe("CN=app, O=Clinic");
    }

    [Theory]
    [InlineData("CN=app, O=Clinic")]
    [InlineData("emailAddress=pki@example.test, CN=app")]   // as openssl prints them
    [InlineData("UID=app-1, CN=app")]
    public async Task AnOperator_SaysTheSubject_AlsoTheWayOpensslPrintsIt(string subject)
    {
        await SeedAsync();
        var request = OperatorRequest(PlainName);
        request.SubjectDn = subject;

        ToOutcome(await Core().IssueCertificateAsync(request)).ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task AnOperatorsSubjectThatIsNotAName_IsAMistake_NotARefusal()
    {
        await SeedAsync();
        var request = OperatorRequest(PlainName);
        request.SubjectDn = "not a name";

        var outcome = ToOutcome(await Core().IssueCertificateAsync(request));

        (outcome.Success, outcome.Refused).ShouldBe((false, false));
        outcome.Error!.ShouldStartWith("The subject is not a valid X.500 name: ");
    }

    [Fact]
    public async Task ThePurposeInAQueryParameter_CountsWhereTheTrustDomainsTefcaSettingsNameTheParameter()
    {
        await SeedAsync(tefca: true, queryParameter: "xp");
        const string name = "https://fhir.example.test/r4?xp=T-TRTMNT";

        ToOutcome(await Core().IssueCertificateFromCsrAsync(CsrRequest(TestEvidence.StaffApproved(), name)))
            .ShouldBe(new Outcome(false, true, "The subscriber is not authorized for exchange purpose(s): T-TRTMNT"));
        await NothingIsIssuedAsync();
        ToOutcome(await Core().IssueCertificateFromCsrAsync(CsrRequest(TestEvidence.StaffApproved("T-TRTMNT"), name)))
            .ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task ThePurposeInAQueryParameter_IsNotRead_WhereTheTrustDomainsTefcaSettingsNameNone()
    {
        await SeedAsync(tefca: true, server: true);

        ToOutcome(await Core().IssueCertificateFromCsrAsync(CsrRequest(TestEvidence.StaffApproved(), "https://fhir.example.test/r4?xp=T-TRTMNT")))
            .ShouldBe(new Outcome(true, false, null));
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task WhereTefcaIsFollowed_AClientCertificate_CarriesAListedExchangePurpose_WhoeverAsks(IssuanceRoute route)
    {
        const string required = "A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does. " +
            "Add a code such as T-TRTMNT as the fragment or the last path segment of a URI name.";
        const string unlisted = "https://fhir.example.test/r4/T-NOTONE";
        await SeedAsync(tefca: true);

        // Authorized for everything asked, and an operator besides: it is the certificate that is wrong.
        (await AskAsync(route, PlainName, "T-TRTMNT")).ShouldBe(new Outcome(false, true, required));
        (await AskAsync(route, unlisted, "T-NOTONE")).ShouldBe(new Outcome(false, true,
            "Not a TEFCA exchange purpose: T-NOTONE. A name may carry only a code on TEFCA's list."));
        await NothingIsIssuedAsync();

        (await AskAsync(route, PurposeName, "T-TRTMNT")).ShouldBe(new Outcome(true, false, null));
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task WhereTefcaIsNotFollowed_NoExchangePurposeIsAskedFor(IssuanceRoute route)
    {
        await SeedAsync();

        (await AskAsync(route, PlainName)).ShouldBe(new Outcome(true, false, null));
        (await AskAsync(route, "https://fhir.example.test/r4/T-NOTONE")).ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task ARecipesFaultyCertificate_KeepsItsExchangePurpose_AndIsHeldToTheSameRules()
    {
        await SeedAsync(tefca: true);
        await SaveRecipeAsync(fault: "expired");

        var run = await RunRecipeAsync(PurposeName, onlyEntry: null, "T-TRTMNT");

        run.Success.ShouldBeTrue(run.Error);
        var entry = run.Entries.ShouldHaveSingleItem();
        entry.Certificate.Success.ShouldBeTrue(entry.Certificate.Error);
        entry.SubjectAltNames.ShouldHaveSingleItem().Value.ShouldBe($"https://fhir.example.test/r4/{entry.Label}/T-TRTMNT");
    }

    // ---- what the gate leaves to an operator ----

    [Fact]
    public async Task AnOperator_CanStillMakeACa_InADisabledTrustDomain_WithDatesOfTheirChoosing()
    {
        await SeedAsync();
        await ChangeAsync(t => t.Enabled = false);
        var start = DateTimeOffset.UtcNow;

        var made = await Core().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = _rootProfileId, TrustDomainId = _trustDomainId, SubjectDn = "CN=Another root", PfxPassword = Password,
            SigningProviderOverride = "local", NotBefore = start.AddDays(-1), NotAfter = start.AddYears(30),
        });

        made.Success.ShouldBeTrue(made.Error);
        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.SingleAsync(c => c.Id == made.EntityId);
        // The profile's own days are ten years.
        (ca.NotAfter - ca.NotBefore).TotalDays.ShouldBeGreaterThan(29 * 365);
    }

    // ---- only a recipe ----

    [Fact]
    public async Task OnlyARecipe_SetsTheDatesOrAThrowawayIssuer()
    {
        await SeedAsync();
        const string onlyARecipe = "Only a recipe sets a certificate's dates or has it signed by a throwaway CA.";
        var window = new ValidityWindow(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));

        ToOutcome(await Orders().IssueAsync(Order(PlainName), window, untrustedIssuer: false, recipeId: null)).ShouldBe(new Outcome(false, false, onlyARecipe));
        ToOutcome(await Orders().IssueAsync(Order(PlainName), null, untrustedIssuer: true, recipeId: null)).ShouldBe(new Outcome(false, false, onlyARecipe));
        await NothingIsIssuedAsync();

        // Nothing an app or the portal can put in an order names a recipe, dates or an issuer.
        typeof(ClientIssuanceApiRequest).GetProperties().Select(p => p.Name).ShouldBe(
        [
            nameof(ClientIssuanceApiRequest.TrustDomainId), nameof(ClientIssuanceApiRequest.ProfileId), nameof(ClientIssuanceApiRequest.ClientId), nameof(ClientIssuanceApiRequest.ClientRef),
            nameof(ClientIssuanceApiRequest.RequesterRef), nameof(ClientIssuanceApiRequest.CsrPem), nameof(ClientIssuanceApiRequest.KeyAlgorithm),
            nameof(ClientIssuanceApiRequest.P12Password), nameof(ClientIssuanceApiRequest.Subject), nameof(ClientIssuanceApiRequest.RequestedSans),
            nameof(ClientIssuanceApiRequest.ValidityDays), nameof(ClientIssuanceApiRequest.Renewal), nameof(ClientIssuanceApiRequest.AuthorizedExchangePurposes),
            nameof(ClientIssuanceApiRequest.OrganizationId), nameof(ClientIssuanceApiRequest.Origin),
        ], ignoreOrder: true);
        // Who asked is an id and what things are called, nothing more.
        typeof(OrderOrigin).GetProperties().Select(p => p.Name).ShouldBe(
        [
            nameof(OrderOrigin.RequesterId), nameof(OrderOrigin.RequesterName), nameof(OrderOrigin.OrganizationName), nameof(OrderOrigin.ClientName),
        ], ignoreOrder: true);
    }

    [Fact]
    public async Task WhatAnAppIsIssued_SaysWhichOrganizationItIsFor()
    {
        await SeedAsync();
        var ordered = Order(PurposeName);
        (ordered.AuthorizedExchangePurposes, ordered.OrganizationId) = (["T-TRTMNT"], " org_clinic ");
        (await Orders().IssueAsync(ordered)).Success.ShouldBeTrue();
        (await Orders().IssueAsync(Order(PlainName))).Success.ShouldBeTrue();   // for an app that acts for none
        await SaveRecipeAsync();
        (await RunRecipeAsync(PurposeName, onlyEntry: null, "T-TRTMNT")).Success.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.OrderBy(c => c.Id).Select(c => c.RaOrganizationId).ToListAsync()).ShouldBe(["org_clinic", null, "org_clinic"]);
    }

    [Fact]
    public async Task ExchangePurposesWithoutTheOrganizationTheyAreOf_AreRefused_AndSoIsAnIdThatDoesNotFit()
    {
        await SeedAsync(tefca: true);
        await SaveRecipeAsync();
        foreach (var (organization, wrong) in new[] { ((string?)null, "organizationId"), (" ", "organizationId"), (new string('o', 65), "longer than 64 characters") })
        {
            var order = Order(PurposeName);
            (order.AuthorizedExchangePurposes, order.OrganizationId) = (["T-TRTMNT"], organization);
            var refused = await Orders().IssueAsync(order);
            (refused.Success, refused.Error!.Contains(wrong)).ShouldBe((false, true), refused.Error);

            var run = await RunRecipeAsync(PurposeName, r => (r.AuthorizedExchangePurposes, r.OrganizationId) = (["T-TRTMNT"], organization));
            (run.Success, run.Error!.Contains(wrong)).ShouldBe((false, true), run.Error);
        }
        await NothingIsIssuedAsync();
    }

    [Fact]
    public async Task AKeyTheTrustDomainDoesNotMake_IsToldApartFromTheGatesRefusals()
    {
        await SeedAsync(tefca: true);
        var gate = await Orders().IssueAsync(Order(PurposeName));
        (gate.Refused, gate.NoServerMadeKeys).ShouldBe((true, false));

        await ChangeAsync(t => t.ApiSoftwareP12 = false);
        var noKeys = await Orders().IssueAsync(Order(PlainName));
        (noKeys.Success, noKeys.Refused, noKeys.NoServerMadeKeys).ShouldBe((false, true, true));
        noKeys.Error.ShouldBe("Trust domain 'Routes' does not make keys for API clients. Send a CSR.");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnApiClientsNameOfATypeTheProfileDoesNotList_IsToldApartFromTheGatesOtherRefusals(bool renewal)
    {
        await SeedAsync();
        await ChangeProfileAsync(p => p.SubjectAltNameTypes = "URI");
        var order = Order(PlainName, renewal);
        order.RequestedSans.Add(new ApiSanEntry { Type = "dns", Value = "a.example.test" });

        var refused = await Orders().IssueAsync(order);

        (refused.Success, refused.Refused, refused.NameTypeNotListed).ShouldBe((false, true, true));
        refused.Error.ShouldBe("Certificate Profile 'Client' takes only names of type URI. Not allowed: DNS:a.example.test.");
        await NothingIsIssuedAsync();

        order.RequestedSans.RemoveAt(1);
        var issued = await Orders().IssueAsync(order);
        (issued.Success, issued.NameTypeNotListed).ShouldBe((true, false), issued.Error);
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task AProfileThatListsNoTypesOfName_SaysNothingAboutThem(IssuanceRoute route)
    {
        // The presets for mTLS clients and for Direct are such: the names are for whoever vouches for them to decide.
        await SeedAsync();
        await ChangeProfileAsync(p => p.SubjectAltNameTypes = null);

        (await AskAsync(route, PlainName)).ShouldBe(new Outcome(true, false, null));
    }

    [Fact]
    public async Task ACaCertificate_IsHeldToItsProfilesTypesOfName()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Id == _rootProfileId)).SubjectAltNameTypes = "URI";
            await db.SaveChangesAsync();
        }

        var refused = await Core().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = _rootProfileId, TrustDomainId = _trustDomainId, SubjectDn = "CN=Second Root", PfxPassword = Password, SigningProviderOverride = "local",
            SubjectAltNames = [San(PlainName), San("a.example.test")],
        });

        ToOutcome(refused).ShouldBe(new Outcome(false, false, "Certificate Profile 'Root' takes only names of type URI. Not allowed: DNS:a.example.test."));
    }

    // ---- the audit trail ----

    [Fact]
    public async Task TheAuditEntry_SaysTheRoute_WhoAsked_AndOnWhoseWordTheNamesAndPurposesWereTaken()
    {
        await SeedAsync(tefca: true, server: true);
        await using var db = _dbFactory.CreateDbContext();

        async Task ShouldSayAsync(IssuanceRoute route, string expected, bool succeeded = true, params string[] codes)
        {
            var name = codes.Length > 0 ? PurposeName : NameFor(route);
            (await AskAsync(route, name, codes)).Success.ShouldBe(succeeded);
            var entry = await db.AuditEvents.AsNoTracking().Where(e => e.Action == AuditActions.CertificateIssued).OrderByDescending(e => e.Id).FirstAsync();
            entry.Succeeded.ShouldBe(succeeded);
            entry.Detail!.ShouldContain(expected);
        }

        await ShouldSayAsync(IssuanceRoute.PortalRequest,
            "(route portal-request; asked by user:1; names by staff approval approval-1; exchange purposes authorized for T-TRTMNT)", codes: "T-TRTMNT");
        await ShouldSayAsync(IssuanceRoute.Acme,
            "(route acme; asked by acme:1; names by domain validation; exchange purposes none authorized)");
        await ShouldSayAsync(IssuanceRoute.ApiOrder,
            "(route api-order; asked by someone@example.test through API client client-1; names by the staff grant to API client client-1; exchange purposes none authorized)");
        await ShouldSayAsync(IssuanceRoute.ApiRenewal, "(route api-renewal; asked by someone@example.test through API client client-1; ");
        await ShouldSayAsync(IssuanceRoute.Recipe, "(route recipe; asked by API client client-1, recipe 'One client', 'client'; " +
            "names by the staff grant to API client client-1, recipe 'One client', 'client'; exchange purposes authorized for T-TRTMNT)", codes: "T-TRTMNT");
        // A refusal is on record with the same line.
        await ShouldSayAsync(IssuanceRoute.PortalRequest, "exchange purposes authorized for T-PYMNT); subject", succeeded: false, "T-PYMNT");
    }

    // ---- asking ----

    private async Task<Outcome> AskAsync(IssuanceRoute route, string uri, params string[] authorizedCodes)
    {
        switch (route)
        {
            case IssuanceRoute.Operator:
                return ToOutcome(await Core().IssueCertificateAsync(OperatorRequest(uri)));
            case IssuanceRoute.PortalRequest or IssuanceRoute.Acme:
                return ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(CsrRequest(TestEvidence.For(route, authorizedCodes), uri)));
            case IssuanceRoute.ApiOrder or IssuanceRoute.ApiRenewal:
                var order = Order(uri, renewal: route == IssuanceRoute.ApiRenewal);
                (order.AuthorizedExchangePurposes, order.OrganizationId) = ([.. authorizedCodes], "org_clinic");
                return ToOutcome(await Orders().IssueAsync(order));
            case IssuanceRoute.Recipe:
                await SaveRecipeAsync();
                var run = await RunRecipeAsync(uri, onlyEntry: null, authorizedCodes);
                return run.Success ? ToOutcome(run.Entries.Single().Certificate) : new Outcome(false, run.Refused, run.Error);
            default:
                throw new ArgumentOutOfRangeException(nameof(route), route, "Say here how a certificate is asked for by the new route.");
        }
    }

    private static Outcome ToOutcome(CertificateIssuanceResult result) => new(result.Success, result.Refused, result.Error);
    private static Outcome ToOutcome(ClientIssuanceApiResult result) => new(result.Success, result.Refused, result.Error);

    private CertificateIssuanceService Core(IOperatorContext? operatorContext = null) =>
        new(_dbFactory, operatorContext ?? TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance);

    private ClientIssuanceService Orders() => new(_dbFactory, Portal, Core(Portal));

    private CertificateIssuanceRequest OperatorRequest(string uri) => new()
    {
        IssuingCaCertificateId = _caId, ProfileId = _profileId, TrustDomainId = _trustDomainId, SubjectDn = "CN=by an operator",
        SubjectAltNames = [San(uri)], PfxPassword = Password, SigningProviderOverride = "local",
    };

    private static SanEntry San(string name) => new(name.Contains("://") ? SanType.Uri : SanType.Dns, name);

    /// <summary>An order by a route that may stand on domain validation, with a.example.test validated.</summary>
    private static IssuanceEvidence OnDomainValidation(IssuanceRoute route) =>
        route == IssuanceRoute.Acme ? TestEvidence.Acme(["a.example.test"]) : TestEvidence.Validated("a.example.test");

    /// <summary>An order with a CSR. Unless said otherwise its subject is one the evidence allows for the name.</summary>
    private CsrIssuanceRequest CsrRequest(IssuanceEvidence evidence, string name, string? subject = null)
    {
        subject ??= evidence.Names is NameAuthority.DomainValidation && San(name).Type == SanType.Dns ? $"CN={name}" : TestEvidence.CsrSubject;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CsrIssuanceRequest
        {
            Evidence = evidence, IssuingCaCertificateId = _caId, ProfileId = _profileId, TrustDomainId = _trustDomainId,
            CsrPem = new CertificateRequest(subject, key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
            SubjectAltNames = [San(name)],
        };
    }

    private ClientIssuanceApiRequest Order(string uri, bool renewal = false) => new()
    {
        TrustDomainId = _trustDomainPublicId, ProfileId = ProfileId, ClientId = "client-1", ClientRef = "client-1", RequesterRef = "someone@example.test",
        KeyAlgorithm = "ECDSA-P256", P12Password = Password, Renewal = renewal, AuthorizedExchangePurposes = [],
        RequestedSans = [new ApiSanEntry { Type = "uri", Value = uri }],
    };

    private async Task SaveRecipeAsync(int? validityDays = null, string? fault = null, bool alsoAGoodOne = false)
    {
        var recipes = new CertificateRecipeService(_dbFactory, TestOperators.Full);
        await using (var db = _dbFactory.CreateDbContext())
            if (await db.CertificateRecipes.Select(r => (int?)r.Id).SingleOrDefaultAsync() is { } made)
            {
                await recipes.SetOfferedAsync(_trustDomainId, [made]);
                return;
            }
        var recipe = await recipes.SaveAsync(new CertificateRecipe
        {
            Name = "One client",
            Entries =
            [
                new CertificateRecipeEntry
                {
                    Label = "client", CertificateProfileId = _profileId, KeyAlgorithm = "ECDSA-P256", ValidityDays = validityDays, Fault = fault,
                },
                .. alsoAGoodOne ? [new CertificateRecipeEntry { Label = "good", CertificateProfileId = _profileId, KeyAlgorithm = "ECDSA-P256" }] : Array.Empty<CertificateRecipeEntry>(),
            ],
        });
        await recipes.SetOfferedAsync(_trustDomainId, [recipe.Id]);
    }

    /// <summary>Runs the recipe, or makes only its entry labelled <paramref name="onlyEntry"/>, which is asked for by its id.</summary>
    private async Task<RecipeRunApiResult> RunRecipeAsync(string uri, string? onlyEntry = null, params string[] authorizedCodes)
    {
        string? entryId = null;
        if (onlyEntry is not null)
        {
            await using var db = _dbFactory.CreateDbContext();
            entryId = (await db.CertificateRecipeEntries.SingleAsync(e => e.Label == onlyEntry)).PublicId;
        }
        return await RunRecipeAsync(uri, r => (r.OnlyEntryId, r.AuthorizedExchangePurposes, r.OrganizationId) = (entryId, [.. authorizedCodes], "org_clinic"));
    }

    private async Task<RecipeRunApiResult> RunRecipeAsync(string uri, Action<RecipeRunApiRequest> change)
    {
        string recipeId;
        await using (var db = _dbFactory.CreateDbContext())
            recipeId = (await db.CertificateRecipes.SingleAsync()).PublicId;
        var runner = new RecipeRunService(_dbFactory, Portal, Orders(),
            new CertificateManagementService(_dbFactory, Portal, NullLogger<CertificateManagementService>.Instance,
                new ChainValidationService(_dbFactory, Portal, new NoHttpClientFactory(), NullLogger<ChainValidationService>.Instance),
                new CrlGenerationService(_dbFactory, Portal, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider())));
        var request = new RecipeRunApiRequest
        {
            TrustDomainId = _trustDomainPublicId, RecipeId = recipeId, ClientId = "client-1", ClientRef = "client-1", P12Password = Password,
            AuthorizedExchangePurposes = [], RequestedSans = [new ApiSanEntry { Type = "uri", Value = uri }],
        };
        change(request);
        return await runner.RunAsync(request);
    }

    private sealed class NoHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    // ---- the CA ----

    private async Task NothingIsIssuedAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.CountAsync()).ShouldBe(0);
    }

    private async Task ChangeAsync(Action<TrustDomain> change)
    {
        await using var db = _dbFactory.CreateDbContext();
        change(await db.TrustDomains.SingleAsync());
        await db.SaveChangesAsync();
    }

    private async Task ChangeProfileAsync(Action<CertificateProfile> change)
    {
        await using var db = _dbFactory.CreateDbContext();
        change(await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId));
        await db.SaveChangesAsync();
    }

    /// <param name="server">
    /// The profile makes server certificates. In a trust domain that follows TEFCA a client certificate must carry
    /// an exchange purpose, so a test about something else, with a name that carries none, asks for a server's.
    /// </param>
    private async Task SeedAsync(bool tefca = false, string? queryParameter = null, bool server = false)
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = new TrustDomain
            {
                PublicId = TrustDomainId, Name = "Routes", Enabled = true, ApiSoftwareP12 = true,
            };
            if (tefca)
                trustDomain.Frameworks.Add(Tefca(queryParameter));
            var root = new CertificateProfile
            {
                Name = "Root", CertificateType = CertificateType.RootCa, KeyAlgorithm = "ECDSA", KeySize = 256, EcdsaCurve = "nistP256",
                ValidityDays = 3650, IsBasicConstraintsCa = true, KeyUsageFlags = (int)(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign),
            };
            var client = new CertificateProfile
            {
                PublicId = ProfileId, Name = "Client", KeyAlgorithm = "ECDSA", KeySize = 256,
                CertificateType = server ? CertificateType.EndEntityServer : CertificateType.EndEntityClient,
                EcdsaCurve = "nistP256", AllowedKeys = TestKeys.AnySigning, ValidityDays = 90, KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
                AllowAutoIssue = true,
            };
            db.AddRange(trustDomain, root, client);
            await db.SaveChangesAsync();
            (_trustDomainId, _rootProfileId, _profileId) = (trustDomain.Id, root.Id, client.Id);
        }

        await MakeRootAsync();
    }

    /// <summary>Another trust domain with a CA of its own, which the orders from here on are for.</summary>
    private async Task AddTrustDomainAsync(string name, params TrustDomainFramework[] frameworks)
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = new TrustDomain { PublicId = $"td_{name.ToLowerInvariant()}", Name = name, Enabled = true, ApiSoftwareP12 = true, Frameworks = [.. frameworks] };
            db.TrustDomains.Add(trustDomain);
            await db.SaveChangesAsync();
            (_trustDomainId, _trustDomainPublicId) = (trustDomain.Id, trustDomain.PublicId);
        }
        await MakeRootAsync();
    }

    private static TrustDomainFramework Tefca(string? queryParameter = null) => new()
    {
        FrameworkId = TefcaFramework.FrameworkId, AdoptedBy = "test",
        Settings = TefcaFramework.Write(new TefcaFrameworkSettings { ExchangePurposeQueryParameter = queryParameter }),
    };

    private async Task MakeRootAsync()
    {
        var ca = await Core().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = _rootProfileId, TrustDomainId = _trustDomainId, SubjectDn = "CN=Routes Root", PfxPassword = Password,
            SigningProviderOverride = "local",
        });
        ca.Success.ShouldBeTrue(ca.Error);
        _caId = ca.EntityId!.Value;
    }
}
