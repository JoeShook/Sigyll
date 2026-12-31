#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.ViewModels;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Every rule there is, the gate's own and each framework's, on every route there is: an order that breaks the rule
/// goes through the services that issue, and is refused with that rule's words. Where a rule has nothing to hold a
/// route to, <see cref="Case.NotApplicable"/> says why, and the order shows which rule refuses it before that.
/// A new route or a new rule fails here until <see cref="OrderThatBreaks"/> has a line for it.
/// </summary>
public partial class IssuanceRoutesTests
{
    /// <summary>An order that breaks a rule, and how its refusal starts.</summary>
    private sealed record Case(string Refusal, Func<Task<Outcome>> Ask)
    {
        /// <summary>Why the rule itself can't be what refuses on this route; null where it is.</summary>
        public string? NotApplicable { get; init; }
    }

    public static TheoryData<string, IssuanceRoute> EveryRuleOnEveryRoute
    {
        get
        {
            var data = new TheoryData<string, IssuanceRoute>();
            foreach (var rule in IssuanceGate.AllRules)
                foreach (var route in Enum.GetValues<IssuanceRoute>())
                    data.Add(rule.Id, route);
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(EveryRuleOnEveryRoute))]
    public async Task EveryRule_HoldsOnEveryRoute(string ruleId, IssuanceRoute route)
    {
        // A server's profile, so a name with no exchange purpose issues; the case for exchange-purpose-required
        // makes it a client's.
        await SeedAsync(tefca: true, server: true);
        // The same route issues when nothing is broken, so what refuses below is what the case breaks.
        (await AskAsync(route, NameFor(route))).ShouldBe(new Outcome(true, false, null));
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.IssuedCertificates.RemoveRange(db.IssuedCertificates);
            await db.SaveChangesAsync();
        }

        var broken = OrderThatBreaks(ruleId, route);
        broken.NotApplicable?.ShouldNotBeEmpty();
        var outcome = await broken.Ask();

        (outcome.Success, outcome.Refused).ShouldBe((false, true), outcome.Error);
        outcome.Error!.ShouldStartWith(broken.Refusal);
        await NothingIsIssuedAsync();
    }

    private Case OrderThatBreaks(string ruleId, IssuanceRoute route)
    {
        // The routes whose names may stand on domain validation. On the others nothing was validated and no subject
        // was approved: an operator decides, or staff granted the client its profiles beforehand.
        var maybeUnreviewed = route is IssuanceRoute.PortalRequest or IssuanceRoute.Acme;
        const string dnsName = "a.example.test";

        switch (ruleId)
        {
            case "evidence-fits-route":
                return new($"An order by the {IssuanceEvidence.RouteName(route)} route cannot have its names taken ", () => AskCoreAsync(
                    route == IssuanceRoute.Operator
                        ? Evidence(route, new NameAuthority.StaffGrant("client-1"), new PurposeAuthority.Subscriber([]))
                        : Evidence(route, new NameAuthority.Operator(), new PurposeAuthority.Operator()), PlainName));

            case "requester-named":
                var known = TestEvidence.For(route);
                return new("The order does not say who asked for the certificate.", () => AskCoreAsync(
                    new IssuanceEvidence { Route = route, Requester = " ", Names = known.Names, Purposes = known.Purposes }, NameFor(route)));

            case "trust-domain-enabled":
                return new("Trust Domain 'Routes' is disabled.", async () =>
                {
                    await ChangeAsync(t => t.Enabled = false);
                    // The services for API clients find no disabled trust domain, and so never reach the gate with one.
                    // The gate holds an order of theirs to it all the same.
                    return route is IssuanceRoute.ApiOrder or IssuanceRoute.ApiRenewal or IssuanceRoute.Recipe
                        ? await AskCoreAsync(TestEvidence.For(route), NameFor(route))
                        : await AskAsync(route, NameFor(route));
                });

            case "validity-within-profile":
                return new(TooLong, async () =>
                {
                    var (start, end) = (DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(91));
                    if (route != IssuanceRoute.Operator)
                        return await AskCoreAsync(TestEvidence.For(route), NameFor(route), order => (order.NotBefore, order.NotAfter) = (start, end));
                    var request = OperatorRequest(PlainName);
                    (request.NotBefore, request.NotAfter) = (start, end);
                    return ToOutcome(await Core().IssueCertificateAsync(request));
                });

            case "name-types-listed":
                var takes = NameFor(route) == PlainName ? "URI" : "DNS";
                return new($"Certificate Profile 'Client' takes only names of type {takes}, NPI. Not allowed: Email:someone@example.test.", async () =>
                {
                    await ChangeProfileAsync(p => p.SubjectAltNameTypes = takes);
                    var email = new SanEntry(SanType.Email, "someone@example.test");
                    // A recipe's run gives each certificate only the names its profile lists; an order by its route is held to the rule all the same.
                    if (route != IssuanceRoute.Operator)
                        return await AskCoreAsync(TestEvidence.For(route), NameFor(route), order => order.SubjectAltNames.Add(email));
                    var request = OperatorRequest(PlainName);
                    request.SubjectAltNames.Add(email);
                    return ToOutcome(await Core().IssueCertificateAsync(request));
                });

            case "review-honoured" or "names-validated" or "subject-vouched-for" when !maybeUnreviewed:
                return new($"An order by the {IssuanceEvidence.RouteName(route)} route cannot have its names taken ",
                    () => AskCoreAsync(Evidence(route, new NameAuthority.DomainValidation([dnsName]), PurposesOf(route)), dnsName))
                {
                    NotApplicable = "Its names never stand on domain validation, nor its subject on a staff approval: evidence-fits-route refuses an order that says so.",
                };

            case "review-honoured":
                return new("Certificate Profile 'Client' requires Registration Authority approval", async () =>
                {
                    await ChangeProfileAsync(p => p.RequiresRaApproval = true);
                    return await AskCoreAsync(OnDomainValidation(route), dnsName);
                });

            case "names-validated":
                return new("Identifiers are not domain-validated and no RA approval is present: b.example.test", () => AskCoreAsync(
                    OnDomainValidation(route), dnsName, order => order.SubjectAltNames.Add(new SanEntry(SanType.Dns, "b.example.test"))));

            case "subject-vouched-for":
                return route == IssuanceRoute.PortalRequest
                    ? new("The CSR's subject is 'CN=from a csr', and staff approved 'CN=another'.", () => AskCoreAsync(TestEvidence.StaffApprovedFor("CN=another"), PlainName))
                    : new("The CSR's subject is 'CN=from a csr'. Without RA approval ", () => AskCoreAsync(OnDomainValidation(route), dnsName, subject: TestEvidence.CsrSubject));

            case "frameworks-understood":
                return new("Trust Domain 'Routes' cannot issue: It adopted a framework this Sigyll does not know ('from-a-newer-sigyll')", async () =>
                {
                    await AdoptAsync("from-a-newer-sigyll", "{}");
                    return await AskAsync(route, NameFor(route));
                });

            case TefcaFramework.ExchangePurposeListedRule when route == IssuanceRoute.Acme:
                return new("Only a DNS name can be domain-validated", () => AskCoreAsync(TestEvidence.Acme([UnlistedName]), UnlistedName))
                {
                    NotApplicable = "A purpose sits in a URI name, and an ACME order has none: names-validated refuses a URI first.",
                };

            case TefcaFramework.ExchangePurposeListedRule:
                // Authorized or not, and an operator too: the code is not one TEFCA lists.
                return new("Not a TEFCA exchange purpose: T-NOTONE.", () => AskAsync(route, UnlistedName, "T-NOTONE"));

            case TefcaFramework.ExchangePurposeRequiredRule:
                // Every route, an ACME order with its DNS names too: a client certificate here carries a purpose.
                return new("A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does.", async () =>
                {
                    await ChangeProfileAsync(p => p.CertificateType = CertificateType.EndEntityClient);
                    return await AskAsync(route, NameFor(route), "T-TRTMNT");
                });

            case TefcaFramework.ExchangePurposesRule when route == IssuanceRoute.Acme:
                return new("Only a DNS name can be domain-validated", () => AskCoreAsync(TestEvidence.Acme([PurposeName]), PurposeName))
                {
                    NotApplicable = "A purpose sits in a URI name, and an ACME order has none: names-validated refuses a URI first.",
                };

            case TefcaFramework.ExchangePurposesRule when route == IssuanceRoute.Operator:
                // No subscriber is behind it, so what is left of the rule is that two purposes never conflict.
                return new("SAN(s) carry conflicting exchange purposes: ", () => AskAsync(route, "https://fhir.example.test/T-PYMNT#T-TRTMNT"));

            case TefcaFramework.ExchangePurposesRule:
                return new(NotAuthorized, () => AskAsync(route, PurposeName, "T-PYMNT"));

            default:
                throw new ArgumentOutOfRangeException(nameof(ruleId), ruleId,
                    $"Say here how an order by the {route} route breaks this rule, or why the rule does not apply to it.");
        }
    }

    private const string UnlistedName = "https://fhir.example.test/r4/T-NOTONE";

    private static PurposeAuthority PurposesOf(IssuanceRoute route) => TestEvidence.For(route).Purposes;

    private static IssuanceEvidence Evidence(IssuanceRoute route, NameAuthority names, PurposeAuthority purposes) =>
        new() { Route = route, Requester = "someone", Names = names, Purposes = purposes };

    /// <summary>An order with this evidence and a CSR, put to the core every route issues through.</summary>
    private async Task<Outcome> AskCoreAsync(IssuanceEvidence evidence, string name, Action<CsrIssuanceRequest>? change = null, string? subject = null)
    {
        var order = CsrRequest(evidence, name, subject);
        change?.Invoke(order);
        return ToOutcome(await Core(Portal).IssueCertificateFromCsrAsync(order));
    }

    private async Task AdoptAsync(string frameworkId, string settings)
    {
        await using var db = _dbFactory.CreateDbContext();
        db.TrustDomainFrameworks.Add(new TrustDomainFramework
        {
            TrustDomainId = _trustDomainId, FrameworkId = frameworkId, Settings = settings, AdoptedBy = "someone",
        });
        await db.SaveChangesAsync();
    }

    // ---- adopted frameworks, on every route ----

    public static TheoryData<IssuanceRoute, string, string> UnreadableSettingsOnEveryRoute
    {
        get
        {
            var data = new TheoryData<IssuanceRoute, string, string>();
            foreach (var route in Enum.GetValues<IssuanceRoute>())
            {
                data.Add(route, """{"aSettingFromANewerSigyll":true}""", "The settings of the TEFCA framework cannot be read.");
                data.Add(route, "null", "The settings of the TEFCA framework cannot be read.");
                data.Add(route, """{"exchangePurposeQueryParameter":"a b"}""", "The query parameter name may hold only");
            }
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(UnreadableSettingsOnEveryRoute))]
    public async Task ATrustDomainWithFrameworkSettingsThatCannotBeRead_IssuesNothing(IssuanceRoute route, string settings, string why)
    {
        await SeedAsync();
        await AdoptAsync("tefca", settings);

        var outcome = await AskAsync(route, NameFor(route));

        (outcome.Success, outcome.Refused).ShouldBe((false, true));
        outcome.Error!.ShouldStartWith($"Trust Domain 'Routes' cannot issue: {why}");
        outcome.Error!.ShouldEndWith("An Admin can put it right under Frameworks in the trust domain's editor.");
        await NothingIsIssuedAsync();
    }

    [Theory]
    [MemberData(nameof(EveryRouteThatTakesUris))]
    public async Task ThePurposeInAQueryParameter_IsReadByTheTrustDomainsOwnSettings(IssuanceRoute route)
    {
        static string Conflicting(string parameter) => $"https://fhir.example.test/r4?{parameter}=T-TRTMNT#T-PYMNT";
        static Outcome Refused(string parameter) => new(false, true, $"SAN(s) carry conflicting exchange purposes: {Conflicting(parameter)}");
        var issued = new Outcome(true, false, null);
        string[] both = ["T-TRTMNT", "T-PYMNT"];

        await SeedAsync(tefca: true, queryParameter: "xp");
        (await AskAsync(route, Conflicting("xp"), both)).ShouldBe(Refused("xp"));
        (await AskAsync(route, Conflicting("purpose"), both)).ShouldBe(issued);

        await AddTrustDomainAsync("Second", Tefca("purpose"));
        (await AskAsync(route, Conflicting("purpose"), both)).ShouldBe(Refused("purpose"));
        (await AskAsync(route, Conflicting("xp"), both)).ShouldBe(issued);

        await AddTrustDomainAsync("Third");
        (await AskAsync(route, Conflicting("xp"))).ShouldBe(issued);
    }

    [Fact]
    public async Task AnOrderThatNamesAnotherTrustDomainThanItsCas_IsHeldToTheRulesOfBoth()
    {
        const string conflicting = "https://fhir.example.test/T-PYMNT#T-TRTMNT";
        await SeedAsync(tefca: true);
        var (tefcaDomain, tefcaCa) = (_trustDomainId, _caId);
        await AddTrustDomainAsync("Plain");
        var (plainDomain, plainCa) = (_trustDomainId, _caId);

        foreach (var (named, ca) in new[] { (plainDomain, tefcaCa), (tefcaDomain, plainCa) })
        {
            (_trustDomainId, _caId) = (named, ca);
            (await AskAsync(IssuanceRoute.Operator, conflicting)).ShouldBe(new Outcome(false, true, $"SAN(s) carry conflicting exchange purposes: {conflicting}"));
            (await AskCoreAsync(TestEvidence.StaffApproved(), PurposeName)).ShouldBe(new Outcome(false, true, NotAuthorized));
        }
        await NothingIsIssuedAsync();

        // A framework only the CA's own trust domain adopted, and nobody understands, stops it too.
        _trustDomainId = tefcaDomain;
        await AdoptAsync("from-a-newer-sigyll", "{}");
        (_trustDomainId, _caId) = (plainDomain, tefcaCa);
        (await AskAsync(IssuanceRoute.Operator, PlainName)).Error!.ShouldStartWith("Trust Domain 'Routes' cannot issue: ");

        _caId = plainCa;
        (await AskAsync(IssuanceRoute.Operator, conflicting)).ShouldBe(new Outcome(true, false, null));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARecipeRunForSomeEntries_AsksTheSameOfItsNamesAsAWholeRun(bool unreadable)
    {
        await SeedAsync(tefca: !unreadable);
        if (unreadable) await AdoptAsync("tefca", """{"aSettingFromANewerSigyll":true}""");
        await SaveRecipeAsync(fault: "expired", alsoAGoodOne: true);
        List<string> ids;
        await using (var db = _dbFactory.CreateDbContext())
            ids = await db.CertificateRecipeEntries.OrderBy(e => e.Position).Select(e => e.PublicId).ToListAsync();

        foreach (var change in new Action<Sigyll.Contracts.RecipeRunApiRequest>[]
                 { _ => { }, r => r.EntryIds = [ids[0]], r => r.EntryIds = [ids[1]], r => r.OnlyEntryId = ids[0] })
        {
            var refused = await RunRecipeAsync(PurposeName, change);
            (refused.Success, refused.Refused, refused.NamesRefused).ShouldBe((false, true, true));
            refused.Error!.ShouldStartWith(unreadable ? "Trust Domain 'Routes' cannot issue: " : NotAuthorized);
        }
        await NothingIsIssuedAsync();
    }
}
