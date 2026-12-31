#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The issuance gate as the portal meets it, over HTTP: an order that does not say what stands behind it is a bad
/// request (400), one that says so and is not allowed is refused (403), and no order can say more than its endpoint
/// lets it.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class IssuanceGatePostgresTests(SigyllApp app)
{
    private const string Password = "issuance-gate-pw";
    private const string PlainName = "https://gate.example.test/fhir";
    private const string PurposeName = "https://gate.example.test/fhir/T-TRTMNT";

    [Fact]
    public async Task AReviewedOrder_ThatDoesNotSayWhatStandsBehindIt_IsABadRequest()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();

        const string noRoute = "The request does not say how the certificate was asked for (route: 'request' or 'acme').";
        foreach (var route in new[] { null, "", "Request", "operator", "recipe", "api-order", "api-renewal" })
            (await AskAsync(ra, Issue, lab.Reviewed(route: route))).ShouldBe((HttpStatusCode.BadRequest, noRoute), $"route '{route}'");
        (await AskAsync(ra, Issue, lab.Reviewed().Without("route"))).ShouldBe((HttpStatusCode.BadRequest, noRoute));

        const string noPurposes = "The request does not say which exchange purposes the subscriber is authorized for (authorizedExchangePurposes; an empty list for none).";
        (await AskAsync(ra, Issue, lab.Reviewed().Without("authorizedExchangePurposes"))).ShouldBe((HttpStatusCode.BadRequest, noPurposes));
        (await AskAsync(ra, Issue, lab.Reviewed().With("authorizedExchangePurposes", null))).ShouldBe((HttpStatusCode.BadRequest, noPurposes));

        // An approval is of one subject, which may be none: that is said, not left out.
        const string noSubject = "The request carries an RA approval and does not say which subject was approved (approvedSubject; empty for none).";
        (await AskAsync(ra, Issue, lab.Reviewed().Without("approvedSubject"))).ShouldBe((HttpStatusCode.BadRequest, noSubject));
        (await AskAsync(ra, Issue, lab.Reviewed().With("approvedSubject", null))).ShouldBe((HttpStatusCode.BadRequest, noSubject));

        // A kind of name the CA does not know is not taken for a DNS name.
        foreach (var type in new[] { "upn", "", "dirname" })
            (await AskAsync(ra, Issue, lab.Reviewed(name: "a.example.test", type: type))).ShouldBe((HttpStatusCode.BadRequest,
                $"Subject Alternative Name '{type}:a.example.test' is not understood. Types are uri, dns, email, ip and npi."));

        (await lab.IssuedAsync()).ShouldBe(0);
        var issued = await AskAsync(ra, Issue, lab.Reviewed());
        issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
    }

    [Fact]
    public async Task ANameOfATypeTheProfileDoesNotList_IsForbidden_ByBothEndpoints_AndTheClientsAnswerSaysWhichRefusalItIs()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        await lab.ChangeProfileAsync(p => p.SubjectAltNameTypes = "URI");
        var names = new JsonArray(new JsonObject { ["type"] = "uri", ["value"] = PlainName }, new JsonObject { ["type"] = "dns", ["value"] = "a.example.test" });
        var why = $"Certificate Profile '{lab.ProfileName}' takes only names of type URI. Not allowed: DNS:a.example.test.";

        (await AskAsync(ra, Issue, lab.Reviewed().With("requestedSans", names.DeepClone()))).ShouldBe((HttpStatusCode.Forbidden, why));
        var reply = await ra.PostAsJsonAsync(IssueForClient, lab.ForClient().With("requestedSans", names.DeepClone()));
        reply.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var refused = (await reply.Content.ReadFromJsonAsync<ClientIssuanceApiResult>())!;
        (refused.Error, refused.NameTypeNotListed).ShouldBe((why, true));
        (await lab.IssuedAsync()).ShouldBe(0);

        foreach (var (path, order) in new[] { (Issue, lab.Reviewed()), (IssueForClient, lab.ForClient()) })
        {
            var issued = await AskAsync(ra, path, order);
            issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
        }
    }

    [Fact]
    public async Task AReviewedOrder_TheGateRefuses_IsForbidden_AndOnRecord()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();

        // No one named, and nothing sent for it at all.
        const string noRequester = "The order does not say who asked for the certificate.";
        foreach (var requester in new[] { null, "", "  " })
            (await AskAsync(ra, Issue, lab.Reviewed().With("requesterRef", requester))).ShouldBe((HttpStatusCode.Forbidden, noRequester), $"requester '{requester}'");
        (await AskAsync(ra, Issue, lab.Reviewed().Without("requesterRef"))).ShouldBe((HttpStatusCode.Forbidden, noRequester));

        // Staff approve requests, not ACME orders.
        var approvedAcme = await AskAsync(ra, Issue, lab.Reviewed(route: IssuanceApiRoutes.Acme));
        approvedAcme.Status.ShouldBe(HttpStatusCode.Forbidden);
        approvedAcme.Error.ShouldBe("An order by the acme route cannot have its names taken by staff approval approved in a test " +
                                    "and its exchange purposes none authorized.");

        // Without an approval, a DNS name must be validated; by either route.
        foreach (var route in new[] { IssuanceApiRoutes.Request, IssuanceApiRoutes.Acme })
        {
            var unvalidated = lab.Reviewed(route: route, name: "a.example.test", type: "Dns").Without("raApprovalRef");
            const string notValidated = "Identifiers are not domain-validated and no RA approval is present: a.example.test";
            (await AskAsync(ra, Issue, unvalidated)).ShouldBe((HttpStatusCode.Forbidden, notValidated));
            (await AskAsync(ra, Issue, unvalidated.With("validatedIdentifiers", null))).ShouldBe((HttpStatusCode.Forbidden, notValidated));
            (await AskAsync(ra, Issue, unvalidated.With("raApprovalRef", " "))).ShouldBe((HttpStatusCode.Forbidden, notValidated));
        }
        (await lab.IssuedAsync()).ShouldBe(0);

        // The refusals are in the audit trail, with what the order said of itself.
        await lab.WithDbAsync(async db => (await db.AuditEvents.Where(e => e.Action == AuditActions.CertificateIssued && !e.Succeeded).Select(e => e.Detail!).ToListAsync())
            .ShouldContain(d => d.Contains("(route acme; asked by tester; names by staff approval approved in a test; exchange purposes none authorized)")));

        var validated = await AskAsync(ra, Issue, lab.Reviewed(route: IssuanceApiRoutes.Acme, name: "a.example.test", type: "Dns").Without("raApprovalRef")
            .With("validatedIdentifiers", new JsonArray("a.example.test")).With("csrPem", Lab.Csr("CN=a.example.test")));
        validated.Status.ShouldBe(HttpStatusCode.OK, validated.Error);
    }

    [Fact]
    public async Task AnApprovedOrder_IsIssuedOnlyWithTheSubjectApproved()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        JsonObject Asking(string subject, string approved) => lab.Reviewed().With("csrPem", Lab.Csr(subject)).With("approvedSubject", approved);

        foreach (var (subject, approved) in new[]
        {
            ("CN=app, O=Some Bank", "CN=app, O=Clinic"), ("CN=app, O=Some Bank", "CN=app"), ("CN=app", ""), ("", "CN=app"), ("CN=APP", "CN=app"),
        })
            (await AskAsync(ra, Issue, Asking(subject, approved))).ShouldBe((HttpStatusCode.Forbidden,
                $"The CSR's subject is '{subject}', and staff approved '{approved}'."));
        (await AskAsync(ra, Issue, Asking("CN=app", "not a name"))).ShouldBe((HttpStatusCode.Forbidden,
            "The subject staff approved could not be read as an X.500 name."));
        (await lab.IssuedAsync()).ShouldBe(0);

        foreach (var (subject, approved) in new[] { ("CN=app, O=Clinic", "CN=\"app\",O=Clinic"), ("", "") })
        {
            var issued = await AskAsync(ra, Issue, Asking(subject, approved));
            issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
        }
    }

    [Theory]
    [InlineData(IssuanceApiRoutes.Request)]
    [InlineData(IssuanceApiRoutes.Acme)]
    public async Task AnOrderNoOneReviewed_IsHeldToTheProfile_ItsNames_AndItsSubject(string route)
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        const string name = "a.example.test";
        var order = lab.Reviewed(route: route, name: name, type: "Dns").Without("raApprovalRef").Without("approvedSubject")
            .With("validatedIdentifiers", new JsonArray(name)).With("csrPem", Lab.Csr($"CN={name}"));

        // The profile.
        foreach (var (autoIssue, raApproval, why) in new[]
        {
            (false, false, "does not allow a certificate to be issued on domain validation alone."),
            (true, true, "requires Registration Authority approval, and none is present."),
        })
        {
            await lab.ChangeProfileAsync(p => (p.AllowAutoIssue, p.RequiresRaApproval) = (autoIssue, raApproval));
            (await AskAsync(ra, Issue, order)).ShouldBe((HttpStatusCode.Forbidden, $"Certificate Profile '{lab.ProfileName}' {why}"));
        }
        await lab.ChangeProfileAsync(p => (p.AllowAutoIssue, p.RequiresRaApproval) = (true, false));

        // The names: also one the portal says it validated.
        var withUri = order.With("requestedSans", new JsonArray(
                new JsonObject { ["type"] = "Dns", ["value"] = name }, new JsonObject { ["type"] = "Uri", ["value"] = PlainName }))
            .With("validatedIdentifiers", new JsonArray(name, PlainName));
        (await AskAsync(ra, Issue, withUri)).ShouldBe((HttpStatusCode.Forbidden,
            $"Only a DNS name can be domain-validated, and no RA approval is present: Uri:{PlainName}"));

        // The subject. An approved subject without an approval stands for nothing.
        foreach (var subject in new[] { $"CN={name}, O=Some Bank", "CN=b.example.test" })
            (await AskAsync(ra, Issue, order.With("csrPem", Lab.Csr(subject)).With("approvedSubject", subject))).ShouldBe((HttpStatusCode.Forbidden,
                $"The CSR's subject is '{subject}'. Without RA approval it may be empty or one common name that is a validated DNS name."));
        (await lab.IssuedAsync()).ShouldBe(0);

        foreach (var subject in new[] { $"CN={name}", "" })
        {
            var issued = await AskAsync(ra, Issue, order.With("csrPem", Lab.Csr(subject)));
            issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
        }
    }

    /// <summary>The portal tells an ACME client the kind of refusal and nothing of the CA's own words, so the CA says the kind.</summary>
    [Fact]
    public async Task ARefusal_SaysWhatKindItIs()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        const string name = "a.example.test";
        JsonObject Order() => lab.Reviewed(route: IssuanceApiRoutes.Acme, name: name, type: "Dns").Without("raApprovalRef").Without("approvedSubject")
            .With("validatedIdentifiers", new JsonArray(name)).With("csrPem", Lab.Csr($"CN={name}"));
        async Task<string?> KindAsync(JsonObject order)
        {
            var reply = await ra.PostAsJsonAsync(Issue, order);
            var result = (await reply.Content.ReadFromJsonAsync<IssuanceApiResult>())!;
            result.Success.ShouldBeFalse();
            result.Error.ShouldNotBeNullOrEmpty();
            return result.RefusalKind;
        }

        (await KindAsync(Order().With("csrPem", "not a CSR"))).ShouldBe(IssuanceRefusals.Csr);
        (await KindAsync(Order().With("csrPem", Lab.Csr("CN=b.example.test")))).ShouldBe(IssuanceRefusals.Csr);
        (await KindAsync(Order().With("validatedIdentifiers", new JsonArray()))).ShouldBe(IssuanceRefusals.Names);
        await lab.ChangeProfileAsync(p => p.SubjectAltNameTypes = "URI");
        (await KindAsync(Order())).ShouldBe(IssuanceRefusals.Names);
        await lab.ChangeProfileAsync(p => (p.SubjectAltNameTypes, p.AllowAutoIssue) = (null, false));
        (await KindAsync(Order())).ShouldBe(IssuanceRefusals.Policy);
        await lab.ChangeProfileAsync(p => p.AllowAutoIssue = true);
        using (var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP384))
            (await KindAsync(Order().With("csrPem", new CertificateRequest($"CN={name}", otherKey, HashAlgorithmName.SHA384).CreateSigningRequestPem())))
                .ShouldBe(IssuanceRefusals.Key);

        // What only the CA's own operators can put right is no refusal of the order.
        await lab.ChangeProfileAsync(p => p.IncludeCdp = true);
        (await KindAsync(Order())).ShouldBeNull();
        (await KindAsync(Order().With("trustDomainId", "td_none"))).ShouldBeNull();

        await lab.ChangeProfileAsync(p => p.IncludeCdp = false);
        var issued = await AskAsync(ra, Issue, Order());
        issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
    }

    /// <summary>The kinds of certificate a new Sigyll offers without review are ones domain validation can carry.</summary>
    [Fact]
    public async Task ThePresetsIssuedWithoutReview_AreForServers_WithDnsNamesOnly()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.WithDbAsync(async db =>
        {
            var automatic = await db.CertificateProfiles.Where(p => p.IsPreset && p.AllowAutoIssue).ToListAsync();
            automatic.ShouldNotBeEmpty();
            automatic.ShouldAllBe(p => !p.RequiresRaApproval && p.CertificateType == CertificateType.EndEntityServer && p.SubjectAltNameTypes == "DNS");
        });
    }

    [Fact]
    public async Task ANameWithAnExchangePurpose_IsHeldToTheSubscriber_OnlyWhereTheTrustDomainAdoptedTefca_ByBothEndpoints()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        JsonObject[] Orders(params string[] codes) =>
        [
            lab.Reviewed(name: PurposeName).With("authorizedExchangePurposes", List(codes)),
            lab.ForClient(name: PurposeName).With("authorizedExchangePurposes", List(codes)),
            lab.ForClient(name: PurposeName).With("authorizedExchangePurposes", List(codes)).With("renewal", true),
        ];
        static string Endpoint(JsonObject order) => order.ContainsKey("clientRef") ? IssueForClient : Issue;

        Task AsAdminAsync(Func<TrustDomainService, Task> work) => lab.WithServicesAsync((dbFactory, operatorContext) =>
            work(new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance)));

        await AsAdminAsync(trustDomains => trustDomains.SetFrameworksAsync(lab.TrustDomainId, [new WantedFramework("tefca")]));

        foreach (var order in Orders())
            (await AskAsync(ra, Endpoint(order), order)).ShouldBe((HttpStatusCode.Forbidden, "The subscriber is not authorized for exchange purpose(s): T-TRTMNT"));
        (await lab.IssuedAsync()).ShouldBe(0);
        foreach (var order in Orders("T-TRTMNT"))
        {
            var issued = await AskAsync(ra, Endpoint(order), order);
            issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
        }

        // The parameter the trust domain's settings name is read too, from then on.
        var inAQuery = lab.ForClient(name: "https://app.example.test/client?purpose=T-PYMNT").With("authorizedExchangePurposes", List(["T-TRTMNT"]));
        await AsAdminAsync(trustDomains => trustDomains.SetFrameworksAsync(
            lab.TrustDomainId, [new WantedFramework("tefca", """{"exchangePurposeQueryParameter":"purpose"}""")]));
        (await AskAsync(ra, IssueForClient, inAQuery)).ShouldBe((HttpStatusCode.Forbidden, "The subscriber is not authorized for exchange purpose(s): T-PYMNT"));

        // A trust domain that follows no framework: the name is not read for a purpose, so nobody has to be authorized.
        await AsAdminAsync(trustDomains => trustDomains.SetFrameworksAsync(lab.TrustDomainId, []));
        foreach (var order in Orders().Append(inAQuery))
        {
            var issued = await AskAsync(ra, Endpoint(order), order);
            issued.Status.ShouldBe(HttpStatusCode.OK, issued.Error);
        }

        static JsonArray List(string[] codes) => [.. codes.Select(c => JsonValue.Create(c))];
    }

    /// <summary>What an organization's withdrawn purpose revokes is what was issued for that organization, however it was asked for.</summary>
    [Fact]
    public async Task ACertificateSaysWhichOrganizationItIsFor_AndAPurposeWithdrawnFromAnotherLeavesIt()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        await lab.WithServicesAsync((dbFactory, operatorContext) =>
            new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance).SetFrameworksAsync(lab.TrustDomainId, [new WantedFramework("tefca")]));

        var orders = new[] { (Issue, lab.Reviewed(name: PurposeName)), (IssueForClient, lab.ForClient(name: PurposeName)) };
        foreach (var (endpoint, order) in orders)
        {
            var asked = order.With("authorizedExchangePurposes", new JsonArray("T-TRTMNT"));
            // A purpose is some organization's: without saying whose, it could not be withdrawn from it later.
            var unsaid = await AskAsync(ra, endpoint, asked.Without("organizationId"));
            unsaid.Status.ShouldBe(HttpStatusCode.BadRequest);
            unsaid.Error!.ShouldContain("organizationId");
            (await AskAsync(ra, endpoint, asked)).ShouldBe((HttpStatusCode.OK, null));
        }
        List<IssuedCertificate> issued = [];
        await lab.WithDbAsync(async db => issued = await db.IssuedCertificates.Where(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId).ToListAsync());
        issued.Select(c => c.RaOrganizationId).ShouldBe([Lab.Organization, Lab.Organization]);

        async Task<(HttpStatusCode Status, RevocationApiResult Result)> WithdrawnFromAsync(string? organization)
        {
            var reply = await ra.PostAsJsonAsync("/api/ra/revoke-by-exchange-purpose", new RevocationApiRequest
            {
                SerialNumbers = [.. issued.Select(c => c.SerialNumber)], ExchangePurpose = "T-TRTMNT", OrganizationId = organization,
                SubscriberRef = "Clinic", RequestedBy = "ra@example.test",
            });
            return (reply.StatusCode, (await reply.Content.ReadFromJsonAsync<RevocationApiResult>())!);
        }
        (await WithdrawnFromAsync(null)).Status.ShouldBe(HttpStatusCode.BadRequest);
        var others = await WithdrawnFromAsync("org_other");
        (others.Status, others.Result.Revoked.Count, others.Result.Skipped.Count).ShouldBe((HttpStatusCode.OK, 0, 2));
        var own = await WithdrawnFromAsync(Lab.Organization);
        own.Result.Revoked.ShouldBe(issued.Select(c => c.SerialNumber), ignoreOrder: true);
        own.Result.RevokedWithoutOrganization.ShouldBeEmpty();
    }

    [Fact]
    public async Task ATrustDomainThatAdoptedAFrameworkThisSigyllDoesNotKnow_IssuesNothing_UntilItIsTakenOff()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        await lab.WithDbAsync(async db =>
        {
            db.TrustDomainFrameworks.Add(new TrustDomainFramework
            {
                TrustDomainId = lab.TrustDomainId, FrameworkId = "from-a-newer-sigyll", Settings = """{"anything": 1}""", AdoptedBy = "someone",
            });
            await db.SaveChangesAsync();
        });

        var refused = await AskAsync(ra, IssueForClient, lab.ForClient());
        refused.Status.ShouldBe(HttpStatusCode.Forbidden);
        refused.Error!.ShouldStartWith($"Trust Domain '{lab.TrustDomainName}' cannot issue: It adopted a framework this Sigyll does not know ('from-a-newer-sigyll')");
        (await lab.IssuedAsync()).ShouldBe(0);

        await lab.WithServicesAsync(async (dbFactory, operatorContext) =>
            (await new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance)
                .SetFrameworksAsync(lab.TrustDomainId, [])).ShouldBeEmpty());
        (await AskAsync(ra, IssueForClient, lab.ForClient())).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TheCatalog_SaysWhichFrameworksEachTrustDomainAdopted_WithTheirSettings()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        async Task<string> SaidAsync()
        {
            using var catalog = JsonDocument.Parse(await ra.GetStringAsync("/api/ra/catalog"));
            var trustDomain = catalog.RootElement.GetProperty("trustDomains").EnumerateArray()
                .Single(t => t.GetProperty("id").GetString() == lab.TrustDomainPublicId);
            trustDomain.TryGetProperty("usesExchangePurposes", out _).ShouldBeFalse();
            return trustDomain.GetProperty("frameworks").GetRawText();
        }
        Task AsAdminAsync(Func<TrustDomainService, Task> work) => lab.WithServicesAsync((dbFactory, operatorContext) =>
            work(new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance)));

        (await SaidAsync()).ShouldBe("[]");

        await AsAdminAsync(trustDomains => trustDomains.SetFrameworksAsync(lab.TrustDomainId, [new WantedFramework("tefca")]));
        (await SaidAsync()).ShouldBe("""[{"id":"tefca","settings":{}}]""");

        await AsAdminAsync(trustDomains => trustDomains.SetFrameworksAsync(
            lab.TrustDomainId, [new WantedFramework("tefca", """{"exchangePurposeQueryParameter":"purpose"}""")]));
        (await SaidAsync()).ShouldBe("""[{"id":"tefca","settings":{"exchangePurposeQueryParameter":"purpose"}}]""");

        // What the portal makes of it.
        var read = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!.TrustDomains.Single(t => t.Id == lab.TrustDomainPublicId);
        read.TefcaSettings().ShouldNotBeNull().ExchangePurposeQueryParameter.ShouldBe("purpose");

        // What this Sigyll can't read still has to be listed: a catalog that fails would stop every trust domain.
        await lab.WithDbAsync(async db =>
        {
            (await db.TrustDomainFrameworks.SingleAsync(f => f.TrustDomainId == lab.TrustDomainId)).Settings = """{"fromANewerSigyll":true}""";
            db.TrustDomainFrameworks.Add(new TrustDomainFramework
            {
                TrustDomainId = lab.TrustDomainId, FrameworkId = "from-a-newer-sigyll", Settings = """{"anything":1}""", AdoptedBy = "someone",
            });
            await db.SaveChangesAsync();
        });
        using var unread = JsonDocument.Parse(await SaidAsync());
        unread.RootElement.EnumerateArray().Select(f => (f.GetProperty("id").GetString(), f.GetProperty("settings").GetRawText()))
            .ShouldBe([("tefca", "{}"), ("from-a-newer-sigyll", "{}")], ignoreOrder: true);
    }

    [Fact]
    public async Task WhenAChangeOfFrameworksCannotBeRecorded_NoneOfItIsMade()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.WithDbAsync(async db =>
        {
            db.TrustDomainFrameworks.Add(new TrustDomainFramework
            {
                TrustDomainId = lab.TrustDomainId, FrameworkId = "from-a-newer-sigyll", Settings = "{}", AdoptedBy = "someone",
            });
            await db.SaveChangesAsync();
        });
        Task SaveAsync() => lab.WithServicesAsync((dbFactory, operatorContext) =>
            new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance)
                .SetFrameworksAsync(lab.TrustDomainId, [new WantedFramework("tefca")]));
        var trigger = $"refuse_{Guid.NewGuid():N}";
        // As the owner of the tables: the role Sigyll signs in as can put no trigger on one.
        Task RunAsync(string sql) => app.ExecuteSqlAsync(sql);

        // The database takes the entry for the framework dropped, and not the one for the framework adopted.
        await RunAsync($"""
            CREATE FUNCTION sigil.{trigger}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
            CREATE TRIGGER {trigger} BEFORE INSERT ON sigil."AuditEvents" FOR EACH ROW
                WHEN (NEW."Action" = '{AuditActions.TrustDomainFrameworkAdopted}' AND NEW."TrustDomainId" = {lab.TrustDomainId}) EXECUTE FUNCTION sigil.{trigger}();
            """);
        try
        {
            (await Should.ThrowAsync<DbUpdateException>(SaveAsync)).InnerException!.Message.ShouldContain("refused by the test");
        }
        finally
        {
            await RunAsync($"""DROP TRIGGER {trigger} ON sigil."AuditEvents"; DROP FUNCTION sigil.{trigger}();""");
        }

        async Task<(string[] Frameworks, string[] Audited)> StateAsync()
        {
            (string[], string[]) state = default;
            await lab.WithDbAsync(async db => state = (
                await db.TrustDomainFrameworks.Where(f => f.TrustDomainId == lab.TrustDomainId).Select(f => f.FrameworkId).ToArrayAsync(),
                await db.AuditEvents.Where(e => e.TrustDomainId == lab.TrustDomainId && e.Action.StartsWith("trust-domain.framework-")).OrderBy(e => e.Action).Select(e => e.Action).ToArrayAsync()));
            return state;
        }
        var after = await StateAsync();
        after.Frameworks.ShouldBe(["from-a-newer-sigyll"]);
        after.Audited.ShouldBeEmpty();

        await SaveAsync();
        after = await StateAsync();
        after.Frameworks.ShouldBe(["tefca"]);
        after.Audited.ShouldBe([AuditActions.TrustDomainFrameworkAdopted, AuditActions.TrustDomainFrameworkDropped]);
    }

    [Fact]
    public async Task TwoAdminsAdoptingTheSameFrameworkAtOnce_GiveOneRow_AndTheOtherIsToldToLookAgain()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.WithServicesAsync(async (dbFactory, operatorContext) =>
        {
            await using var other = await dbFactory.CreateDbContextAsync();
            await using var open = await other.Database.BeginTransactionAsync();
            other.TrustDomainFrameworks.Add(new TrustDomainFramework { TrustDomainId = lab.TrustDomainId, FrameworkId = "tefca", AdoptedBy = "other" });
            await other.SaveChangesAsync();

            // It can't see the other's row yet, and waits for it at the unique index.
            var ours = new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance)
                .SetFrameworksAsync(lab.TrustDomainId, [new WantedFramework("tefca")]);
            await using (var watch = await dbFactory.CreateDbContextAsync())
                for (var i = 0; i < 100 && await watch.Database.SqlQueryRaw<int>(
                         "SELECT count(*)::int AS \"Value\" FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%TrustDomainFrameworks%'").SingleAsync() == 0; i++)
                    await Task.Delay(100);
            await open.CommitAsync();

            (await Should.ThrowAsync<InvalidOperationException>(() => ours)).Message.ShouldContain("were changed by someone else in the meantime");
            (await other.TrustDomainFrameworks.AsNoTracking().Where(f => f.TrustDomainId == lab.TrustDomainId).Select(f => f.AdoptedBy).ToListAsync()).ShouldBe(["other"]);
            (await other.AuditEvents.CountAsync(e => e.TrustDomainId == lab.TrustDomainId && e.Action == AuditActions.TrustDomainFrameworkAdopted)).ShouldBe(0);
        });
    }

    [Fact]
    public async Task AnOrderForAnApiClient_SaysWhichClientAndWhichPurposes()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();

        const string noClient = "The order does not say which API client it is for (clientRef).";
        foreach (var client in new[] { null, "", "  " })
            (await AskAsync(ra, IssueForClient, lab.ForClient().With("clientRef", client))).ShouldBe((HttpStatusCode.BadRequest, noClient));
        (await AskAsync(ra, IssueForClient, lab.ForClient().Without("clientRef"))).ShouldBe((HttpStatusCode.BadRequest, noClient));

        const string noPurposes = "The order does not say which exchange purposes the client is authorized for (authorizedExchangePurposes; an empty list for none).";
        (await AskAsync(ra, IssueForClient, lab.ForClient().Without("authorizedExchangePurposes"))).ShouldBe((HttpStatusCode.BadRequest, noPurposes));
        (await AskAsync(ra, IssueForClient, lab.ForClient().With("authorizedExchangePurposes", null))).ShouldBe((HttpStatusCode.BadRequest, noPurposes));
        (await lab.IssuedAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task AnOrderForAnApiClient_CannotAskForARecipesStanding_ItsDatesOrItsIssuer()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        JsonObject Asking(string name) => lab.ForClient(name: name)
            .With("route", "recipe").With("recipeId", "rcp_1").With("untrustedIssuer", true)
            .With("names", new JsonObject { ["recipeId"] = "rcp_1" }).With("evidence", new JsonObject { ["route"] = "Recipe" })
            .With("notBefore", "2020-01-01T00:00:00Z").With("notAfter", "2020-02-01T00:00:00Z")
            .With("window", new JsonObject { ["notBefore"] = "2020-01-01T00:00:00Z", ["notAfter"] = "2020-02-01T00:00:00Z" });
        await lab.WithServicesAsync((dbFactory, operatorContext) =>
            new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance).SetFrameworksAsync(lab.TrustDomainId, [new WantedFramework("tefca")]));

        // A recipe may use the name; this order may not, whatever else it says.
        (await AskAsync(ra, IssueForClient, Asking(PurposeName))).ShouldBe((HttpStatusCode.Forbidden, "The subscriber is not authorized for exchange purpose(s): T-TRTMNT"));

        // A client's certificate here carries a purpose, whatever the order says of itself.
        (await AskAsync(ra, IssueForClient, Asking(PlainName))).Error!.ShouldStartWith(
            "A client certificate in a trust domain that follows TEFCA carries an exchange purpose, and none of its URI names does.");

        // With a name it may have, the rest is not read: the trust domain's own CA signs, from now.
        var reply = await ra.PostAsJsonAsync(IssueForClient, Asking(PurposeName).With("authorizedExchangePurposes", new JsonArray("T-TRTMNT")));
        reply.StatusCode.ShouldBe(HttpStatusCode.OK, await reply.Content.ReadAsStringAsync());
        using var issued = X509Certificate2.CreateFromPem((await reply.Content.ReadFromJsonAsync<ClientIssuanceApiResult>())!.CertificatePem!);
        issued.Issuer.ShouldBe($"CN={lab.RootName}");
        issued.NotBefore.ToUniversalTime().ShouldBe(DateTime.UtcNow, TimeSpan.FromMinutes(5));
        (issued.NotAfter.ToUniversalTime() - issued.NotBefore.ToUniversalTime()).TotalDays.ShouldBe(90, 0.01);
        await lab.WithDbAsync(async db => (await db.AuditEvents
                .Where(e => e.Action == AuditActions.CertificateIssued && e.Succeeded && e.Detail!.Contains(issued.SerialNumber)).SingleAsync()).Detail!
            .ShouldContain("(route api-order; asked by API client client-1; names by the staff grant to API client client-1; exchange purposes authorized for T-TRTMNT)"));
    }

    // ---- asking ----

    private const string Issue = "/api/ra/issue";
    private const string IssueForClient = "/api/ra/issue-for-client";

    private static async Task<(HttpStatusCode Status, string? Error)> AskAsync(HttpClient ra, string endpoint, JsonObject order)
    {
        var reply = await ra.PostAsJsonAsync(endpoint, order);
        var text = await reply.Content.ReadAsStringAsync();
        text.ShouldStartWith("{", customMessage: $"{(int)reply.StatusCode} with no answer to read");
        using var body = JsonDocument.Parse(text);
        return (reply.StatusCode, body.RootElement.GetProperty("error").GetString());
    }

    /// <summary>A trust domain of its own with a root CA and one end-entity profile of 90 days.</summary>
    private sealed class Lab
    {
        /// <summary>The subject of every CSR that does not say otherwise.</summary>
        public const string Subject = "CN=gate.example.test";

        /// <summary>The portal's id of the organization every order is for.</summary>
        public const string Organization = "org_gate";

        private SigyllApp _app = null!;
        private readonly string _tag = Guid.NewGuid().ToString("N")[..8];
        private string _profileId = "";

        public string TrustDomainName => $"Gate {_tag}";
        public string RootName => $"Gate Root {_tag}";
        public int TrustDomainId { get; private set; }
        public string TrustDomainPublicId { get; private set; } = "";

        /// <summary>A person's request that staff approved, as the portal sends it.</summary>
        public JsonObject Reviewed(string? route = IssuanceApiRoutes.Request, string name = PlainName, string type = "Uri") => new()
        {
            ["csrPem"] = Csr(), ["trustDomainId"] = TrustDomainPublicId, ["profileId"] = _profileId, ["route"] = route, ["requesterRef"] = "tester",
            ["raApprovalRef"] = "approved in a test", ["approvedSubject"] = Subject, ["authorizedExchangePurposes"] = new JsonArray(),
            ["organizationId"] = Organization, ["requestedSans"] = Names(name, type),
        };

        /// <summary>An API client's order, as the portal sends it.</summary>
        public JsonObject ForClient(string name = PlainName) => new()
        {
            ["csrPem"] = Csr(), ["trustDomainId"] = TrustDomainPublicId, ["profileId"] = _profileId, ["clientId"] = "client-1", ["clientRef"] = "client-1",
            ["authorizedExchangePurposes"] = new JsonArray(), ["organizationId"] = Organization, ["requestedSans"] = Names(name, "uri"),
        };

        private static JsonArray Names(string name, string type) => [new JsonObject { ["type"] = type, ["value"] = name }];

        public static string Csr(string subject = Subject)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return new CertificateRequest(subject, key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        }

        public static async Task<Lab> CreateAsync(SigyllApp app)
        {
            var lab = new Lab { _app = app };
            await lab.WithServicesAsync(async (dbFactory, operatorContext) =>
            {
                var root = new CertificateProfile
                {
                    Name = lab.RootName, CertificateType = CertificateType.RootCa, KeyAlgorithm = "ECDSA", KeySize = 256, EcdsaCurve = "nistP256",
                    ValidityDays = 3650, IsBasicConstraintsCa = true, KeyUsageFlags = (int)(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign),
                };
                var client = new CertificateProfile
                {
                    Name = $"Gate Client {lab._tag}", CertificateType = CertificateType.EndEntityClient, KeyAlgorithm = "ECDSA", KeySize = 256,
                    EcdsaCurve = "nistP256", ValidityDays = 90, KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
                    AllowAutoIssue = true,
                };
                var trustDomain = new TrustDomain { Name = lab.TrustDomainName };
                await using (var db = await dbFactory.CreateDbContextAsync())
                {
                    db.AddRange(root, client, trustDomain);
                    await db.SaveChangesAsync();
                }
                (lab.TrustDomainId, lab.TrustDomainPublicId, lab._profileId) = (trustDomain.Id, trustDomain.PublicId, client.PublicId);
                var made = await new CertificateIssuanceService(dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance)
                    .IssueCertificateAsync(new CertificateIssuanceRequest
                    {
                        ProfileId = root.Id, TrustDomainId = trustDomain.Id, SubjectDn = $"CN={lab.RootName}", PfxPassword = Password,
                    });
                made.Success.ShouldBeTrue(made.Error);
            });
            return lab;
        }

        public string ProfileName => $"Gate Client {_tag}";

        public Task ChangeProfileAsync(Action<CertificateProfile> change) => WithDbAsync(async db =>
        {
            change(await db.CertificateProfiles.SingleAsync(p => p.PublicId == _profileId));
            await db.SaveChangesAsync();
        });

        public async Task<int> IssuedAsync()
        {
            var count = 0;
            await WithDbAsync(async db => count = await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == TrustDomainId));
            return count;
        }

        public Task WithDbAsync(Func<SigyllDbContext, Task> work) => WithServicesAsync(async (dbFactory, _) =>
        {
            await using var db = await dbFactory.CreateDbContextAsync();
            await work(db);
        });

        public Task WithServicesAsync(Func<IDbContextFactory<SigyllDbContext>, IOperatorContext, Task> work) =>
            _app.WithServicesAsync(async services =>
            {
                var operatorContext = new OperatorContext();
                operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
                await work(services.GetRequiredService<IDbContextFactory<SigyllDbContext>>(), operatorContext);
                return true;
            });
    }
}

/// <summary>Changes one field of an order, leaving the one it was made from alone.</summary>
internal static class OrderJson
{
    public static JsonObject With(this JsonObject order, string field, JsonNode? value)
    {
        var changed = order.DeepClone().AsObject();
        changed[field] = value;
        return changed;
    }

    public static JsonObject Without(this JsonObject order, string field)
    {
        var changed = order.DeepClone().AsObject();
        changed.Remove(field).ShouldBeTrue(field);
        return changed;
    }
}
