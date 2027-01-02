#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Integration.Tests.ApiAccess;
using Sigyll.Portal.Integration.Tests.Requests;
using Sigyll.Portal.Services;

namespace Sigyll.Portal.Integration.Tests.Staff;

/// <summary>
/// The search over every certificate the portal had issued, over PostgreSQL: each way of asking is found with the
/// person, organization and app behind it, by any part of what it says, and only by staff. The page is in
/// <see cref="CertificateSearchPageTests"/>.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class CertificateSearchTests(PortalApp app)
{
    private static readonly ClaimsPrincipal Staff = ApiIssuanceHost.Staff;

    private async Task<T> WithSearchAsync<T>(Func<PortalCertificateSearchService, Task<T>> work)
    {
        using var scope = app.Factory.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<PortalCertificateSearchService>());
    }

    private Task<PortalCertificateResult> SearchAsync(PortalCertificateQuery query) => WithSearchAsync(s => s.SearchAsync(Staff, query));

    private async Task<string[]> SerialsAsync(PortalCertificateQuery query)
    {
        var found = await SearchAsync(query);
        found.Total.ShouldBe(found.Rows.Count);
        return [.. found.Rows.Select(r => r.SerialNumber)];
    }

    // ---- As they are issued ----

    [Fact]
    public async Task EachWayOfAsking_IsFoundWithThePersonTheOrganizationAndTheAppBehindIt()
    {
        // An app, for an organization.
        await using var api = new ApiIssuanceHost(app);
        var clinic = await api.OrganizationAsync(FakeIssuingCa.SoftwareTrustId);
        var client = await api.ClientAsync(clinic, (FakeIssuingCa.SoftwareTrustId, FakeIssuingCa.ClientProfileId));
        var ordered = await client.OrderAsync(new
        {
            trustDomainId = FakeIssuingCa.SoftwareTrustId, profileId = FakeIssuingCa.ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = "a-password-the-app-chose",
            subjectAltNames = new[] { new { type = "uri", value = "https://fhir.example.test/client/1" } }, requester = "the front desk",
        });
        ordered.Status.ShouldBe(HttpStatusCode.Created, ordered.Body);

        var row = (await SearchAsync(new() { Text = ordered.Text("serialNumber") })).Rows.ShouldHaveSingleItem();
        (row.Source, row.OrganizationId, row.Organization, row.PersonId, row.Person, row.AppName, row.AppClientId, row.RequestedFor).ShouldBe((
            PortalCertificateSource.Api, clinic.Id, clinic.Name, (await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail,
            "Test app", client.Client.ClientId, "the front desk"));
        (row.TrustDomainName, row.ProfileName, row.Revoked).ShouldBe((FakeIssuingCa.SoftwareTrust, FakeIssuingCa.ClientProfile, false));
        row.Names.ShouldBe(["https://fhir.example.test/client/1"]);
        row.NotAfter.ShouldNotBeNull().ShouldBeGreaterThan(DateTime.UtcNow);

        // Staff revoke it: it is then among the revoked ones.
        var record = await api.WithAsync<PortalDbContext, ApiCertificate>(db => db.ApiCertificates.AsNoTracking().SingleAsync(c => c.SerialNumber == row.SerialNumber));
        await api.WithAsync<Services.ApiAccess.ApiIssuanceService>(s => s.RevokeAsStaffAsync(Staff, record.Id, 4));
        (await SearchAsync(new() { Text = row.SerialNumber, State = PortalCertificateState.Revoked })).Rows.ShouldHaveSingleItem().Revoked.ShouldBeTrue();
        (await SearchAsync(new() { Text = row.SerialNumber, State = PortalCertificateState.NotRevoked })).Total.ShouldBe(0);

        // An ACME client, under an account bound to a person for an organization, and under one bound to no one.
        await using var acme = new AcmeHost(app, options => options.RequireExternalAccountBinding = false);
        var holder = $"search-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(holder);
        var organization = $"Acme {Guid.NewGuid():N}";
        var organizationId = await acme.CreateOrganizationAsync(organization, holder, "search.example.org");
        var credential = await acme.CreateCredentialAsync(holder, organizationId);
        using var bound = await acme.ClientAsync();
        await bound.NewAccountAsync(bound.ExternalAccountBinding(credential.KeyId, credential.MacKey));
        var boundName = $"b{Guid.NewGuid():N}.search.example.org";
        await OrderAsync(acme, bound, boundName);
        using var unbound = await acme.ClientAsync();
        await unbound.NewAccountAsync();
        var unboundName = $"u{Guid.NewGuid():N}.example.org";
        await OrderAsync(acme, unbound, unboundName);

        row = (await SearchAsync(new() { Text = boundName })).Rows.ShouldHaveSingleItem();
        (row.Source, row.OrganizationId, row.Organization, row.PersonId, row.Person, row.AppName, row.RequestedFor).ShouldBe((
            PortalCertificateSource.Acme, organizationId, organization, (await app.FindUserAsync(holder))!.Id, holder, null, null));
        row.Names.ShouldBe([boundName]);
        row.NotAfter.ShouldNotBeNull();
        row = (await SearchAsync(new() { Text = unboundName })).Rows.ShouldHaveSingleItem();
        (row.Source, row.OrganizationId, row.Organization, row.PersonId, row.Person).ShouldBe((PortalCertificateSource.Acme, null, null, null, null));

        // A person on the pages; the staff who approved it are not who asked.
        var ca = new FakeCa { Catalog = CatalogueCa.Catalog };
        await using var portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => ca)));
        using var scope = portal.Services.CreateScope();
        var workflow = scope.ServiceProvider.GetRequiredService<RequestWorkflowService>();
        var email = $"search-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var requesterId = (await app.FindUserAsync(email))!.Id;
        var request = await workflow.SubmitAsync(requesterId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId,
            [new ApiSanEntry { Type = "Uri", Value = "https://app.example.test/fhir" }],
            PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr(["app.example.test"], "CN=app.example.test")));
        try
        {
            // Asked for and not issued: no certificate to find.
            (await SearchAsync(new() { PersonId = requesterId })).Total.ShouldBe(0);
            request = await workflow.ApproveAsync(await app.StaffAsync("ra-user"), request.Id, "Looks right.");
            request.Status.ShouldBe(RequestStatus.Issued, request.FailureReason);

            row = (await SearchAsync(new() { PersonId = requesterId })).Rows.ShouldHaveSingleItem();
            (row.Source, row.SerialNumber, row.OrganizationId, row.PersonId, row.Person, row.AppName, row.RequestedFor).ShouldBe((
                PortalCertificateSource.Request, request.SerialNumber!, null, requesterId, email, null, null));
            row.Names.ShouldBe(["https://app.example.test/fhir"]);
            row.NotAfter.ShouldNotBeNull();
        }
        finally
        {
            await api.WithAsync<PortalDbContext>(db => db.CertificateRequests.Where(r => r.RequesterId == requesterId).ExecuteDeleteAsync());
        }
    }

    private static async Task OrderAsync(AcmeHost host, TestAcmeClient client, string name)
    {
        var order = await client.NewOrderAsync(name);
        order.Status.ShouldBe(HttpStatusCode.Created, order.Body);
        var authorization = await client.PostAsync(order.Json!["authorizations"]!.AsArray().Single()!.GetValue<string>(), null);
        var challenge = authorization.Json!["challenges"]!.AsArray().Single(c => c!["type"]!.GetValue<string>() == "http-01")!;
        var token = challenge["token"]!.GetValue<string>();
        host.Web.ServeChallenge(name, token, client.KeyAuthorization(token));
        (await client.PostAsync(challenge["url"]!.GetValue<string>(), "{}")).Text("status").ShouldBe("valid");
        var finalized = await client.FinalizeAsync(order.Text("finalize"), TestAcmeClient.Csr([name]));
        finalized.Text("status").ShouldBe("valid", finalized.Body);
    }

    // ---- What the text matches ----

    [Fact]
    public async Task Text_MatchesPartOfAnythingTheCertificateSaysOrWhoIsBehindIt_WhateverTheCase()
    {
        await using var records = new CertificateSearchRecords(app);
        var t = records.Tag;
        var (ada, ben, eve) = (
            await records.PersonAsync($"ada.{t}@example.test", $"first-{t}"), await records.PersonAsync($"ben.{t}@example.test", $"second-{t}"),
            await records.PersonAsync($"eve.{t}@example.test", $"third-{t}"));
        var (north, south, west) = (
            await records.OrganizationAsync($"North {t}"), await records.OrganizationAsync($"South {t}"), await records.OrganizationAsync($"West {t}"));
        var scheduler = await records.AppAsync(ada, $"Scheduler {t}", clientId: $"api-cid-{t}");
        var api = await records.ApiAsync(scheduler, 3, north, name: $"https://one-{t}.example.test/fhir", change: c =>
            (c.Subject, c.TrustDomainName, c.ProfileName, c.Requester) = ($"CN=subject-one-{t}", $"Domain one {t}", $"Profile one {t}", $"Desk {t}"));
        var request = await records.RequestAsync(ben, 2, south, name: $"two-{t}.example.test", change: r =>
            (r.SubjectDn, r.TrustDomainName, r.ProfileName) = ($"CN=subject-two-{t}", $"Domain two {t}", $"Profile two {t}"));
        var acme = await records.AcmeAsync(eve, 1, west, name: $"three-{t}.example.test", change: o =>
            (o.TrustDomainName, o.ProfileName) = ($"Domain three {t}", $"Profile three {t}"));

        foreach (var (text, expected) in new[]
                 {
                     (api, api), ($"subject-one-{t}", api), ($"one-{t}.example.test/fh", api), ($"Domain one {t}", api), ($"Profile one {t}", api),
                     ($"Scheduler {t}", api), ($"cid-{t}", api), ($"Desk {t}", api), ($"North {t}", api), ($"ada.{t}@example", api), ($"first-{t}", api),
                     (request, request), ($"subject-two-{t}", request), ($"two-{t}.example", request), ($"Domain two {t}", request), ($"Profile two {t}", request),
                     ($"South {t}", request), ($"ben.{t}@", request), ($"second-{t}", request),
                     (acme, acme), ($"three-{t}.example", acme), ($"Domain three {t}", acme), ($"Profile three {t}", acme),
                     ($"West {t}", acme), ($"eve.{t}@", acme), ($"third-{t}", acme),
                 })
        {
            foreach (var typed in new[] { text, text.ToUpperInvariant(), text.ToLowerInvariant(), $"  {text} " })
                (await SerialsAsync(new() { Text = typed })).ShouldBe([expected], typed);
        }
        (await SerialsAsync(new() { Text = api[4..^4] })).ShouldBe([api]);
        (await SerialsAsync(new() { Text = t })).ShouldBe([acme, request, api]);
        (await SerialsAsync(new() { Text = $"no-such-{t}" })).ShouldBeEmpty();
    }

    [Fact]
    public async Task Text_IsTakenAsItIsWritten()
    {
        await using var records = new CertificateSearchRecords(app);
        var t = records.Tag;
        var ada = await records.PersonAsync($"ada.{t}@example.test");
        var client = await records.AppAsync(ada, $"100%_{t}");
        var api = await records.ApiAsync(client, 3, name: $"https://{t}.example.test/a?x=1&y=it's+me");
        var request = await records.RequestAsync(ada, 2, name: $"o'brien+test@{t}.example.test", change: r => r.SubjectDn = $@"CN=a\,b {t}");
        var acme = await records.AcmeAsync(ada, 1, name: $"café.{t}.example.test");

        (await SerialsAsync(new() { Text = $"100%_{t}" })).ShouldBe([api]);
        (await SerialsAsync(new() { Text = $"1%{t}" })).ShouldBeEmpty();
        (await SerialsAsync(new() { Text = $"100__{t}" })).ShouldBeEmpty();
        (await SerialsAsync(new() { Text = $@"a\,b {t}" })).ShouldBe([request]);
        // The names are kept as JSON, which writes these signs another way.
        (await SerialsAsync(new() { Text = $"{t}.example.test/a?x=1&y=it's+me" })).ShouldBe([api]);
        (await SerialsAsync(new() { Text = $"O'Brien+test@{t}" })).ShouldBe([request]);
        (await SerialsAsync(new() { Text = $"café.{t}" })).ShouldBe([acme]);
        // No text, or only blanks, leaves nothing out.
        (await SerialsAsync(new() { Text = "   ", PersonId = ada })).ShouldBe([acme, request, api]);
    }

    // ---- The filters ----

    [Fact]
    public async Task EachFilter_Narrows_AndTogetherEveryOneMustHold()
    {
        await using var records = new CertificateSearchRecords(app);
        var (ada, ben) = (await records.PersonAsync($"ada.{records.Tag}@example.test"), await records.PersonAsync($"ben.{records.Tag}@example.test"));
        var (north, south) = (await records.OrganizationAsync($"North {records.Tag}"), await records.OrganizationAsync($"South {records.Tag}"));
        var (adasApp, bensApp) = (await records.AppAsync(ada, "Ada's app", south), await records.AppAsync(ben, "Ben's app"));
        // The app acts for the south now; what it ordered when it acted for the north stays the north's.
        var api1 = await records.ApiAsync(adasApp, 10, north);
        var api2 = await records.ApiAsync(bensApp, 9, null, c => c.Status = ApiCertificateStatus.Revoked);
        var request1 = await records.RequestAsync(ada, 8, north, r => r.Status = RequestStatus.Revoked);
        var request2 = await records.RequestAsync(ben, 7, south);
        var acme1 = await records.AcmeAsync(ada, 6, north);
        var acme2 = await records.AcmeAsync(null, 5);

        async Task ShouldFindAsync(PortalCertificateQuery query, params string[] serials)
        {
            query.Text = records.Tag;
            (await SerialsAsync(query)).ShouldBe(serials);
        }
        await ShouldFindAsync(new(), acme2, acme1, request2, request1, api2, api1);
        await ShouldFindAsync(new() { OrganizationId = north }, acme1, request1, api1);
        await ShouldFindAsync(new() { OrganizationId = south }, request2);
        await ShouldFindAsync(new() { PersonId = ada }, acme1, request1, api1);
        await ShouldFindAsync(new() { PersonId = ben }, request2, api2);
        await ShouldFindAsync(new() { PersonId = " " }, acme2, acme1, request2, request1, api2, api1);
        await ShouldFindAsync(new() { Source = PortalCertificateSource.Api }, api2, api1);
        await ShouldFindAsync(new() { Source = PortalCertificateSource.Request }, request2, request1);
        await ShouldFindAsync(new() { Source = PortalCertificateSource.Acme }, acme2, acme1);
        await ShouldFindAsync(new() { State = PortalCertificateState.Revoked }, request1, api2);
        await ShouldFindAsync(new() { State = PortalCertificateState.NotRevoked }, acme2, acme1, request2, api1);

        await ShouldFindAsync(new() { OrganizationId = north, PersonId = ada, Source = PortalCertificateSource.Request, State = PortalCertificateState.Revoked }, request1);
        await ShouldFindAsync(new() { OrganizationId = north, PersonId = ada, State = PortalCertificateState.NotRevoked }, acme1, api1);
        await ShouldFindAsync(new() { OrganizationId = north, PersonId = ben });
        await ShouldFindAsync(new() { Source = PortalCertificateSource.Acme, State = PortalCertificateState.Revoked });
        await ShouldFindAsync(new() { Source = PortalCertificateSource.Acme, State = PortalCertificateState.NotRevoked }, acme2, acme1);
        (await SerialsAsync(new() { PersonId = ada, Text = "nothing says this" })).ShouldBeEmpty();
        // Without the text, a person or an organization made here still has only these.
        (await SerialsAsync(new() { PersonId = ada, OrganizationId = north })).ShouldBe([acme1, request1, api1]);

        (await SearchAsync(new() { Text = api1 })).Rows.Single().Organization.ShouldBe($"North {records.Tag}");
    }

    [Fact]
    public async Task TheNewestComeFirstAcrossTheWaysOfAsking_AndTheCountIsOfAllThatMatch()
    {
        await using var records = new CertificateSearchRecords(app);
        var ada = await records.PersonAsync($"ada.{records.Tag}@example.test");
        var client = await records.AppAsync(ada, "An app");
        var oldestFirst = new List<string>();
        for (var minutesAgo = 40; minutesAgo > 30; minutesAgo -= 3)
        {
            oldestFirst.Add(await records.ApiAsync(client, minutesAgo));
            oldestFirst.Add(await records.AcmeAsync(ada, minutesAgo - 1));
            // Asked for long before: it counts from when it was issued.
            oldestFirst.Add(await records.RequestAsync(ada, minutesAgo - 2, change: r => r.CreatedAt = DateTime.UtcNow.AddDays(-9)));
        }
        string[] newest = [.. Enumerable.Reverse(oldestFirst)];

        async Task<(string[] Serials, int Total)> TakeAsync(int take)
        {
            var found = await SearchAsync(new() { Text = records.Tag, Take = take });
            return ([.. found.Rows.Select(r => r.SerialNumber)], found.Total);
        }
        foreach (var take in new[] { 1, 2, 5, 11, 12, 200, 5000 })
        {
            var (serials, total) = await TakeAsync(take);
            serials.ShouldBe(newest.Take(take), $"take {take}");
            total.ShouldBe(12);
        }
        (await TakeAsync(0)).Serials.ShouldBe([newest[0]]);
        (await TakeAsync(-3)).Serials.ShouldBe([newest[0]]);
        (await SearchAsync(new() { Text = records.Tag, Source = PortalCertificateSource.Acme, Take = 1 })).Total.ShouldBe(4);

        // Nothing is listed until there is a certificate.
        await records.ApiAsync(client, 1, change: c => (c.SerialNumber, c.Status) = (null, ApiCertificateStatus.Failed));
        await records.RequestAsync(ada, 1, change: r => (r.SerialNumber, r.Status) = (null, RequestStatus.PendingRaApproval));
        await records.AcmeAsync(ada, 1, change: o => (o.SerialNumber, o.Status) = (null, AcmeOrderStatus.Pending));
        (await TakeAsync(200)).Total.ShouldBe(12);
    }

    // ---- Who is behind it, when that is gone ----

    [Fact]
    public async Task WhoIsGone_IsStillAnIdWithoutAName_AndAnAccountWithoutAnEmailGoesByItsUserName()
    {
        await using var records = new CertificateSearchRecords(app);
        var (gone, unnamed) = (await records.PersonAsync($"gone.{records.Tag}@example.test"), await records.PersonAsync(null, $"user-{records.Tag}"));
        var organization = await records.OrganizationAsync($"Closed {records.Tag}");
        var client = await records.AppAsync(unnamed, "An app", organization);
        var api = await records.ApiAsync(client, 3, organization);
        var request = await records.RequestAsync(gone, 2, organization);
        var acme = await records.AcmeAsync(gone, 1, organization);

        await records.DeletePersonAsync(gone);
        await records.DeleteOrganizationAsync(organization);

        var rows = (await SearchAsync(new() { Text = records.Tag })).Rows.ToDictionary(r => r.SerialNumber);
        foreach (var serial in new[] { request, acme })
            (rows[serial].PersonId, rows[serial].Person, rows[serial].OrganizationId, rows[serial].Organization).ShouldBe((gone, null, organization, null));
        // Deleting an organization takes it off an app's certificates in the database.
        (rows[api].PersonId, rows[api].Person, rows[api].OrganizationId, rows[api].Organization).ShouldBe((unnamed, $"user-{records.Tag}", null, null));
        // Their certificates are still found together.
        (await SerialsAsync(new() { PersonId = gone })).ShouldBe([acme, request]);
        (await SerialsAsync(new() { OrganizationId = organization })).ShouldBe([acme, request]);
    }

    // ---- What is read from the record ----

    [Fact]
    public async Task Names_AreReadFromEitherKindOfList_AndWhatCannotBeReadIsNoNames()
    {
        await using var records = new CertificateSearchRecords(app);
        var ada = await records.PersonAsync($"ada.{records.Tag}@example.test");

        foreach (var (stored, names) in new (string?, string[])[]
                 {
                     ("""["a.example.test","b.example.test"]""", ["a.example.test", "b.example.test"]),
                     ("""[{"type":"Dns","value":"a.example.test"},{"Type":"Uri","Value":"https://b.example.test"}]""", ["a.example.test", "https://b.example.test"]),
                     ("""[{"type":"Uri","value":"https://a.example.test/?x=1\u0026y=2"}]""", ["https://a.example.test/?x=1&y=2"]),
                     ("""[{"type":"Dns"},{"value":7},{"value":null},5,null,["a"],"c.example.test"]""", ["c.example.test"]),
                     ("[]", []), ("", []), ("  ", []), (null, []), ("""{"value":"a.example.test"}""", []), ("\"a.example.test\"", []), ("[\"a.example", []), ("none", []),
                 })
        {
            var serial = await records.RequestAsync(ada, 1, change: r => r.RequestedSansJson = stored);
            (await SearchAsync(new() { Text = serial })).Rows.Single().Names.ShouldBe(names, stored);
        }
    }

    [Fact]
    public async Task TheExpiry_IsTheFirstCertificatesInUtc_AndNoneWhenThereIsNoneToRead()
    {
        await using var records = new CertificateSearchRecords(app);
        var ada = await records.PersonAsync($"ada.{records.Tag}@example.test");
        var expires = new DateTimeOffset(2031, 7, 4, 12, 30, 15, TimeSpan.Zero);
        var (first, second) = (CertificateSearchRecords.Pem(expires), CertificateSearchRecords.Pem(expires.AddYears(3)));

        foreach (var (pem, expected) in new (string?, DateTime?)[]
                 {
                     (first, expires.UtcDateTime), ($"{first}\n{second}", expires.UtcDateTime), (null, null), ("", null), ("  ", null), ("pem", null),
                     ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", null), ("-----BEGIN CERTIFICATE-----\n***\n-----END CERTIFICATE-----", null),
                     ("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----", null),
                 })
        {
            foreach (var serial in new[] { await records.RequestAsync(ada, 1, change: r => r.CertificatePem = pem), await records.AcmeAsync(ada, 1, change: o => o.CertificatePem = pem) })
            {
                var notAfter = (await SearchAsync(new() { Text = serial })).Rows.Single().NotAfter;
                notAfter.ShouldBe(expected, pem);
                if (notAfter is { } read) read.Kind.ShouldBe(DateTimeKind.Utc);
            }
        }
    }

    // ---- What it can be narrowed to, and by whom ----

    [Fact]
    public async Task TheChoices_AreEveryOrganization_AndThePeopleACertificateCanName_ByName()
    {
        await using var records = new CertificateSearchRecords(app);
        var t = records.Tag;
        var (owner, requester, holder, bystander, gone) = (
            await records.PersonAsync($"c.{t}@example.test"), await records.PersonAsync(null, $"B.{t}"), await records.PersonAsync($"a.{t}@example.test"),
            await records.PersonAsync($"d.{t}@example.test"), await records.PersonAsync($"e.{t}@example.test"));
        var (second, first) = (await records.OrganizationAsync($"B {t}"), await records.OrganizationAsync($"A {t}"));
        await records.AppAsync(owner, "An app");
        await records.RequestAsync(requester, 1);
        await records.RequestAsync(gone, 1);
        await records.AcmeAsync(holder, 1);
        await records.DeletePersonAsync(gone);

        var choices = await WithSearchAsync(s => s.ChoicesAsync(Staff));

        choices.Organizations.Where(o => o.Name.Contains(t)).ShouldBe([(first, $"A {t}"), (second, $"B {t}")]);
        choices.People.Where(p => p.Name.Contains(t)).ShouldBe([(holder, $"a.{t}@example.test"), (requester, $"B.{t}"), (owner, $"c.{t}@example.test")]);
        choices.People.ShouldNotContain(p => p.Id == bystander || p.Id == gone);
        choices.People.Select(p => p.Id).ShouldBeUnique();
    }

    [Fact]
    public async Task OnlyASessionWithAStaffRole_MaySearch()
    {
        foreach (var refused in new[]
                 {
                     new ClaimsPrincipal(), new ClaimsPrincipal(new ClaimsIdentity()),
                     ApiIssuanceHost.Principal("someone", "someone@example.test"), ApiIssuanceHost.Principal("someone", "someone@example.test", "Requester"),
                     // The account is RA staff; this session of it does not carry the role.
                     ApiIssuanceHost.Principal("staff-id", "ra@example.test"),
                     // The role without a signed-in identity is no session.
                     new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "RA")])),
                 })
        {
            (await Should.ThrowAsync<UnauthorizedAccessException>(() => WithSearchAsync(s => s.SearchAsync(refused, new())))).Message.ShouldContain("Only RA staff and portal admins");
            await Should.ThrowAsync<UnauthorizedAccessException>(() => WithSearchAsync(s => s.ChoicesAsync(refused)));
        }
        foreach (var allowed in new[] { ApiIssuanceHost.Staff, ApiIssuanceHost.Admin })
        {
            (await WithSearchAsync(s => s.SearchAsync(allowed, new() { Text = "nothing says this" }))).Total.ShouldBe(0);
            (await WithSearchAsync(s => s.ChoicesAsync(allowed))).ShouldNotBeNull();
        }
    }
}
