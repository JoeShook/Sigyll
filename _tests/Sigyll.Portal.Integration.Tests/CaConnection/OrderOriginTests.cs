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
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Integration.Tests.ApiAccess;
using Sigyll.Portal.Integration.Tests.Requests;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.CaConnection;

/// <summary>
/// What the portal tells the CA of who stands behind each order, for every way a certificate is ordered, and the list
/// of names it sends of its organizations, apps and people.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class OrderOriginTests(PortalApp app)
{
    private const string Password = "a-password-the-app-chose";
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string ClientProfileId = FakeIssuingCa.ClientProfileId;

    private async Task<string> IdOfAsync(string email) => (await app.FindUserAsync(email))!.Id;

    private static void ShouldBe(OrderOrigin? origin, string? personId, string? person, string? organization, string? appName)
    {
        origin.ShouldNotBeNull();
        (origin.RequesterId, origin.RequesterName, origin.OrganizationName, origin.ClientName).ShouldBe((personId, person, organization, appName));
    }

    [Fact]
    public async Task AnAppsOrder_ItsRenewal_ARun_AndTheRenewalOfOneOfARun_NameTheAppsOwnerTheAppAndItsOrganization()
    {
        await using var host = new ApiIssuanceHost(app);
        await host.CaOffersRecipesAsync(SoftwareId, FakeIssuingCa.TestSetId);
        var clinic = await host.OrganizationAsync(SoftwareId);
        var client = await host.ClientAsync(clinic, (SoftwareId, ClientProfileId));
        await host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, FakeIssuingCa.TestSetId));
        var ownerId = await IdOfAsync(client.OwnerEmail);
        var names = new[] { new { type = "uri", value = "https://fhir.example.test/client/1" } };

        var ordered = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = Password, subjectAltNames = names,
            requester = "someone the app named",
        });
        ordered.Status.ShouldBe(HttpStatusCode.Created, ordered.Body);
        var order = host.Ca.Requests.Last();
        ShouldBe(order.Origin, ownerId, client.OwnerEmail, clinic.Name, "Test app");
        // The ids of the app and the organization are the order's own; whom the app named is only a note.
        (order.ClientId, order.OrganizationId, order.RequesterRef).ShouldBe((client.Client.ClientId, clinic.PublicId, "someone the app named"));

        var renewed = await client.PostAsync($"/api/v1/certificates/{ordered.Text("serialNumber")}/renew", new { p12Password = Password });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        host.Ca.Requests.Count.ShouldBe(2);
        host.Ca.Requests.Last().Renewal.ShouldBeTrue();
        ShouldBe(host.Ca.Requests.Last().Origin, ownerId, client.OwnerEmail, clinic.Name, "Test app");

        using (var ran = await client.Http.PostAsync("/api/v1/recipes/run", JsonContent.Create(new
               {
                   trustDomainId = SoftwareId, recipeId = FakeIssuingCa.TestSetId, p12Password = Password, subjectAltNames = names,
               })))
            ran.StatusCode.ShouldBe(HttpStatusCode.OK, await ran.Content.ReadAsStringAsync());
        ShouldBe(host.Ca.RecipeRuns.Last().Origin, ownerId, client.OwnerEmail, clinic.Name, "Test app");

        var serial = await host.WithAsync<PortalDbContext, string?>(db => db.ApiCertificates
            .Where(c => c.ApiClientId == client.Client.Id && c.RecipeRunId != null).OrderBy(c => c.Id).Select(c => c.SerialNumber).FirstAsync());
        var renewedOfSet = await client.PostAsync($"/api/v1/certificates/{serial}/renew", new { p12Password = Password });
        renewedOfSet.Status.ShouldBe(HttpStatusCode.Created, renewedOfSet.Body);
        host.Ca.RecipeRuns.Count.ShouldBe(2);
        host.Ca.RecipeRuns.Last().OnlyEntryId.ShouldNotBeNull();
        ShouldBe(host.Ca.RecipeRuns.Last().Origin, ownerId, client.OwnerEmail, clinic.Name, "Test app");
    }

    [Fact]
    public async Task AnAppForNoOrganization_NamesNone()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));

        var ordered = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = Password,
            subjectAltNames = new[] { new { type = "uri", value = "https://fhir.example.test/client/1" } },
        });

        ordered.Status.ShouldBe(HttpStatusCode.Created, ordered.Body);
        ShouldBe(host.Ca.Requests.Last().Origin, await IdOfAsync(client.OwnerEmail), client.OwnerEmail, null, "Test app");
        host.Ca.Requests.Last().OrganizationId.ShouldBeNull();
    }

    [Fact]
    public async Task APersonsRequest_NamesThePersonWhoMadeIt_NotTheStaffWhoApprovedIt()
    {
        var ca = new FakeCa { Catalog = CatalogueCa.Catalog };
        await using var portal = app.Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient<CaApiClient>().ConfigurePrimaryHttpMessageHandler(() => ca)));
        async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> work) where TService : notnull
        {
            using var scope = portal.Services.CreateScope();
            return await work(scope.ServiceProvider.GetRequiredService<TService>());
        }

        var email = $"origin-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var requesterId = await IdOfAsync(email);
        var organization = new Organization { Name = $"Clinic {Guid.NewGuid():N}" };
        organization.Memberships.Add(new OrganizationMembership { UserId = requesterId });

        async Task IssueAsync()
        {
            var request = await WithAsync<RequestWorkflowService, CertificateRequest>(w => w.SubmitAsync(
                requesterId, null, CatalogueCa.TrustDomainId, CatalogueCa.UdapClientId, [new ApiSanEntry { Type = "Uri", Value = "https://app.example.test/fhir" }],
                PemEncoding.WriteString("CERTIFICATE REQUEST", TestAcmeClient.Csr(["app.example.test"], "CN=app.example.test"))));
            var approved = await WithAsync<RequestWorkflowService, CertificateRequest>(async w => await w.ApproveAsync(await app.StaffAsync("ra-user"), request.Id, "Looks right."));
            approved.Status.ShouldBe(RequestStatus.Issued, approved.FailureReason);
        }

        try
        {
            await IssueAsync();
            ShouldBe(ca.Requests.Last().Origin, requesterId, email, null, null);

            await WithAsync<PortalDbContext, int>(db => { db.Organizations.Add(organization); return db.SaveChangesAsync(); });
            await IssueAsync();
            ShouldBe(ca.Requests.Last().Origin, requesterId, email, organization.Name, null);
            ca.Requests.Last().OrganizationId.ShouldBe(organization.PublicId);
        }
        finally
        {
            await WithAsync<PortalDbContext, int>(db => db.CertificateRequests.Where(r => r.RequesterId == requesterId).ExecuteDeleteAsync());
            await WithAsync<PortalDbContext, int>(db => db.Organizations.Where(o => o.Id == organization.Id).ExecuteDeleteAsync());
        }
    }

    [Fact]
    public async Task AnAcmeOrder_NamesThePersonTheAccountIsBoundTo_OrNobody()
    {
        await using var host = new AcmeHost(app, options => options.RequireExternalAccountBinding = false);

        var email = $"origin-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        var organization = $"Acme {Guid.NewGuid():N}";
        var credential = await host.CreateCredentialAsync(email, await host.CreateOrganizationAsync(organization, email, "origin.example.org"));
        using var bound = await host.ClientAsync();
        (await bound.NewAccountAsync(bound.ExternalAccountBinding(credential.KeyId, credential.MacKey))).Status.ShouldBe(HttpStatusCode.Created);
        await OrderAsync(host, bound, "www.origin.example.org");
        ShouldBe(host.Ca.Requests.Last().Origin, await IdOfAsync(email), email, organization, null);

        using var unbound = await host.ClientAsync();
        (await unbound.NewAccountAsync()).Status.ShouldBe(HttpStatusCode.Created);
        await OrderAsync(host, unbound, "nobody.example.org");
        ShouldBe(host.Ca.Requests.Last().Origin, null, null, null, null);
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

    // ---- The whole list ----

    [Fact]
    public async Task TheList_HasEveryOrganizationAndApp_AndOnlyThePeopleACertificateCanName()
    {
        await using var acme = new AcmeHost(app, options => options.RequireExternalAccountBinding = false);
        await using var host = new ApiIssuanceHost(app);
        var clinic = await host.OrganizationAsync(SoftwareId);
        var client = await host.ClientAsync(clinic, (SoftwareId, ClientProfileId));
        var waiting = await host.RegisterAsync(ECDsa.Create(ECCurve.NamedCurves.nistP256));

        // Someone with a request, someone with an ACME account; and three with neither and no app: an account
        // alone, a member of an organization, and staff.
        async Task<(string Id, string Email)> PersonAsync(params string[] roles)
        {
            var email = $"origin-{Guid.NewGuid():N}@example.test";
            await app.CreateUserAsync(email, roles: roles);
            return (await IdOfAsync(email), email);
        }
        var requester = await PersonAsync();
        var request = await host.WithAsync<PortalDbContext, CertificateRequest>(async db =>
        {
            var added = new CertificateRequest
            {
                RequesterId = requester.Id, TrustDomainId = SoftwareId, TrustDomainName = "Software Trust", ProfileId = ClientProfileId, ProfileName = "Client",
                CsrPem = "csr", SubjectDn = "CN=x", RequestedSansJson = "[]",
            };
            db.CertificateRequests.Add(added);
            await db.SaveChangesAsync();
            return added;
        });
        var holder = await PersonAsync();
        var credential = await acme.CreateCredentialAsync(holder.Email);
        using var acmeClient = await acme.ClientAsync();
        await acmeClient.NewAccountAsync(acmeClient.ExternalAccountBinding(credential.KeyId, credential.MacKey));
        var bystander = await PersonAsync();
        var member = await PersonAsync();
        await host.AddMemberAsync(clinic, member.Email);
        var staff = await PersonAsync("RA");

        try
        {
            var list = await host.WithAsync<PortalDbContext, RaPartiesApiRequest>(db => PartyNames.ReadAsync(db));

            list.Organizations.Single(o => o.Id == clinic.PublicId).Name.ShouldBe(clinic.Name);
            var ownerId = await IdOfAsync(client.OwnerEmail);
            var listedApp = list.Clients.Single(c => c.Id == client.Client.ClientId);
            (listedApp.Name, listedApp.OwnerId).ShouldBe(("Test app", ownerId));

            var people = list.People.ToDictionary(p => p.Id, p => p.Name);
            people[ownerId].ShouldBe(client.OwnerEmail);
            people[await IdOfAsync(waiting.OwnerEmail)].ShouldBe(waiting.OwnerEmail);
            people[requester.Id].ShouldBe(requester.Email);
            people[holder.Id].ShouldBe(holder.Email);
            foreach (var (id, email) in new[] { bystander, member, staff })
            {
                people.ShouldNotContainKey(id);
                people.Values.ShouldNotContain(email);
            }

            // The whole database, whatever the other tests left in it: everyone listed has one of the three.
            var (organizations, apps, known) = await host.WithAsync<PortalDbContext, (int, int, HashSet<string>)>(async db => (
                await db.Organizations.CountAsync(), await db.ApiClients.CountAsync(),
                [
                    .. await db.ApiClients.Select(c => c.OwnerUserId).ToListAsync(), .. await db.CertificateRequests.Select(r => r.RequesterId).ToListAsync(),
                    .. await db.AcmeAccounts.Where(a => a.UserId != null).Select(a => a.UserId!).ToListAsync(),
                ]));
            (list.Organizations.Count, list.Clients.Count).ShouldBe((organizations, apps));
            people.Keys.ShouldBeSubsetOf(known);
        }
        finally
        {
            await host.WithAsync<PortalDbContext, int>(db => db.CertificateRequests.Where(r => r.Id == request.Id).ExecuteDeleteAsync());
        }
    }

    /// <summary>The portal sends the list some twenty seconds after it starts, so this waits for that.</summary>
    [Fact]
    public async Task APortal_SendsTheListSoonAfterItStarts_AndRunsOnWhenTheCaDoesNotKnowIt_OrIsDown()
    {
        await using var takes = new ApiIssuanceHost(app);
        await using var older = new ApiIssuanceHost(app);
        await using var down = new ApiIssuanceHost(app);
        takes.Ca.TakesNames = true;
        down.Ca.Down = true;
        ApiIssuanceHost[] portals = [takes, older, down];
        var client = await takes.ClientAsync();

        for (var end = DateTime.UtcNow.AddSeconds(60); portals.Any(p => p.Ca.NameLists.IsEmpty) && DateTime.UtcNow < end;)
            await Task.Delay(250);

        portals.ShouldAllBe(p => p.Ca.NameLists.Count == 1);
        takes.Ca.NameLists.Single().Clients.ShouldContain(c => c.Id == client.Client.ClientId);
        await Task.Delay(500);   // what each answer leads to
        foreach (var portal in portals)
        {
            var sender = await portal.WithAsync<IEnumerable<IHostedService>, PartyNames>(all => Task.FromResult(all.OfType<PartyNames>().Single()));
            sender.ExecuteTask.ShouldNotBeNull().IsCompleted.ShouldBeFalse();
            (await portal.Browser().GetAsync("/Account/Login")).StatusCode.ShouldBe(HttpStatusCode.OK);
        }

        // It waits for the next time, and does not hold up a portal that stops before then.
        var waiting = await down.WithAsync<IEnumerable<IHostedService>, PartyNames>(all => Task.FromResult(all.OfType<PartyNames>().Single()));
        await waiting.StopAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        waiting.ExecuteTask!.IsCompletedSuccessfully.ShouldBeTrue();
    }
}
