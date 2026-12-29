#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Microsoft.EntityFrameworkCore;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.ApiAccess;
using Sigyll.Portal.Services;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// Rows from before the CA's ids get them from the names they have, once: only a name something has now finds an id,
/// what is left without one gives nothing, and grants or an organization's trust domains that turn out to be the same one.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ReferenceIdsTests(PortalApp app)
{
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string ClientProfileId = FakeIssuingCa.ClientProfileId;
    private const string ServerProfileId = FakeIssuingCa.ServerProfileId;
    private const string TestSetId = FakeIssuingCa.TestSetId;
    private const string Client = FakeIssuingCa.ClientProfile;

    private const string SoftwareNow = "Software (renamed)";
    private const string SoftwareThen = FakeIssuingCa.SoftwareTrust;
    private const string RecipeNow = "Client test suite";
    private const string RecipeThen = FakeIssuingCa.TestSet;
    private const string MergedProfile = "Client (RSA 2048)";
    private const string Retired = "Retired Trust";
    private const string RetiredId = "td_retired-trust";

    /// <summary>
    /// A portal whose CA renamed its software trust domain and its recipe, merged a profile into the client one and
    /// switched a trust domain off. It has finished what it does to older rows when it starts.
    /// </summary>
    private async Task<ApiIssuanceHost> HostAsync()
    {
        var host = new ApiIssuanceHost(app);
        await host.ReferenceIdsFilledAsync();
        host.Ca.TrustDomains.Add(new CatalogTrustDomain { Id = RetiredId, Name = Retired, Enabled = false });
        host.Ca.Profiles.Add(new CatalogProfile { Id = "prof_merged", Name = MergedProfile, CertificateType = "EndEntityClient", ValidityDays = 90 });
        await host.CaMergesProfileAsync("prof_merged", ClientProfileId);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        await host.CaRenamesTrustDomainAsync(SoftwareId, SoftwareNow);
        await host.CaRenamesRecipeAsync(TestSetId, RecipeNow);
        return host;
    }

    private static async Task<(int Filled, int Left)> FillAsync(ApiIssuanceHost host)
    {
        var catalog = await host.WithAsync<CatalogService, CatalogResponse>(c => c.GetCatalogAsync());
        return await host.WithAsync<PortalDbContext, (int, int)>(db => ReferenceIds.FillAsync(db, catalog));
    }

    private static Task SaveAsync(ApiIssuanceHost host, params object[] rows) => host.WithAsync<PortalDbContext>(async db =>
    {
        // One at a time, so the order they are given in is the order of their row numbers.
        foreach (var row in rows)
        {
            db.Add(row);
            await db.SaveChangesAsync();
        }
    });

    private static ApiClientGrant Grant(TestApiClient client, string trustDomain, string profile, string? trustDomainId = null, string? profileId = null) => new()
    {
        ApiClientId = client.Client.Id, TrustDomainName = trustDomain, ProfileName = profile,
        TrustDomainId = trustDomainId, ProfileId = profileId, GrantedBy = "ra@example.test", GrantedAt = DateTime.UtcNow,
    };

    private static ApiClientRecipeGrant RecipeGrant(TestApiClient client, string trustDomain, string recipe, string? trustDomainId = null, string? recipeId = null) => new()
    {
        ApiClientId = client.Client.Id, TrustDomainName = trustDomain, RecipeName = recipe,
        TrustDomainId = trustDomainId, RecipeId = recipeId, GrantedBy = "ra@example.test", GrantedAt = DateTime.UtcNow,
    };

    private static ApiCertificate Certificate(TestApiClient client, string trustDomain, string profile) => new()
    {
        ApiClientId = client.Client.Id, TrustDomainName = trustDomain, ProfileName = profile, SubjectAltNames = "[]",
        Status = ApiCertificateStatus.Failed, CreatedAt = DateTime.UtcNow,
    };

    private static ApiRecipeRun Run(TestApiClient client, string trustDomain, string recipe) => new()
    {
        ApiClientId = client.Client.Id, TrustDomainName = trustDomain, RecipeName = recipe,
        Status = ApiRecipeRunStatus.Failed, Asked = 1, CreatedAt = DateTime.UtcNow,
    };

    private static Task<List<ApiClientGrant>> GrantsAsync(ApiIssuanceHost host, TestApiClient client) =>
        host.WithAsync<PortalDbContext, List<ApiClientGrant>>(db =>
            db.ApiClientGrants.AsNoTracking().Where(g => g.ApiClientId == client.Client.Id).OrderBy(g => g.Id).ToListAsync());

    private static Task<List<ApiClientRecipeGrant>> RecipeGrantsAsync(ApiIssuanceHost host, TestApiClient client) =>
        host.WithAsync<PortalDbContext, List<ApiClientRecipeGrant>>(db =>
            db.ApiClientRecipeGrants.AsNoTracking().Where(g => g.ApiClientId == client.Client.Id).OrderBy(g => g.Id).ToListAsync());

    [Fact]
    public async Task ARow_GetsTheIdsOfWhatHasItsNamesNow_AndNoneForANameNothingHasAnyMore()
    {
        await using var host = await HostAsync();
        var client = await host.ClientAsync();
        // Rows other tests left count too: what this test adds is measured from here.
        var (_, leftBefore) = await FillAsync(host);

        await SaveAsync(host,
            Grant(client, SoftwareNow, FakeIssuingCa.ServerProfile),
            Grant(client, SoftwareThen, Client),
            Grant(client, FakeIssuingCa.RootTrust, MergedProfile),
            Grant(client, "Gone Trust", Client),
            Grant(client, FakeIssuingCa.CsrTrust, "Gone profile"),
            RecipeGrant(client, SoftwareNow, RecipeNow),
            RecipeGrant(client, SoftwareThen, RecipeThen),
            RecipeGrant(client, SoftwareNow, "Gone recipe"),
            Certificate(client, SoftwareThen, MergedProfile),
            Certificate(client, Retired, FakeIssuingCa.ServerProfile),
            Certificate(client, "Gone Trust", "Gone profile"),
            Run(client, SoftwareNow, RecipeNow),
            Run(client, SoftwareNow, RecipeThen),
            Run(client, "Gone Trust", "Gone recipe"));

        // Ten rows had at least one name the CA has now; ten are left with an id missing. The CA does not say what
        // a thing was called before, so a renamed trust domain or recipe and a merged profile are not found.
        (await FillAsync(host)).ShouldBe((10, leftBefore + 10));

        var grants = await GrantsAsync(host, client);
        grants.Select(g => (g.TrustDomainId, g.ProfileId)).ShouldBe(
        [
            (SoftwareId, ServerProfileId), (null, ClientProfileId), (FakeIssuingCa.RootTrustId, null),
            (null, ClientProfileId), (FakeIssuingCa.CsrTrustId, null),
        ]);
        // The names are history: they stay what they were.
        grants.Select(g => g.TrustDomainName).ShouldBe([SoftwareNow, SoftwareThen, FakeIssuingCa.RootTrust, "Gone Trust", FakeIssuingCa.CsrTrust]);
        grants.Select(g => g.ProfileName).ShouldBe([FakeIssuingCa.ServerProfile, Client, MergedProfile, Client, "Gone profile"]);
        (await RecipeGrantsAsync(host, client)).Select(g => (g.TrustDomainId, g.RecipeId)).ShouldBe([(SoftwareId, TestSetId), (null, null), (SoftwareId, null)]);

        var certificates = await host.WithAsync<PortalDbContext, List<ApiCertificate>>(db =>
            db.ApiCertificates.AsNoTracking().Where(c => c.ApiClientId == client.Client.Id).OrderBy(c => c.Id).ToListAsync());
        // A trust domain that is switched off is still the one a record means.
        certificates.Select(c => (c.TrustDomainId, c.ProfileId)).ShouldBe([(null, null), (RetiredId, ServerProfileId), (null, null)]);
        var runs = await host.WithAsync<PortalDbContext, List<ApiRecipeRun>>(db =>
            db.ApiRecipeRuns.AsNoTracking().Where(r => r.ApiClientId == client.Client.Id).OrderBy(r => r.Id).ToListAsync());
        runs.Select(r => (r.TrustDomainId, r.RecipeId)).ShouldBe([(SoftwareId, TestSetId), (SoftwareId, null), (null, null)]);

        // Doing it again finds nothing more to do.
        (await FillAsync(host)).ShouldBe((0, leftBefore + 10));

        // The app has the grants whose names both mean something, and no more.
        var listed = (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray()
            .Select(p => (p.GetProperty("trustDomainId").GetString(), p.GetProperty("profileId").GetString())).ToList();
        listed.ShouldBe([(SoftwareId, ServerProfileId)]);
        (await client.GetAsync("/api/v1/recipes")).Json.GetProperty("recipes").EnumerateArray()
            .ShouldHaveSingleItem().GetProperty("recipeId").GetString().ShouldBe(TestSetId);
    }

    [Fact]
    public async Task AGrantLeftWithoutAnId_ListsNothing_AndIsRefused()
    {
        await using var host = await HostAsync();
        var client = await host.ClientAsync();
        await SaveAsync(host,
            Grant(client, "Gone Trust", Client),
            Grant(client, SoftwareNow, "Gone profile"),
            RecipeGrant(client, "Gone Trust", RecipeNow));
        await FillAsync(host);

        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").GetArrayLength().ShouldBe(0);
        (await client.GetAsync("/api/v1/recipes")).Json.GetProperty("recipes").GetArrayLength().ShouldBe(0);
        // Half a grant is not a grant of whatever the other half could be.
        object[] sans = [new { type = "uri", value = "https://fhir.example.test/r4" }];
        (await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = sans, keyAlgorithm = "ECDSA-P256", p12Password = "a-password-the-app-chose",
        })).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        (await client.PostAsync("/api/v1/recipes/run", new
        {
            trustDomainId = SoftwareId, recipeId = TestSetId, subjectAltNames = sans, p12Password = "a-password-the-app-chose",
        })).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        host.Ca.Requests.ShouldBeEmpty();
        host.Ca.RecipeRuns.ShouldBeEmpty();
    }

    [Fact]
    public async Task GrantsThatMeanTheSamePair_BecomeOne_TheEarliest()
    {
        await using var host = await HostAsync();
        var both = await host.ClientAsync();
        var since = await host.ClientAsync();
        await SaveAsync(host,
            // The same pair twice, neither with its ids yet.
            Grant(both, SoftwareNow, Client),
            Grant(both, SoftwareNow, Client),
            Grant(both, SoftwareNow, FakeIssuingCa.ServerProfile),
            RecipeGrant(both, SoftwareNow, RecipeNow),
            RecipeGrant(both, SoftwareNow, RecipeNow),
            // An older grant, and the same given by id, when the things were called something else, before the older one got its ids.
            Grant(since, SoftwareNow, Client),
            Grant(since, SoftwareThen, Client, SoftwareId, ClientProfileId),
            RecipeGrant(since, SoftwareNow, RecipeNow),
            RecipeGrant(since, SoftwareThen, RecipeThen, SoftwareId, TestSetId));
        var firsts = new[] { (await GrantsAsync(host, both))[0].Id, (await GrantsAsync(host, since))[0].Id };
        var firstRecipes = new[] { (await RecipeGrantsAsync(host, both))[0].Id, (await RecipeGrantsAsync(host, since))[0].Id };

        await FillAsync(host);

        (await GrantsAsync(host, both)).Select(g => (g.TrustDomainId, g.ProfileId)).ShouldBe([(SoftwareId, ClientProfileId), (SoftwareId, ServerProfileId)]);
        (await GrantsAsync(host, since)).Select(g => (g.TrustDomainId, g.ProfileId)).ShouldBe([(SoftwareId, ClientProfileId)]);
        new[] { (await GrantsAsync(host, both))[0].Id, (await GrantsAsync(host, since))[0].Id }.ShouldBe(firsts);
        foreach (var (client, first) in new[] { both, since }.Zip(firstRecipes))
        {
            var kept = (await RecipeGrantsAsync(host, client)).ShouldHaveSingleItem();
            (kept.Id, kept.TrustDomainId, kept.RecipeId).ShouldBe((first, SoftwareId, TestSetId));
        }
    }

    [Fact]
    public async Task ARequestAndAnAcmeOrder_GetTheIdsOfWhatHasTheirNamesNow()
    {
        await using var host = await HostAsync();
        var (_, leftBefore) = await FillAsync(host);
        var requester = $"requester-{Guid.NewGuid():N}";
        var account = new AcmeAccount { Id = Guid.NewGuid(), KeyThumbprint = Guid.NewGuid().ToString("N"), KeyJson = "{}" };
        (string TrustDomain, string Profile)[] named =
        [
            (SoftwareNow, FakeIssuingCa.ServerProfile),
            (SoftwareThen, MergedProfile),
            (Retired, Client),
            ("Gone Trust", Client),
            ("Gone Trust", "Gone profile"),
        ];
        await SaveAsync(host, account);
        foreach (var (trustDomain, profile) in named)
        {
            await SaveAsync(host,
                new CertificateRequest
                {
                    RequesterId = requester, TrustDomainName = trustDomain, ProfileName = profile, SubjectDn = "CN=older.example.test",
                    CsrPem = "-----BEGIN CERTIFICATE REQUEST-----", Status = RequestStatus.Rejected,
                },
                new AcmeOrder
                {
                    Id = Guid.NewGuid(), AccountId = account.Id, TrustDomainName = trustDomain, ProfileName = profile,
                    Status = AcmeOrderStatus.Invalid, CreatedAt = DateTime.UtcNow, ExpiresAt = DateTime.UtcNow,
                });
        }

        // Of each kind, three have a name the CA has now and three are left with an id missing.
        (await FillAsync(host)).ShouldBe((6, leftBefore + 6));

        (string?, string?, string, string)[] expected =
        [
            (SoftwareId, ServerProfileId, SoftwareNow, FakeIssuingCa.ServerProfile),
            (null, null, SoftwareThen, MergedProfile),
            (RetiredId, ClientProfileId, Retired, Client),
            (null, ClientProfileId, "Gone Trust", Client),
            (null, null, "Gone Trust", "Gone profile"),
        ];
        async Task ShouldBeAsExpectedAsync()
        {
            var requests = await host.WithAsync<PortalDbContext, List<CertificateRequest>>(db =>
                db.CertificateRequests.AsNoTracking().Where(r => r.RequesterId == requester).ToListAsync());
            requests.Select(r => (r.TrustDomainId, r.ProfileId, r.TrustDomainName, r.ProfileName)).ShouldBe(expected, ignoreOrder: true);
            var orders = await host.WithAsync<PortalDbContext, List<AcmeOrder>>(db =>
                db.AcmeOrders.AsNoTracking().Where(o => o.AccountId == account.Id).ToListAsync());
            orders.Select(o => (o.TrustDomainId, o.ProfileId, o.TrustDomainName, o.ProfileName)).ShouldBe(expected, ignoreOrder: true);
        }
        await ShouldBeAsExpectedAsync();

        (await FillAsync(host)).ShouldBe((0, leftBefore + 6));
        await ShouldBeAsExpectedAsync();
    }

    [Fact]
    public async Task AnOrganizationsTrustDomains_GetTheirIds_WhateverTheCase_AndOneItHasTwiceBecomesOne()
    {
        await using var host = await HostAsync();
        var (_, leftBefore) = await FillAsync(host);
        var listed = new Organization { Name = $"Listed {Guid.NewGuid():N}" };
        var since = new Organization { Name = $"Since {Guid.NewGuid():N}" };
        await SaveAsync(host, listed, since);
        static OrganizationTrustDomain Held(Organization organization, string name, string? id = null) =>
            new() { OrganizationId = organization.Id, TrustDomainName = name, TrustDomainId = id };
        await SaveAsync(host,
            // One name, typed twice as people type: one trust domain.
            Held(listed, SoftwareNow.ToLowerInvariant()),
            Held(listed, SoftwareNow.ToUpperInvariant()),
            Held(listed, FakeIssuingCa.CsrTrust),
            Held(listed, "Gone Trust"),
            // The name the trust domain had finds nothing.
            Held(listed, SoftwareThen),
            // An older row, and the same trust domain given again by id, when it was called something else, before the older one got its id.
            Held(since, SoftwareNow),
            Held(since, SoftwareThen, SoftwareId));
        async Task<List<(int Id, string? TrustDomainId, string Name)>> OfAsync(Organization organization) =>
            [.. (await host.WithAsync<PortalDbContext, List<OrganizationTrustDomain>>(db =>
                db.OrganizationTrustDomains.AsNoTracking().Where(t => t.OrganizationId == organization.Id).OrderBy(t => t.Id).ToListAsync()))
                .Select(t => (t.Id, t.TrustDomainId, t.TrustDomainName))];
        var (firstListed, firstSince) = ((await OfAsync(listed))[0].Id, (await OfAsync(since))[0].Id);

        (await FillAsync(host)).ShouldBe((4, leftBefore + 2));

        var kept = await OfAsync(listed);
        kept.Select(t => (t.TrustDomainId, t.Name)).ShouldBe(
            [(SoftwareId, SoftwareNow.ToLowerInvariant()), (FakeIssuingCa.CsrTrustId, FakeIssuingCa.CsrTrust), (null, "Gone Trust"), (null, SoftwareThen)]);
        kept[0].Id.ShouldBe(firstListed);
        // Each organization holds its own: what one has twice takes nothing from another.
        (await OfAsync(since)).ShouldBe([(firstSince, SoftwareId, SoftwareNow)]);

        (await FillAsync(host)).ShouldBe((0, leftBefore + 2));
        (await OfAsync(listed)).ShouldBe(kept);
    }

    [Fact]
    public async Task APortalThatStarts_GivesOlderRowsTheirIds()
    {
        await using var before = new ApiIssuanceHost(app);
        await before.ReferenceIdsFilledAsync();
        var client = await before.ClientAsync();
        var organization = new Organization { Name = $"Older {Guid.NewGuid():N}" };
        organization.TrustDomains.Add(new OrganizationTrustDomain { TrustDomainName = FakeIssuingCa.SoftwareTrust });
        await SaveAsync(before, Grant(client, FakeIssuingCa.SoftwareTrust, Client), organization);

        await using var started = new ApiIssuanceHost(app);
        await started.ReferenceIdsFilledAsync();

        var grant = (await GrantsAsync(started, client)).ShouldHaveSingleItem();
        (grant.TrustDomainId, grant.ProfileId).ShouldBe((SoftwareId, ClientProfileId));
        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").GetArrayLength().ShouldBe(1);
        (await started.WithAsync<PortalDbContext, OrganizationTrustDomain>(db =>
            db.OrganizationTrustDomains.AsNoTracking().SingleAsync(t => t.OrganizationId == organization.Id))).TrustDomainId.ShouldBe(SoftwareId);
    }
}
