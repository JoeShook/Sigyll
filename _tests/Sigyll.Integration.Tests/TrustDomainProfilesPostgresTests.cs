#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// A trust domain's own list of certificate profiles, on PostgreSQL with the schema Flyway builds: the rows a new
/// trust domain and a new profile get, what the upgrade gives the ones already there, and the RA API, which lists
/// each trust domain's profiles in its catalog, goes by ids and nothing else, and refuses to issue from a profile a
/// trust domain does not offer.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class TrustDomainProfilesPostgresTests(SigyllApp app)
{
    private const string Password = "issuance-test-pw";

    private static string NotOffered(string profile, string trustDomain) =>
        $"Certificate Profile '{profile}' is not offered in Trust Domain '{trustDomain}'. Add it in the trust domain's settings.";

    [Fact]
    public async Task ANewTrustDomainAndANewProfile_AreLinked_AndDeletingEitherTakesItsRowsAlong()
    {
        var lab = await Lab.CreateAsync(app);

        await lab.WithDbAsync(async db =>
        {
            // The new trust domain offers every profile there is, the presets included.
            var all = await db.CertificateProfiles.CountAsync();
            all.ShouldBeGreaterThan(4);
            (await TrustDomainProfiles.OfferedIn(db, lab.TrustDomainId).CountAsync()).ShouldBe(all);

            // A profile made afterwards joins it.
            var late = new CertificateProfile { Name = $"Late {lab.Tag}", CertificateType = CertificateType.EndEntityServer };
            db.CertificateProfiles.Add(late);
            await db.SaveChangesAsync();
            (await TrustDomainProfiles.OffersAsync(db, lab.TrustDomainId, late.Id)).ShouldBeTrue();

            db.CertificateProfiles.Remove(late);
            await db.SaveChangesAsync();
            (await db.TrustDomainCertificateProfiles.AnyAsync(o => o.CertificateProfileId == late.Id)).ShouldBeFalse();
        });

        var other = await Lab.CreateAsync(app, withCa: false);
        await other.WithDbAsync(async db =>
        {
            db.TrustDomains.Remove(await db.TrustDomains.SingleAsync(t => t.Id == other.TrustDomainId));
            await db.SaveChangesAsync();
            (await db.TrustDomainCertificateProfiles.AnyAsync(o => o.TrustDomainId == other.TrustDomainId)).ShouldBeFalse();
        });
    }

    [Fact]
    public async Task AProfileMergedIntoAnother_TakesItsRowsAlong_AndItsIdLeadsToTheOneThatStayed()
    {
        var lab = await Lab.CreateAsync(app);
        var oldName = $"Old client {lab.Tag}";
        var oldPublicId = PublicIds.New(PublicIds.Profile);
        int oldId = 0, clientId = 0;
        await lab.WithDbAsync(async db =>
        {
            var client = await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client);
            var old = client.Copy();
            (old.Id, old.PublicId, old.Name, old.IsPreset) = (0, oldPublicId, oldName, true);
            old.SanLists.Add(new SanList { Name = $"Names {lab.Tag}", Items = "uri:https://a.example.test" });
            db.CertificateProfiles.Add(old);

            var root = await db.CaCertificates.SingleAsync(c => c.TrustDomainId == lab.TrustDomainId);
            for (var i = 0; i < 3; i++)
            {
                db.IssuedCertificates.Add(new IssuedCertificate
                {
                    IssuingCaCertificate = root, Profile = old, Name = $"leaf {i}", Subject = $"CN=leaf {i}",
                    X509CertificatePem = root.X509CertificatePem, Thumbprint = $"{lab.Tag}{i}", SerialNumber = $"0{i}",
                    NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(30),
                });
            }
            db.CertificateRecipes.Add(new CertificateRecipe
            {
                Name = $"Set {lab.Tag}",
                Entries = [new CertificateRecipeEntry { Label = "good", CertificateProfile = old, KeyAlgorithm = "ECDSA-P256" }],
            });
            await db.SaveChangesAsync();
            (oldId, clientId) = (old.Id, client.Id);
        });

        await app.WithServicesAsync(async services =>
        {
            var operatorContext = new OperatorContext();
            operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
            var merged = await new CertificateProfileMergeService(services.GetRequiredService<IDbContextFactory<SigyllDbContext>>(), operatorContext)
                .MergeAsync(oldId, clientId, addKeys: true, acceptValidity: false);
            merged.Merged.ShouldBeTrue(merged.Error);
            return true;
        });

        await lab.WithDbAsync(async db =>
        {
            (await db.CertificateProfiles.AnyAsync(p => p.Id == oldId)).ShouldBeFalse();
            (await db.IssuedCertificates.CountAsync(c => c.ProfileId == clientId && c.Thumbprint.StartsWith(lab.Tag))).ShouldBe(3);
            (await db.CertificateRecipeEntries.SingleAsync(e => e.CertificateRecipe.Name == $"Set {lab.Tag}")).CertificateProfileId.ShouldBe(clientId);
            (await db.CertificateProfiles.Include(p => p.SanLists).SingleAsync(p => p.Id == clientId)).SanLists.Single().Name.ShouldBe($"Names {lab.Tag}");
            (await db.TrustDomainCertificateProfiles.CountAsync(o => o.CertificateProfileId == clientId && o.TrustDomainId == lab.TrustDomainId)).ShouldBe(1);
            (await db.CertificateProfileFormerNames.SingleAsync(f => f.Name == oldName)).CertificateProfileId.ShouldBe(clientId);
            (await CertificateProfileNames.FindAsync(db, oldPublicId)).ShouldNotBeNull().Id.ShouldBe(clientId);
            (await CertificateProfileNames.FindAsync(db, oldName)).ShouldBeNull();
        });

        using var ra = app.RaClient();
        var catalog = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!;
        catalog.Profiles.Select(p => p.Name).ShouldNotContain(oldName);
        catalog.Profiles.Single(p => p.Name == lab.Client).FormerIds.ShouldBe([oldPublicId]);
        catalog.FindById(lab.TrustDomainPublicId, oldPublicId).ShouldNotBeNull().Profile.Id.ShouldBe(lab.ClientId);
        catalog.FindById(lab.TrustDomainPublicId, oldName).ShouldBeNull();

        // The name is free: the database takes a new profile of that name, and lets it be merged away as well.
        await app.WithServicesAsync(async services =>
        {
            var operatorContext = new OperatorContext();
            operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            CertificateProfile another;
            await using (var db = await dbFactory.CreateDbContextAsync())
                another = (await db.CertificateProfiles.AsNoTracking().SingleAsync(p => p.Id == clientId)).Copy();
            (another.Id, another.PublicId, another.Name) = (0, PublicIds.New(PublicIds.Profile), oldName);
            var saved = await new CertificateProfileService(dbFactory, operatorContext, NullLogger<CertificateProfileService>.Instance).SaveAsync(another);
            await using (var db = await dbFactory.CreateDbContextAsync())
            {
                (await CertificateProfileNames.FindAsync(db, saved.PublicId)).ShouldNotBeNull().Id.ShouldBe(saved.Id);
                (await CertificateProfileNames.FindAsync(db, oldPublicId)).ShouldNotBeNull().Id.ShouldBe(clientId);
            }
            var merged = await new CertificateProfileMergeService(dbFactory, operatorContext).MergeAsync(saved.Id, clientId, addKeys: true, acceptValidity: false);
            merged.Merged.ShouldBeTrue(merged.Error);
            await using (var db = await dbFactory.CreateDbContextAsync())
                (await db.CertificateProfileFormerNames.CountAsync(f => f.Name == oldName && f.CertificateProfileId == clientId)).ShouldBe(2);
            return true;
        });
    }

    [Fact]
    public async Task TheUpgrade_GivesEveryTrustDomainEveryProfile()
    {
        var lab = await Lab.CreateAsync(app, withCa: false);
        var migration = await FlywaySchema.ReadScriptAsync("sigil", "V19__trust_domain_certificate_profiles.sql");
        var fill = migration[migration.IndexOf("INSERT INTO", StringComparison.Ordinal)..];

        // As a database is before the upgrade: trust domains and profiles, and no rows between them.
        await app.ExecuteSqlAsync("SET search_path TO sigil; DELETE FROM \"TrustDomainCertificateProfiles\";");
        await app.ExecuteSqlAsync($"SET search_path TO sigil; {fill}");

        await lab.WithDbAsync(async db =>
        {
            var trustDomains = await db.TrustDomains.CountAsync();
            var profiles = await db.CertificateProfiles.CountAsync();
            (await db.TrustDomainCertificateProfiles.CountAsync()).ShouldBe(trustDomains * profiles);
            (await TrustDomainProfiles.OfferedIn(db, lab.TrustDomainId).CountAsync()).ShouldBe(profiles);
        });
    }

    [Fact]
    public async Task TheCatalog_ListsTheIdsOfTheEndEntityProfilesEachTrustDomainOffers()
    {
        var lab = await Lab.CreateAsync(app, withCa: false);
        var open = await Lab.CreateAsync(app, withCa: false);
        await lab.OfferOnlyAsync(lab.Root, lab.Server);
        using var ra = app.RaClient();

        var json = await ra.GetStringAsync("/api/ra/catalog");
        var catalog = System.Text.Json.JsonSerializer.Deserialize<CatalogResponse>(json, System.Text.Json.JsonSerializerOptions.Web)!;

        // What is offered is said by id, and no name a thing had is given.
        json.ShouldContain("\"profileIds\"");
        json.ShouldContain("\"recipeIds\"");
        foreach (var gone in new[] { "formerNames", "profileNames", "recipeNames" })
            json.ShouldNotContain($"\"{gone}\"", Case.Insensitive);

        // The top-level list is every end-entity profile, whatever a trust domain offers.
        catalog.Profiles.Select(p => p.Name).ShouldContain(lab.Client);
        catalog.Profiles.Select(p => p.Name).ShouldNotContain(lab.Root);
        // CA profiles are not listed, offered or not.
        catalog.TrustDomains.Single(t => t.Name == lab.TrustDomainName).ProfileIds.ShouldBe([lab.ServerId]);
        var everything = catalog.TrustDomains.Single(t => t.Name == open.TrustDomainName).ProfileIds;
        everything.ShouldBe(catalog.Profiles.Select(p => p.Id!), ignoreOrder: true);
        everything.ShouldContain(lab.ClientId);
        everything.ShouldContain(open.ClientId);

        catalog.FindById(lab.TrustDomainPublicId, lab.ServerId).ShouldNotBeNull();
        catalog.FindById(lab.TrustDomainPublicId, lab.ClientId).ShouldBeNull();
        catalog.FindById(open.TrustDomainPublicId, lab.ClientId).ShouldNotBeNull();

        using var stranger = app.Browser();
        (await stranger.GetAsync("/api/ra/catalog")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task TheCatalog_GivesAProfilesCertificatePolicies_InItsOrder_AndAnEmptyListForOneWithNone()
    {
        var lab = await Lab.CreateAsync(app, withCa: false);
        await lab.WithDbAsync(async db =>
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client)).CertificatePolicyOids =
                "2.16.840.1.113883.3.7204.1.5.1;1.3.6.1.4.1.41179.0.2;1.3.6.1.4.1.41179.0.1";
            await db.SaveChangesAsync();
        });
        using var ra = app.RaClient();

        using var catalog = System.Text.Json.JsonDocument.Parse(await ra.GetStringAsync("/api/ra/catalog"));

        string?[] PoliciesOf(string profileId) =>
        [
            .. catalog.RootElement.GetProperty("profiles").EnumerateArray().Single(p => p.GetProperty("id").GetString() == profileId)
                .GetProperty("policyOids").EnumerateArray().Select(o => o.GetString()),
        ];
        PoliciesOf(lab.ClientId).ShouldBe(["2.16.840.1.113883.3.7204.1.5.1", "1.3.6.1.4.1.41179.0.2", "1.3.6.1.4.1.41179.0.1"]);
        PoliciesOf(lab.ServerId).ShouldBeEmpty();
    }

    [Fact]
    public async Task TheCatalogGivesEachThingAnId_AndAnOrderByIdIsIssued_WhateverTheThingIsCalledNow()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();

        var catalog = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!;
        var trustDomain = catalog.TrustDomains.Single(t => t.Name == lab.TrustDomainName);
        var client = catalog.Profiles.Single(p => p.Name == lab.Client);
        trustDomain.Id.ShouldNotBeNull().ShouldMatch("^td_[0-9a-f]{32}$");
        client.Id.ShouldNotBeNull().ShouldMatch("^prof_[0-9a-f]{32}$");
        trustDomain.ProfileIds.ShouldContain(client.Id);
        catalog.Profiles.Select(p => p.Id).Distinct().Count().ShouldBe(catalog.Profiles.Count);

        // Both are renamed, and the save carries other ids too: the names change, the ids do not.
        var renamedTrustDomain = $"Renamed {lab.TrustDomainName}";
        var renamedClient = $"Renamed {lab.Client}";
        await lab.WithDbAsync(async db =>
        {
            var storedTrustDomain = await db.TrustDomains.SingleAsync(t => t.Id == lab.TrustDomainId);
            storedTrustDomain.Name = renamedTrustDomain;
            storedTrustDomain.PublicId = "td_another";
            var storedProfile = await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client);
            storedProfile.Name = renamedClient;
            storedProfile.PublicId = "prof_another";
            await db.SaveChangesAsync();
        });
        await lab.WithDbAsync(async db =>
        {
            (await db.TrustDomains.AsNoTracking().SingleAsync(t => t.Id == lab.TrustDomainId)).PublicId.ShouldBe(trustDomain.Id);
            (await db.CertificateProfiles.AsNoTracking().SingleAsync(p => p.Name == renamedClient)).PublicId.ShouldBe(client.Id);
        });
        var after = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!;
        after.TrustDomains.Single(t => t.Id == trustDomain.Id).Name.ShouldBe(renamedTrustDomain);
        after.Profiles.Single(p => p.Id == client.Id).Name.ShouldBe(renamedClient);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=ids.example.test", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://ids.example.test/fhir" }];

        // Both endpoints read the ids alone. What a caller from before ids sent, a name in a field of its own, is not read.
        async Task<(HttpStatusCode Status, string? Error)> AskAsync(string endpoint, string? trustDomainId, string? profileId)
        {
            var reply = await ra.PostAsJsonAsync(endpoint, new
            {
                csrPem = csr, trustDomainId, profileId, trustDomainName = renamedTrustDomain, profileName = renamedClient,
                route = IssuanceApiRoutes.Request, requesterRef = "tester", raApprovalRef = "approved in a test", approvedSubject = "CN=ids.example.test", clientId = "client-1", clientRef = "client-1",
                authorizedExchangePurposes = Array.Empty<string>(), requestedSans = sans,
            });
            using var body = System.Text.Json.JsonDocument.Parse(await reply.Content.ReadAsStringAsync());
            return (reply.StatusCode, body.RootElement.GetProperty("error").GetString());
        }
        foreach (var endpoint in new[] { "/api/ra/issue", "/api/ra/issue-for-client" })
        {
            var issued = await AskAsync(endpoint, trustDomain.Id, client.Id);
            issued.Status.ShouldBe(HttpStatusCode.OK, $"{endpoint}: {issued.Error}");

            foreach (var notAnId in new[] { null, "", renamedTrustDomain, lab.TrustDomainName, "td_00000000000000000000000000000000" })
                (await AskAsync(endpoint, notAnId, client.Id)).ShouldBe((HttpStatusCode.BadRequest, $"Unknown or disabled trust domain '{notAnId}'."), endpoint);
            foreach (var notAnId in new[] { null, "", renamedClient, lab.Client, "prof_00000000000000000000000000000000" })
                (await AskAsync(endpoint, trustDomain.Id, notAnId)).ShouldBe((HttpStatusCode.BadRequest, $"Unknown profile '{notAnId}'."), endpoint);
        }
        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId)).ShouldBe(2));
    }

    [Fact]
    public async Task TheRaApi_IssuesFromAProfileTheTrustDomainOffers_AndRefusesOneItDoesNot()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=ra.example.test", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://ra.example.test/fhir" }];

        IssuanceApiRequest Reviewed(string profile) => new()
        {
            CsrPem = csr, ProfileId = profile, TrustDomainId = lab.TrustDomainPublicId, Route = IssuanceApiRoutes.Request, RequesterRef = "tester",
            RaApprovalRef = "approved in a test", ApprovedSubject = "CN=ra.example.test", AuthorizedExchangePurposes = [], RequestedSans = sans,
        };
        ClientIssuanceApiRequest ForClient(string profile) => new()
        {
            CsrPem = csr, ProfileId = profile, TrustDomainId = lab.TrustDomainPublicId, ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], RequestedSans = sans,
        };

        var issued = await ra.PostAsJsonAsync("/api/ra/issue", Reviewed(lab.ClientId));
        issued.StatusCode.ShouldBe(HttpStatusCode.OK, await issued.Content.ReadAsStringAsync());
        var forClient = await ra.PostAsJsonAsync("/api/ra/issue-for-client", ForClient(lab.ClientId));
        forClient.StatusCode.ShouldBe(HttpStatusCode.OK, await forClient.Content.ReadAsStringAsync());

        await lab.OfferOnlyAsync(lab.Root, lab.Server);

        var refused = await ra.PostAsJsonAsync("/api/ra/issue", Reviewed(lab.ClientId));
        refused.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await refused.Content.ReadFromJsonAsync<IssuanceApiResult>())!.Error.ShouldBe(NotOffered(lab.Client, lab.TrustDomainName));

        var refusedForClient = await ra.PostAsJsonAsync("/api/ra/issue-for-client", ForClient(lab.ClientId));
        refusedForClient.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var result = (await refusedForClient.Content.ReadFromJsonAsync<ClientIssuanceApiResult>())!;
        result.Error.ShouldBe(NotOffered(lab.Client, lab.TrustDomainName));
        result.Refused.ShouldBeFalse();

        // The profile it still offers is issued as before.
        var stillOffered = await ra.PostAsJsonAsync("/api/ra/issue", Reviewed(lab.ServerId));
        stillOffered.StatusCode.ShouldBe(HttpStatusCode.OK, await stillOffered.Content.ReadAsStringAsync());

        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId)).ShouldBe(3));
    }

    [Fact]
    public async Task EveryEndpointOfTheRaApi_HoldsAnOrderToTheKeysTheProfileAllows_AndTheCatalogNamesThem()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.WithDbAsync(async db =>
        {
            (await db.TrustDomains.SingleAsync(t => t.Id == lab.TrustDomainId)).ApiSoftwareP12 = true;
            await db.SaveChangesAsync();
        });
        using var ra = app.RaClient();
        using var rsa = RSA.Create(2048);
        var csr = new CertificateRequest("CN=ra.example.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://ra.example.test/fhir" }];

        async Task<List<(HttpStatusCode Status, string? Error, string? Pem)>> OrdersAsync()
        {
            var reviewed = await ra.PostAsJsonAsync("/api/ra/issue", new IssuanceApiRequest
            {
                CsrPem = csr, ProfileId = lab.ClientId, TrustDomainId = lab.TrustDomainPublicId, Route = IssuanceApiRoutes.Request, RequesterRef = "tester",
                RaApprovalRef = "approved in a test", ApprovedSubject = "CN=ra.example.test", AuthorizedExchangePurposes = [], RequestedSans = sans,
            });
            var first = (await reviewed.Content.ReadFromJsonAsync<IssuanceApiResult>())!;
            List<(HttpStatusCode, string?, string?)> answers = [(reviewed.StatusCode, first.Error, first.CertificatePem)];
            foreach (var withCsr in new[] { true, false })
            {
                var reply = await ra.PostAsJsonAsync("/api/ra/issue-for-client", new ClientIssuanceApiRequest
                {
                    CsrPem = withCsr ? csr : null, KeyAlgorithm = withCsr ? null : "RSA-2048", P12Password = withCsr ? null : Password,
                    ProfileId = lab.ClientId, TrustDomainId = lab.TrustDomainPublicId, ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], RequestedSans = sans,
                });
                var result = (await reply.Content.ReadFromJsonAsync<ClientIssuanceApiResult>())!;
                answers.Add((reply.StatusCode, result.Error, result.CertificatePem));
            }
            return answers;
        }
        async Task<CatalogProfile> ListedAsync() =>
            (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!.Profiles.Single(p => p.Name == lab.Client);

        // A profile from before the list allows the key it makes, and nothing else.
        (await ListedAsync()).AllowedKeys.ShouldBe(["ECDSA-P256"]);
        foreach (var (status, error, _) in await OrdersAsync())
        {
            status.ShouldBe(HttpStatusCode.BadRequest);
            error.ShouldBe($"Certificate Profile '{lab.Client}' does not allow a RSA-2048 key. It allows: ECDSA-P256.");
        }
        await lab.WithDbAsync(async db =>
        {
            (await db.IssuedCertificates.AnyAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId)).ShouldBeFalse();
            (await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client)).AllowedKeys = "RSA-2048";
            await db.SaveChangesAsync();
        });

        (await ListedAsync()).AllowedKeys.ShouldBe(["ECDSA-P256", "RSA-2048"]);
        foreach (var (status, error, pem) in await OrdersAsync())
        {
            status.ShouldBe(HttpStatusCode.OK, error);
            using var issued = X509Certificate2.CreateFromPem(pem!);
            issued.GetRSAPublicKey().ShouldNotBeNull().KeySize.ShouldBe(2048);
        }
    }

    [Fact]
    public async Task AnOrderWithTheIdOfAProfileMergedAway_IsIssuedFromTheOneThatStayed_ByBothEndpoints()
    {
        var lab = await Lab.CreateAsync(app);
        var oldId = PublicIds.New(PublicIds.Profile);
        var clientId = 0;
        await lab.WithDbAsync(async db =>
        {
            clientId = (await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client)).Id;
            db.CertificateProfileFormerNames.Add(new CertificateProfileFormerName { Name = $"Old client {lab.Tag}", PublicId = oldId, CertificateProfileId = clientId });
            await db.SaveChangesAsync();
        });
        using var ra = app.RaClient();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=ra.example.test", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        List<ApiSanEntry> sans = [new() { Type = "Uri", Value = "https://ra.example.test/fhir" }];

        var reviewed = await ra.PostAsJsonAsync("/api/ra/issue", new IssuanceApiRequest
        {
            CsrPem = csr, ProfileId = oldId, TrustDomainId = lab.TrustDomainPublicId, Route = IssuanceApiRoutes.Request, RequesterRef = "tester",
            RaApprovalRef = "approved in a test", ApprovedSubject = "CN=ra.example.test", AuthorizedExchangePurposes = [], RequestedSans = sans,
        });
        reviewed.StatusCode.ShouldBe(HttpStatusCode.OK, await reviewed.Content.ReadAsStringAsync());
        var forClient = await ra.PostAsJsonAsync("/api/ra/issue-for-client", new ClientIssuanceApiRequest
        {
            CsrPem = csr, ProfileId = oldId, TrustDomainId = lab.TrustDomainPublicId, ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], RequestedSans = sans,
        });
        forClient.StatusCode.ShouldBe(HttpStatusCode.OK, await forClient.Content.ReadAsStringAsync());

        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.Where(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId).Select(c => c.ProfileId).ToListAsync())
                .ShouldBe([clientId, clientId]));

        // The merged one's id is held to the same offer as the id of the one that stayed.
        await lab.OfferOnlyAsync(lab.Root, lab.Server);
        (await ra.PostAsJsonAsync("/api/ra/issue-for-client", new ClientIssuanceApiRequest
        {
            CsrPem = csr, ProfileId = oldId, TrustDomainId = lab.TrustDomainPublicId, ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], RequestedSans = sans,
        })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    /// <summary>A trust domain of its own with four profiles of its own, all offered, and a root CA when asked for.</summary>
    private sealed class Lab
    {
        private SigyllApp _app = null!;

        public string Tag { get; } = Guid.NewGuid().ToString("N")[..8];
        public string TrustDomainName => $"Offers {Tag}";
        public string Root => $"Root {Tag}";
        public string Client => $"Client {Tag}";
        public string Server => $"Server {Tag}";
        public int TrustDomainId { get; private set; }
        public string TrustDomainPublicId { get; private set; } = "";
        public string ClientId { get; private set; } = "";
        public string ServerId { get; private set; } = "";

        public static async Task<Lab> CreateAsync(SigyllApp app, bool withCa = true)
        {
            var lab = new Lab { _app = app };
            await lab.WithServicesAsync(async (dbFactory, operatorContext) =>
            {
                await using (var db = await dbFactory.CreateDbContextAsync())
                {
                    var client = Profile(lab.Client, CertificateType.EndEntityClient);
                    var server = Profile(lab.Server, CertificateType.EndEntityServer);
                    db.CertificateProfiles.AddRange(Profile(lab.Root, CertificateType.RootCa), client, server);
                    var trustDomain = new TrustDomain { Name = lab.TrustDomainName };
                    db.TrustDomains.Add(trustDomain);
                    await db.SaveChangesAsync();
                    lab.TrustDomainId = trustDomain.Id;
                    (lab.TrustDomainPublicId, lab.ClientId, lab.ServerId) = (trustDomain.PublicId, client.PublicId, server.PublicId);
                }

                if (!withCa) return;
                await using var read = await dbFactory.CreateDbContextAsync();
                var rootProfile = await read.CertificateProfiles.SingleAsync(p => p.Name == lab.Root);
                var root = await new CertificateIssuanceService(dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance)
                    .IssueCertificateAsync(new CertificateIssuanceRequest
                    {
                        ProfileId = rootProfile.Id, TrustDomainId = lab.TrustDomainId, SubjectDn = $"CN=Root {lab.Tag}",
                        PfxPassword = Password,
                    });
                root.Success.ShouldBeTrue(root.Error);
            });
            return lab;
        }

        /// <summary>Narrows the trust domain to the named profiles, as an administrator does in its settings.</summary>
        public Task OfferOnlyAsync(params string[] profileNames) => WithServicesAsync(async (dbFactory, operatorContext) =>
        {
            await using var db = await dbFactory.CreateDbContextAsync();
            var ids = await db.CertificateProfiles.Where(p => profileNames.Contains(p.Name)).Select(p => p.Id).ToListAsync();
            await new TrustDomainService(dbFactory, operatorContext, NullLogger<TrustDomainService>.Instance)
                .SetOfferedProfilesAsync(TrustDomainId, ids);
        });

        public Task WithDbAsync(Func<SigyllDbContext, Task> work) => WithServicesAsync(async (dbFactory, _) =>
        {
            await using var db = await dbFactory.CreateDbContextAsync();
            await work(db);
        });

        private Task WithServicesAsync(Func<IDbContextFactory<SigyllDbContext>, IOperatorContext, Task> work) =>
            _app.WithServicesAsync(async services =>
            {
                var operatorContext = new OperatorContext();
                operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));
                await work(services.GetRequiredService<IDbContextFactory<SigyllDbContext>>(), operatorContext);
                return true;
            });

        private static CertificateProfile Profile(string name, CertificateType type) => new()
        {
            Name = name,
            CertificateType = type,
            KeyAlgorithm = "ECDSA",
            KeySize = 256,
            EcdsaCurve = "nistP256",
            ValidityDays = 365,
            IsBasicConstraintsCa = type == CertificateType.RootCa,
            KeyUsageFlags = (int)(type == CertificateType.RootCa
                ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign
                : X509KeyUsageFlags.DigitalSignature),
        };
    }
}
