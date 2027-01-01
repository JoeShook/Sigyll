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
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Recipes;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;

namespace Sigyll.Integration.Tests;

/// <summary>
/// Who asked for a certificate, from the order the portal sends to the row the CA keeps, over each of the three ways
/// to order, and the names the portal sends of its organizations, apps and people. On PostgreSQL with the schema
/// Flyway builds.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class OrderOriginPostgresTests(SigyllApp app)
{
    private const string Password = "origin-test-pw";
    private const string Parties = "/api/ra/parties";

    private static string NewId(string prefix) => $"{prefix}{Guid.NewGuid():N}";

    /// <summary>One organization, app and person of the portal, known to no other test.</summary>
    private sealed record Asker(string Organization, string App, string Person)
    {
        public static Asker New() => new(NewId("org_"), NewId("api-"), Guid.NewGuid().ToString());

        public OrderOrigin Origin(string suffix = "", bool withApp = true) => new()
        {
            RequesterId = Person, RequesterName = $"ada{suffix}@example.test", OrganizationName = $"Clinic{suffix}", ClientName = withApp ? $"App{suffix}" : null,
        };
    }

    private async Task<List<(RaPartyKind Kind, string Name, string? Owner)>> NamesAsync(Asker asker)
    {
        string[] ids = [asker.Organization, asker.App, asker.Person];
        return await WithDbAsync(async db => (await db.RaParties.Where(p => ids.Contains(p.PartyId)).OrderBy(p => p.Kind).ToListAsync())
            .Select(p => (p.Kind, p.Name, p.OwnerPartyId)).ToList());
    }

    private Task<T> WithDbAsync<T>(Func<SigyllDbContext, Task<T>> work) => app.WithServicesAsync(async services =>
    {
        await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
        return await work(db);
    });

    private Task<IssuedCertificate> StoredAsync(string? serialNumber) =>
        WithDbAsync(db => db.IssuedCertificates.AsNoTracking().SingleAsync(c => c.SerialNumber == serialNumber));

    // ---- The three ways to order ----

    private static string Csr(string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest(subject, key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    private static IssuanceApiRequest PersonsOrder(Lab lab, Asker asker, OrderOrigin? origin) => new()
    {
        CsrPem = Csr("CN=origin.example.test"), ApprovedSubject = "CN=origin.example.test", RaApprovalRef = "ra:someone:1", Route = IssuanceApiRoutes.Request,
        TrustDomainId = lab.TrustDomainId, ProfileId = lab.ProfileId, RequesterRef = asker.Person, AuthorizedExchangePurposes = [],
        RequestedSans = [new() { Type = "uri", Value = "https://origin.example.test/r4" }], OrganizationId = asker.Organization, Origin = origin,
    };

    private static ClientIssuanceApiRequest AppsOrder(Lab lab, Asker asker, OrderOrigin? origin) => new()
    {
        TrustDomainId = lab.TrustDomainId, ProfileId = lab.ProfileId, ClientId = asker.App, ClientRef = asker.App, RequesterRef = " patient-portal team ",
        AuthorizedExchangePurposes = [], KeyAlgorithm = "ECDSA-P256", P12Password = Password,
        RequestedSans = [new() { Type = "uri", Value = "https://origin.example.test/r4" }], OrganizationId = asker.Organization, Origin = origin,
    };

    private static RecipeRunApiRequest AppsRun(Lab lab, Asker asker, OrderOrigin? origin) => new()
    {
        TrustDomainId = lab.TrustDomainId, RecipeId = lab.RecipeId, ClientId = asker.App, ClientRef = asker.App, RequesterRef = "test bench",
        AuthorizedExchangePurposes = [], P12Password = Password,
        RequestedSans = [new() { Type = "uri", Value = "https://origin.example.test/r4" }], OrganizationId = asker.Organization, Origin = origin,
    };

    private async Task<(HttpStatusCode Status, T Result)> SendAsync<T>(string path, object order)
    {
        using var ra = app.RaClient();
        using var reply = await ra.PostAsJsonAsync(path, order);
        return (reply.StatusCode, (await reply.Content.ReadFromJsonAsync<T>())!);
    }

    [Fact]
    public async Task APersonsOrder_KeepsThePerson_AndTheNamesItCarries()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        var (status, result) = await SendAsync<IssuanceApiResult>("/api/ra/issue", PersonsOrder(lab, asker, asker.Origin(withApp: false)));

        status.ShouldBe(HttpStatusCode.OK, result.Error);
        var stored = await StoredAsync(result.SerialNumber);
        (stored.IssuedThroughRa, stored.RaRequesterId, stored.RaOrganizationId, stored.ApiClientId).ShouldBe((true, asker.Person, asker.Organization, null));
        // Only an app says whom it is asking for.
        stored.RaRequestedFor.ShouldBeNull();
        (await NamesAsync(asker)).ShouldBe([(RaPartyKind.Organization, "Clinic", null), (RaPartyKind.Person, "ada@example.test", null)]);
    }

    [Fact]
    public async Task AnAppsOrder_KeepsThePersonTheAppAndWhomItAskedFor_AndTheThreeNames()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        var (status, result) = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, asker.Origin()));

        status.ShouldBe(HttpStatusCode.OK, result.Error);
        var stored = await StoredAsync(result.SerialNumber);
        (stored.RaRequesterId, stored.RaOrganizationId, stored.ApiClientId, stored.RaRequestedFor)
            .ShouldBe((asker.Person, asker.Organization, asker.App, "patient-portal team"));
        (await NamesAsync(asker)).ShouldBe(
            [(RaPartyKind.Organization, "Clinic", null), (RaPartyKind.ApiClient, "App", asker.Person), (RaPartyKind.Person, "ada@example.test", null)]);
    }

    [Fact]
    public async Task ARunOfARecipe_KeepsThemOnEveryCertificateItMakes()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        var (status, result) = await SendAsync<RecipeRunApiResult>("/api/ra/run-recipe-for-client", AppsRun(lab, asker, asker.Origin()));

        status.ShouldBe(HttpStatusCode.OK, result.Error);
        result.Entries.Count.ShouldBe(2);
        foreach (var entry in result.Entries)
        {
            var stored = await StoredAsync(entry.Certificate.SerialNumber);
            (stored.RaRequesterId, stored.RaOrganizationId, stored.ApiClientId, stored.RaRequestedFor)
                .ShouldBe((asker.Person, asker.Organization, asker.App, "test bench"), entry.Label);
        }
        (await NamesAsync(asker)).ShouldBe(
            [(RaPartyKind.Organization, "Clinic", null), (RaPartyKind.ApiClient, "App", asker.Person), (RaPartyKind.Person, "ada@example.test", null)]);
    }

    [Fact]
    public async Task AnOrderThatDoesNotSayWhoIsBehindIt_IsStillIssued_AndNoPersonOrNameIsKept()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        var person = await SendAsync<IssuanceApiResult>("/api/ra/issue", PersonsOrder(lab, asker, null));
        person.Status.ShouldBe(HttpStatusCode.OK, person.Result.Error);
        var byApp = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, null));
        byApp.Status.ShouldBe(HttpStatusCode.OK, byApp.Result.Error);
        var run = await SendAsync<RecipeRunApiResult>("/api/ra/run-recipe-for-client", AppsRun(lab, asker, null));
        run.Status.ShouldBe(HttpStatusCode.OK, run.Result.Error);

        foreach (var serial in new[] { person.Result.SerialNumber, byApp.Result.SerialNumber, run.Result.Entries[0].Certificate.SerialNumber })
        {
            var stored = await StoredAsync(serial);
            (stored.IssuedThroughRa, stored.RaRequesterId, stored.RaOrganizationId).ShouldBe((true, null, asker.Organization));
        }
        (await NamesAsync(asker)).ShouldBeEmpty();
    }

    [Fact]
    public async Task ARefusedOrder_IsRefusedForItsOwnReason_AndTheNextOneIsIssued()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        // The CSR does not say what was approved: the issuance gate refuses it, after the names were taken.
        var bad = PersonsOrder(lab, asker, asker.Origin(withApp: false));
        bad.ApprovedSubject = "CN=another.example.test";
        var refused = await SendAsync<IssuanceApiResult>("/api/ra/issue", bad);
        refused.Status.ShouldBe(HttpStatusCode.Forbidden);
        refused.Result.Error.ShouldNotBeNull().ShouldContain("another.example.test");

        var badKey = AppsOrder(lab, asker, asker.Origin());
        badKey.RequestedSans = [new() { Type = "dns", Value = "not-allowed.example.test" }];
        var refusedApp = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", badKey);
        refusedApp.Result.Success.ShouldBeFalse();
        refusedApp.Result.Error.ShouldNotBeNullOrEmpty();
        ((int)refusedApp.Status).ShouldBeInRange(400, 403);

        (await WithDbAsync(db => db.IssuedCertificates.CountAsync(c => c.RaRequesterId == asker.Person))).ShouldBe(0);
        // The names are true whatever became of the orders.
        (await NamesAsync(asker)).Select(n => n.Name).ShouldBe(["Clinic", "App", "ada@example.test"]);

        (await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, asker.Origin()))).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ALaterOrderWithOtherNames_ReplacesThem_AndCertificatesFromBeforeShowTheNewOnes()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());
        var first = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, asker.Origin()));

        (await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, asker.Origin("-renamed")))).Status.ShouldBe(HttpStatusCode.OK);

        (await NamesAsync(asker)).ShouldBe(
            [(RaPartyKind.Organization, "Clinic-renamed", null), (RaPartyKind.ApiClient, "App-renamed", asker.Person), (RaPartyKind.Person, "ada-renamed@example.test", null)]);
        var id = (await StoredAsync(first.Result.SerialNumber)).Id;
        var origin = await SearchAsync(search => search.OriginAsync(id));
        (origin!.Person!.Name, origin.App!.Name, origin.Organization!.Name).ShouldBe(("ada-renamed@example.test", "App-renamed", "Clinic-renamed"));
    }

    [Fact]
    public async Task IdsAndNotesThatAreBlankOrTooLong_DoNotStopAnOrder()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        var tooLong = AppsOrder(lab, asker, new OrderOrigin { RequesterId = new string('p', 65), RequesterName = "p", OrganizationName = new string('o', 300), ClientName = "App" });
        tooLong.RequesterRef = new string('r', 300);
        var result = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", tooLong);
        result.Status.ShouldBe(HttpStatusCode.OK, result.Result.Error);
        var stored = await StoredAsync(result.Result.SerialNumber);
        (stored.RaRequesterId, stored.RaRequestedFor).ShouldBe((null, new string('r', 256)));
        (await NamesAsync(asker)).ShouldBe([(RaPartyKind.Organization, new string('o', 256), null), (RaPartyKind.ApiClient, "App", null)]);

        var blank = AppsOrder(lab, asker, new OrderOrigin { RequesterId = " ", RequesterName = "p", OrganizationName = " ", ClientName = "" });
        blank.RequesterRef = " ";
        result = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", blank);
        result.Status.ShouldBe(HttpStatusCode.OK, result.Result.Error);
        stored = await StoredAsync(result.Result.SerialNumber);
        (stored.RaRequesterId, stored.RaRequestedFor).ShouldBe((null, null));
        // Nothing said is not a new name.
        (await NamesAsync(asker)).Select(n => n.Name).ShouldBe([new string('o', 256), "App"]);
    }

    [Fact]
    public async Task OrdersAtTheSameMoment_ForSomeoneNew_AreAllIssued_AndNameThemOnce()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());

        var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, asker.Origin()))));

        results.ShouldAllBe(r => r.Status == HttpStatusCode.OK);
        (await NamesAsync(asker)).Count.ShouldBe(3);
        (await WithDbAsync(db => db.IssuedCertificates.CountAsync(c => c.RaRequesterId == asker.Person))).ShouldBe(6);
    }

    // ---- The portal's whole list ----

    private static RaPartiesApiRequest List(Asker asker, string suffix = "", bool withOwner = true) => new()
    {
        Organizations = [new() { Id = asker.Organization, Name = $"Clinic{suffix}" }],
        Clients = [new() { Id = asker.App, Name = $"App{suffix}", OwnerId = withOwner ? asker.Person : null }],
        People = [new() { Id = asker.Person, Name = $"ada{suffix}@example.test" }],
    };

    [Fact]
    public async Task TheWholeList_IsKept_SaysHowManyNamesChanged_AndLeavesAnAppItsOwner()
    {
        var asker = Asker.New();

        (await SendAsync<RaPartiesApiResult>(Parties, List(asker))).ShouldSatisfyAllConditions(
            r => r.Status.ShouldBe(HttpStatusCode.OK), r => r.Result.Changed.ShouldBe(3));
        (await SendAsync<RaPartiesApiResult>(Parties, List(asker))).Result.Changed.ShouldBe(0);
        (await SendAsync<RaPartiesApiResult>(Parties, List(asker, "-renamed", withOwner: false))).Result.Changed.ShouldBe(3);

        (await NamesAsync(asker)).ShouldBe(
            [(RaPartyKind.Organization, "Clinic-renamed", null), (RaPartyKind.ApiClient, "App-renamed", asker.Person), (RaPartyKind.Person, "ada-renamed@example.test", null)]);
        (await SendAsync<RaPartiesApiResult>(Parties, new { })).Result.Changed.ShouldBe(0);
    }

    [Fact]
    public async Task TheWholeList_IsTakenOnlyFromThePortal()
    {
        var asker = Asker.New();
        using var stranger = app.Browser();
        (await stranger.PostAsJsonAsync(Parties, List(asker))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=Test portal call key", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
        var body = JsonSerializer.SerializeToUtf8Bytes(List(asker), JsonSerializerOptions.Web);
        async Task<HttpStatusCode> SignedAsync(byte[] signedBody)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Parties) { Content = new ByteArrayContent(body) { Headers = { ContentType = new("application/json") } } };
            request.Headers.Add(RaCallToken.Header, RaCallToken.Create(key, RaCallKey.KeyIdOf(key), RaCallToken.DefaultIssuer, RaCallToken.DefaultAudience,
                "POST", Parties, signedBody, DateTimeOffset.UtcNow));
            return (await stranger.SendAsync(request)).StatusCode;
        }

        // Signed with a key this CA does not hold, then with one it does; and over another body.
        (await SignedAsync(body)).ShouldBe(HttpStatusCode.Unauthorized);
        (await NamesAsync(asker)).ShouldBeEmpty();
        await app.WithServicesAsync(async services =>
        {
            services.GetRequiredService<OperatorContext>().RunAs(OperatorIdentity.System("order-origin-tests", Permission.Administer));
            return await services.GetRequiredService<RaCallerKeyService>().RegisterAsync($"Names {Guid.NewGuid():N}", certificate.ExportCertificatePem());
        });
        (await SignedAsync("{}"u8.ToArray())).ShouldBe(HttpStatusCode.Unauthorized);
        (await NamesAsync(asker)).ShouldBeEmpty();
        (await SignedAsync(body)).ShouldBe(HttpStatusCode.OK);
        (await NamesAsync(asker)).Count.ShouldBe(3);
    }

    // ---- The search, as PostgreSQL runs it ----

    private Task<T> SearchAsync<T>(Func<CertificateSearchService, Task<T>> work) => app.WithServicesAsync(async services =>
    {
        services.GetRequiredService<OperatorContext>().RunAs(OperatorIdentity.System("order-origin-tests", Permission.View));
        return await work(services.GetRequiredService<CertificateSearchService>());
    });

    [Fact]
    public async Task TheSearch_FindsWhatWasOrdered_ByEveryPartTogether_AndReadsNoPatternInTheText()
    {
        var (lab, asker) = (await Lab.CreateAsync(app), Asker.New());
        var person = await SendAsync<IssuanceApiResult>("/api/ra/issue", PersonsOrder(lab, asker, asker.Origin(withApp: false)));
        var origin = asker.Origin($"_{asker.App[^8..]}%");
        var byApp = await SendAsync<ClientIssuanceApiResult>("/api/ra/issue-for-client", AppsOrder(lab, asker, origin));
        var trustDomainId = await WithDbAsync(db => db.TrustDomains.Where(t => t.PublicId == lab.TrustDomainId).Select(t => t.Id).SingleAsync());

        async Task<string[]> SerialsAsync(CertificateSearchQuery query) =>
            [.. (await SearchAsync(search => search.SearchAsync(query))).Rows.Select(r => r.SerialNumber)];
        string[] both = [byApp.Result.SerialNumber!, person.Result.SerialNumber!];

        (await SerialsAsync(new() { PersonId = asker.Person })).ShouldBe(both);
        (await SerialsAsync(new() { TrustDomainId = trustDomainId, Text = "ORIGIN.EXAMPLE.TEST/R4" })).ShouldBe(both);
        (await SerialsAsync(new() { Text = person.Result.SerialNumber!.ToLowerInvariant() })).ShouldBe([person.Result.SerialNumber]);
        (await SerialsAsync(new() { Text = person.Result.Thumbprint![..30] })).ShouldBe([person.Result.SerialNumber]);
        (await SerialsAsync(new()
        {
            Text = "PATIENT-PORTAL", TrustDomainId = trustDomainId, OrganizationId = asker.Organization, ClientId = asker.App, PersonId = asker.Person,
            Source = CertificateSearchSource.Portal, Status = CertificateSearchStatus.Valid,
        })).ShouldBe([byApp.Result.SerialNumber]);
        // Percent and underscore are letters like any other.
        (await SerialsAsync(new() { Text = origin.ClientName!.ToUpperInvariant() })).ShouldBe([byApp.Result.SerialNumber]);
        (await SerialsAsync(new() { Text = "origin%test", TrustDomainId = trustDomainId })).ShouldBeEmpty();
        (await SerialsAsync(new() { Text = "origin_example", TrustDomainId = trustDomainId })).ShouldBeEmpty();

        var some = await SearchAsync(search => search.SearchAsync(new() { PersonId = asker.Person, Take = 1 }));
        (some.Rows.Count, some.Total).ShouldBe((1, 2));
        var choices = await SearchAsync(search => search.ChoicesAsync());
        choices.People.ShouldContain(new OriginParty(asker.Person, origin.RequesterName));
        choices.Apps.ShouldContain(new OriginParty(asker.App, origin.ClientName));
    }

    /// <summary>A trust domain with a root CA that signs orders, a client profile anyone approved may use, and a recipe of two over it.</summary>
    private sealed record Lab(string TrustDomainId, string ProfileId, string RecipeId)
    {
        public static Task<Lab> CreateAsync(SigyllApp app) => app.WithServicesAsync(async services =>
        {
            var tag = Guid.NewGuid().ToString("N")[..8];
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            var operatorContext = new OperatorContext();
            operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));

            await using var db = await dbFactory.CreateDbContextAsync();
            var root = Profile($"Origin root {tag}", CertificateType.RootCa);
            var client = Profile($"Origin client {tag}", CertificateType.EndEntityClient);
            client.SubjectAltNameTypes = "URI";
            db.CertificateProfiles.AddRange(root, client);
            var trustDomain = new TrustDomain { Name = $"Origin {tag}", ApiSoftwareP12 = true };
            db.TrustDomains.Add(trustDomain);   // it offers every end-entity profile there is when it is made
            await db.SaveChangesAsync();

            var issued = await new CertificateIssuanceService(dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance).IssueCertificateAsync(
                new CertificateIssuanceRequest { ProfileId = root.Id, TrustDomainId = trustDomain.Id, SubjectDn = $"CN=Origin root {tag}", PfxPassword = Password });
            issued.Success.ShouldBeTrue(issued.Error);

            var recipes = new CertificateRecipeService(dbFactory, operatorContext);
            var recipe = await recipes.SaveAsync(new CertificateRecipe
            {
                Name = $"Origin set {tag}",
                Entries =
                [
                    new CertificateRecipeEntry { Label = "good", CertificateProfileId = client.Id, KeyAlgorithm = "ECDSA-P256" },
                    new CertificateRecipeEntry { Label = "revoked", CertificateProfileId = client.Id, KeyAlgorithm = "ECDSA-P256", Fault = "revoked" },
                ],
            });
            await recipes.SetOfferedAsync(trustDomain.Id, [recipe.Id]);
            return new Lab(trustDomain.PublicId, client.PublicId, recipe.PublicId);
        });

        private static CertificateProfile Profile(string name, CertificateType type) => new()
        {
            Name = name, CertificateType = type, KeyAlgorithm = "ECDSA", KeySize = 256, EcdsaCurve = "nistP256", ValidityDays = 365,
            IsBasicConstraintsCa = type == CertificateType.RootCa,
            KeyUsageFlags = (int)(type == CertificateType.RootCa ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign : X509KeyUsageFlags.DigitalSignature),
        };
    }
}
