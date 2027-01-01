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
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Tests;
using CertificateRequest = System.Security.Cryptography.X509Certificates.CertificateRequest;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// The certificate API end to end over PostgreSQL, with a stand-in for the CA: what an app is granted, asking for
/// a certificate with a CSR or with a key the CA makes, repeats, limits, and revoking.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiIssuanceTests(PortalApp app) : IAsyncLifetime
{
    private const string Password = "a-password-the-app-chose";
    private const string Software = FakeIssuingCa.SoftwareTrust;
    private const string Client = FakeIssuingCa.ClientProfile;
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string ClientProfileId = FakeIssuingCa.ClientProfileId;

    private ApiIssuanceHost _host = null!;

    public Task InitializeAsync()
    {
        _host = new ApiIssuanceHost(app);
        return Task.CompletedTask;
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private static object[] Sans(params string[] uris) => [.. uris.Select(u => new { type = "uri", value = u })];

    private static object KeyOrder(string algorithm = "ECDSA-P256", string trustDomainId = SoftwareId, string? password = Password, string profileId = ClientProfileId) => new
    {
        trustDomainId,
        profileId,
        subjectAltNames = Sans("https://fhir.example.test/r4"),
        keyAlgorithm = algorithm,
        p12Password = password,
    };

    private static object CsrOrder(ECDsa key, string trustDomainId = SoftwareId, string requester = "someone@example.test") => new
    {
        trustDomainId,
        profileId = ClientProfileId,
        subjectAltNames = Sans("https://fhir.example.test/r4"),
        requester,
        csr = new CertificateRequest("CN=An app", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
    };

    [Fact]
    public async Task Profiles_AreWhatStaffGrantedTheApp()
    {
        var client = await _host.ClientAsync();
        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").GetArrayLength().ShouldBe(0);

        await _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, ClientProfileId));
        await _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, FakeIssuingCa.CsrTrustId, ClientProfileId));
        await _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, FakeIssuingCa.RootTrustId, ClientProfileId));

        var reply = await client.GetAsync("/api/v1/profiles");
        reply.Status.ShouldBe(HttpStatusCode.OK, reply.Body);
        var profiles = reply.Json.GetProperty("profiles").EnumerateArray().ToList();
        profiles.Select(p => p.GetProperty("trustDomain").GetString()).ShouldBe([FakeIssuingCa.CsrTrust, FakeIssuingCa.RootTrust, Software]);
        profiles.Select(p => p.GetProperty("trustDomainId").GetString()).ShouldBe([FakeIssuingCa.CsrTrustId, FakeIssuingCa.RootTrustId, SoftwareId]);
        profiles.ShouldAllBe(p => p.GetProperty("profileId").GetString() == ClientProfileId);

        var csrOnly = profiles[0];
        csrOnly.GetProperty("profile").GetString().ShouldBe(Client);
        csrOnly.GetProperty("description").GetString().ShouldBe("Client certificates");
        csrOnly.GetProperty("certificateType").GetString().ShouldBe("EndEntityClient");
        csrOnly.GetProperty("sanTypes").EnumerateArray().Select(s => s.GetString()).ShouldBe(["uri", "dns"]);
        csrOnly.GetProperty("maxValidityDays").GetInt32().ShouldBe(FakeIssuingCa.MaxValidityDays);
        csrOnly.GetProperty("serverMadeKey").GetBoolean().ShouldBeFalse();
        csrOnly.GetProperty("keyAlgorithms").GetArrayLength().ShouldBe(0);

        profiles[1].GetProperty("serverMadeKey").GetBoolean().ShouldBeTrue();
        profiles[1].GetProperty("p12IncludesRoot").GetBoolean().ShouldBeTrue();
        profiles[2].GetProperty("p12IncludesRoot").GetBoolean().ShouldBeFalse();
        profiles[2].GetProperty("keyAlgorithms").EnumerateArray().Select(a => a.GetString()).ShouldContain("ML-DSA-87");
    }

    [Fact]
    public async Task Profiles_SayWhichKeysEachProfileAllows_AndAnOrderForAnotherKeyIsRefusedBeforeTheCaIsAsked()
    {
        // A portal of its own: what its CA's profile allows changes here.
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId), (FakeIssuingCa.CsrTrustId, ClientProfileId));
        async Task<List<JsonElement>> ListedAsync() =>
            (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray().ToList();
        static string?[] Strings(JsonElement entry, string name) =>
            [.. entry.GetProperty(name).EnumerateArray().Select(k => k.GetString())];

        // A CA from before profiles listed their keys: every key it makes is offered, and it decides.
        var before = await ListedAsync();
        Strings(before[1], "keyAlgorithms").ShouldBe([.. ClientKeyAlgorithms.All]);
        before[1].GetProperty("allowedKeys").ValueKind.ShouldBe(JsonValueKind.Null);
        before[1].GetProperty("defaultKey").ValueKind.ShouldBe(JsonValueKind.Null);

        // SLH-DSA is a key a CSR may carry; the CA does not make one for an API client.
        await host.CaAllowsKeysAsync("ECDSA-P384", "RSA-2048", "ECDSA-P521", "ML-DSA-65", "SLH-DSA-SHA2-128s");
        var listed = await ListedAsync();
        listed[0].GetProperty("trustDomain").GetString().ShouldBe(FakeIssuingCa.CsrTrust);
        Strings(listed[0], "keyAlgorithms").ShouldBeEmpty();
        Strings(listed[0], "allowedKeys").ShouldBe(["ECDSA-P384", "RSA-2048", "ECDSA-P521", "ML-DSA-65", "SLH-DSA-SHA2-128s"]);
        Strings(listed[1], "keyAlgorithms").ShouldBe(["RSA-2048", "ECDSA-P384", "ECDSA-P521", "ML-DSA-65"]);
        Strings(listed[1], "allowedKeys").ShouldBe(["ECDSA-P384", "RSA-2048", "ECDSA-P521", "ML-DSA-65", "SLH-DSA-SHA2-128s"]);
        listed[1].GetProperty("defaultKey").GetString().ShouldBe("ECDSA-P384");

        var issuedBefore = host.Ca.Requests.Count;
        var refused = (await client.OrderAsync(KeyOrder("ECDSA-P256"))).ShouldBeProblem(HttpStatusCode.BadRequest, "key-not-allowed");
        refused.Text("detail")!.ShouldStartWith($"Profile '{Client}' allows: ECDSA-P384, RSA-2048, ECDSA-P521, ML-DSA-65, SLH-DSA-SHA2-128s.");
        host.Ca.Requests.Count.ShouldBe(issuedBefore);

        (await client.OrderAsync(KeyOrder("ecdsa-p384"))).Status.ShouldBe(HttpStatusCode.Created);
        (await client.OrderAsync(KeyOrder("ECDSA-P521"))).Status.ShouldBe(HttpStatusCode.Created);

        // A profile that does not allow P-521 does not list it, and an order for it never reaches the CA.
        await host.CaAllowsKeysAsync("ECDSA-P384");
        Strings((await ListedAsync())[1], "keyAlgorithms").ShouldBe(["ECDSA-P384"]);
        issuedBefore = host.Ca.Requests.Count;
        (await client.OrderAsync(KeyOrder("ECDSA-P521"))).ShouldBeProblem(HttpStatusCode.BadRequest, "key-not-allowed");
        host.Ca.Requests.Count.ShouldBe(issuedBefore);
    }

    [Fact]
    public async Task Profiles_CarryTheCertificatePoliciesTheCaWrites_AndAnEmptyListWhenThereAreNone()
    {
        // A portal of its own: what its CA's profiles say changes here.
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId), (SoftwareId, FakeIssuingCa.ServerProfileId));
        async Task<string?[]> PoliciesAsync(string profileId)
        {
            var reply = await client.GetAsync("/api/v1/profiles");
            reply.Status.ShouldBe(HttpStatusCode.OK, reply.Body);
            var entry = reply.Json.GetProperty("profiles").EnumerateArray().Single(p => p.GetProperty("profileId").GetString() == profileId);
            return [.. entry.GetProperty("policyOids").EnumerateArray().Select(o => o.GetString())];
        }

        (await PoliciesAsync(ClientProfileId)).ShouldBeEmpty();

        // In the CA's order, which is not sorted here. A null from the CA is an empty list to the app.
        host.Ca.Profiles.Single(p => p.Id == ClientProfileId).PolicyOids = ["2.16.840.1.113883.3.7204.1.5.1", "1.3.6.1.4.1.41179.0.2"];
        host.Ca.Profiles.Single(p => p.Id == FakeIssuingCa.ServerProfileId).PolicyOids = null!;
        await host.CatalogChangedAsync();

        (await PoliciesAsync(ClientProfileId)).ShouldBe(["2.16.840.1.113883.3.7204.1.5.1", "1.3.6.1.4.1.41179.0.2"]);
        (await PoliciesAsync(FakeIssuingCa.ServerProfileId)).ShouldBeEmpty();
    }

    /// <summary>A profile the CA has beside the client one, offered in the software trust domain until it is merged.</summary>
    private const string OldId = "prof_client-rsa-2048";
    private const string OldName = "Client (RSA 2048)";

    private static Task CaHasTheOldProfileAsync(ApiIssuanceHost host)
    {
        host.Ca.Profiles.Add(new CatalogProfile
        {
            Id = OldId, Name = OldName, CertificateType = "EndEntityClient", AllowedSanTypes = "URI;DNS", ValidityDays = FakeIssuingCa.MaxValidityDays,
        });
        return host.CaOffersAsync(SoftwareId, ClientProfileId, FakeIssuingCa.ServerProfileId, OldId);
    }

    [Theory]
    [InlineData(OldId)]
    [InlineData(ClientProfileId)]
    public async Task AfterTheCaMergesAProfileIntoAnother_AGrantOfEither_CoversAnOrderForEither(string grantedId)
    {
        await using var host = new ApiIssuanceHost(app);
        await CaHasTheOldProfileAsync(host);
        var client = await host.ClientAsync((SoftwareId, grantedId), (SoftwareId, FakeIssuingCa.ServerProfileId));

        // Before the merge they are two profiles, and only the one granted is the client's.
        var otherId = grantedId == OldId ? ClientProfileId : OldId;
        (await client.OrderAsync(KeyOrder(profileId: grantedId))).Status.ShouldBe(HttpStatusCode.Created);
        (await client.OrderAsync(KeyOrder(profileId: otherId))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");

        await host.CaMergesProfileAsync(OldId, ClientProfileId);

        // The list gives the profile that stayed, once, whichever of the two was granted.
        var listed = (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray().ToList();
        listed.Select(p => (p.GetProperty("profileId").GetString(), p.GetProperty("profile").GetString())).ShouldBe(
            [(ClientProfileId, Client), (FakeIssuingCa.ServerProfileId, FakeIssuingCa.ServerProfile)], ignoreOrder: true);
        listed.Select(p => p.TryGetProperty("formerNames", out _)).ShouldAllBe(has => !has);

        // The order may carry either id. What is issued, asked of the CA and recorded is the profile that stayed.
        foreach (var id in new[] { ClientProfileId, OldId })
        {
            var issued = await client.OrderAsync(KeyOrder(profileId: id));
            issued.Status.ShouldBe(HttpStatusCode.Created, issued.Body);
            issued.Text("profileId").ShouldBe(ClientProfileId);
            issued.Text("profile").ShouldBe(Client);
        }
        host.Ca.Requests.Select(r => r.ProfileId).ShouldBe([grantedId, ClientProfileId, ClientProfileId]);

        // A profile the client was never granted is still not its to order, whatever was merged.
        var other = await host.ClientAsync((SoftwareId, FakeIssuingCa.ServerProfileId));
        (await other.OrderAsync(KeyOrder())).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        (await other.OrderAsync(KeyOrder(profileId: OldId))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
    }

    [Fact]
    public async Task GrantsOfBothProfiles_AreListedOnce_AfterTheCaMergedThem()
    {
        await using var host = new ApiIssuanceHost(app);
        await CaHasTheOldProfileAsync(host);
        var client = await host.ClientAsync((SoftwareId, OldId), (SoftwareId, ClientProfileId));
        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").GetArrayLength().ShouldBe(2);

        await host.CaMergesProfileAsync(OldId, ClientProfileId);

        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray()
            .ShouldHaveSingleItem().GetProperty("profileId").GetString().ShouldBe(ClientProfileId);
    }

    [Fact]
    public async Task ARenameAtTheCa_ChangesNothingForAnApp_ButTheNamesItIsShown()
    {
        const string trustDomainNow = "Software (renamed)";
        const string profileNow = "Client (renamed)";
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        var before = await client.OrderAsync(KeyOrder());
        before.Status.ShouldBe(HttpStatusCode.Created, before.Body);

        await host.CaRenamesTrustDomainAsync(SoftwareId, trustDomainNow);
        await host.CaRenamesProfileAsync(ClientProfileId, profileNow);

        // The same ids, under the names they have now.
        var listed = (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray().ShouldHaveSingleItem();
        listed.GetProperty("trustDomainId").GetString().ShouldBe(SoftwareId);
        listed.GetProperty("trustDomain").GetString().ShouldBe(trustDomainNow);
        listed.GetProperty("profileId").GetString().ShouldBe(ClientProfileId);
        listed.GetProperty("profile").GetString().ShouldBe(profileNow);

        // The same order still works, and its certificate has the names of now; the earlier one keeps those of then.
        var after = await client.OrderAsync(KeyOrder());
        after.Status.ShouldBe(HttpStatusCode.Created, after.Body);
        (after.Text("trustDomain"), after.Text("profile")).ShouldBe((trustDomainNow, profileNow));
        var earlier = await client.GetAsync($"/api/v1/certificates/{before.Text("serialNumber")}");
        (earlier.Text("trustDomain"), earlier.Text("profile")).ShouldBe((Software, Client));
        (earlier.Text("trustDomainId"), earlier.Text("profileId")).ShouldBe((SoftwareId, ClientProfileId));

        // It is one trust domain and one profile: the pair can't be granted a second time under the new names.
        (await Should.ThrowAsync<ApiClientException>(() =>
            host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, ClientProfileId))))
            .Message.ShouldBe("The app already has that.");

        // An app with no grant there is still refused.
        var other = await host.ClientAsync((FakeIssuingCa.RootTrustId, ClientProfileId));
        (await other.OrderAsync(KeyOrder())).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
    }

    [Fact]
    public async Task AGrantAskedForByTheIdOfAMergedProfile_IsForTheProfileThatStayed_AndIsNotGivenTwice()
    {
        await using var host = new ApiIssuanceHost(app);
        await CaHasTheOldProfileAsync(host);
        var client = await host.ClientAsync();
        await host.CaMergesProfileAsync(OldId, ClientProfileId);

        await host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, OldId));

        foreach (var again in new[] { OldId, ClientProfileId })
            (await Should.ThrowAsync<ApiClientException>(() =>
                host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, again))))
                .Message.ShouldBe("The app already has that.");
        var kept = await host.WithAsync<PortalDbContext, ApiClientGrant>(db => db.ApiClientGrants.AsNoTracking().SingleAsync(g => g.ApiClientId == client.Client.Id));
        (kept.ProfileId, kept.ProfileName).ShouldBe((ClientProfileId, Client));
        (await client.OrderAsync(KeyOrder())).Status.ShouldBe(HttpStatusCode.Created);
        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray()
            .ShouldHaveSingleItem().GetProperty("profile").GetString().ShouldBe(Client);
    }

    [Fact]
    public async Task AnOrder_ByNameOnly_IsRefused_AndSaysWhichIdToSend()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        object Named(string? trustDomainId, string? profileId) => new
        {
            trustDomain = Software, profile = Client, trustDomainId, profileId,
            subjectAltNames = Sans("https://fhir.example.test/r4"), keyAlgorithm = "ECDSA-P256", p12Password = Password,
        };

        (await client.OrderAsync(new
        {
            trustDomain = Software, profile = Client,
            subjectAltNames = Sans("https://fhir.example.test/r4"), keyAlgorithm = "ECDSA-P256", p12Password = Password,
        })).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldStartWith("trustDomainId is required");
        (await client.OrderAsync(Named(SoftwareId, null)))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldStartWith("profileId is required");
        // A name in the place of an id is an id the CA does not have.
        (await client.OrderAsync(KeyOrder(trustDomainId: Software, profileId: Client))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        _host.Ca.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ACertificate_SaysWhichTrustDomainAndProfileItIsFrom_ById()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        var issued = await client.OrderAsync(KeyOrder());
        issued.Status.ShouldBe(HttpStatusCode.Created, issued.Body);

        var detail = (await client.GetAsync($"/api/v1/certificates/{issued.Text("serialNumber")}")).Json;
        var summary = (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").EnumerateArray().ShouldHaveSingleItem();

        foreach (var said in new[] { issued.Json, detail, summary })
        {
            said.GetProperty("trustDomainId").GetString().ShouldBe(SoftwareId);
            said.GetProperty("trustDomain").GetString().ShouldBe(Software);
            said.GetProperty("profileId").GetString().ShouldBe(ClientProfileId);
            said.GetProperty("profile").GetString().ShouldBe(Client);
        }
        var asked = _host.Ca.Requests.ShouldHaveSingleItem();
        (asked.TrustDomainId, asked.ProfileId).ShouldBe((SoftwareId, ClientProfileId));
    }

    [Fact]
    public async Task WithoutACatalog_AnOrderSaysTheCaCannotBeReached_AndNotThatTheAppHasNoGrant()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        host.Ca.CatalogDown = true;
        await host.CatalogChangedAsync();

        (await client.OrderAsync(KeyOrder())).ShouldBeProblem(HttpStatusCode.BadGateway, "ca-unavailable");
        host.Ca.Requests.ShouldBeEmpty();

        host.Ca.CatalogDown = false;
        (await client.OrderAsync(KeyOrder())).Status.ShouldBe(HttpStatusCode.Created);
    }

    [Fact]
    public async Task ARepeatOfAnOrder_IsAnsweredFromItsRecord_AlsoWithoutACatalog()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var order = CsrOrder(key);
        var first = await client.OrderAsync(order, idempotencyKey: "once-only");
        first.Status.ShouldBe(HttpStatusCode.Created);

        host.Ca.CatalogDown = true;
        await host.CatalogChangedAsync();

        // The certificate was issued: a repeat must say so, never that nothing was issued.
        var again = await client.OrderAsync(order, idempotencyKey: "once-only");
        again.Status.ShouldBe(HttpStatusCode.OK);
        again.Json.GetProperty("serialNumber").GetString().ShouldBe(first.Json.GetProperty("serialNumber").GetString());
        host.Ca.Requests.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task ACsrWithAKeyTheProfileDoesNotAllow_IsRefusedInTheCasOwnWords()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        await host.CaAllowsKeysAsync("ECDSA-P384");
        const string words = $"Certificate Profile '{Client}' does not allow a ECDSA-P256 key. It allows: ECDSA-P384.";
        host.Ca.RefuseWith = words;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        // The portal does not read the key out of the CSR: the CA is asked, and it refuses.
        (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused").Text("detail").ShouldBe(words);
        host.Ca.Requests.Count(r => r.CsrPem is not null).ShouldBe(1);
    }

    [Fact]
    public async Task ANameOfATypeTheProfileDoesNotList_HasACodeOfItsOwn_AndNothingIsIssued()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var order = new
        {
            trustDomainId = SoftwareId,
            profileId = ClientProfileId,
            subjectAltNames = new[] { new { type = "uri", value = "https://fhir.example.test/r4" }, new { type = "email", value = "someone@example.test" } },
            csr = new CertificateRequest("CN=An app", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
        };

        (await client.OrderAsync(order)).ShouldBeProblem(HttpStatusCode.BadRequest, "name-type-not-allowed")
            .Text("detail").ShouldBe($"Certificate Profile '{Client}' takes only names of type URI, DNS. Not allowed: email:someone@example.test.");
    }

    [Fact]
    public async Task Profiles_LeaveOutAGrant_WhoseTrustDomainNoLongerOffersTheProfile()
    {
        // A portal of its own: what its CA offers changes here.
        await using var host = new ApiIssuanceHost(app);
        const string Server = FakeIssuingCa.ServerProfile;
        const string ServerId = FakeIssuingCa.ServerProfileId;
        var client = await host.ClientAsync((SoftwareId, ClientProfileId), (SoftwareId, ServerId), (FakeIssuingCa.CsrTrustId, ClientProfileId));
        static List<(string?, string?)> Pairs(ApiReply reply) => reply.Json.GetProperty("profiles").EnumerateArray()
            .Select(p => (p.GetProperty("trustDomain").GetString(), p.GetProperty("profile").GetString())).ToList();

        Pairs(await client.GetAsync("/api/v1/profiles")).ShouldBe(
            [(FakeIssuingCa.CsrTrust, Client), (Software, Client), (Software, Server)]);

        await host.CaOffersAsync(SoftwareId, ServerId);

        // Csr Trust has a list of its own, which still has the client profile.
        Pairs(await client.GetAsync("/api/v1/profiles")).ShouldBe([(FakeIssuingCa.CsrTrust, Client), (Software, Server)]);

        // The grant is kept, and an order for it is refused before the CA is asked.
        var listed = (await host.WithAsync<ApiClientService, List<ApiClientListing>>(s => s.ListAllAsync(ApiIssuanceHost.Staff)))
            .Single(l => l.Client.Id == client.Client.Id);
        listed.Client.Grants.Count.ShouldBe(3);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        host.Ca.Requests.ShouldBeEmpty();

        // While the portal's copy of the catalog still has it, the CA is asked, and its own words are passed on.
        await host.CaOffersAsync(SoftwareId, ServerId, ClientProfileId);
        Pairs(await client.GetAsync("/api/v1/profiles")).Count.ShouldBe(3);
        host.Ca.OfferedProfiles[SoftwareId] = [ServerId];
        (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused")
            .Text("detail").ShouldBe(FakeIssuingCa.NotOffered(Client, Software));

        // Back on offer, the same grant is listed again.
        await host.CaOffersAsync(SoftwareId, ServerId, ClientProfileId);
        Pairs(await client.GetAsync("/api/v1/profiles")).Count.ShouldBe(3);
    }

    [Fact]
    public async Task AGrant_IsOnlyForAProfileItsTrustDomainOffers_AndStaffSeeOneThatNoLongerIs()
    {
        await using var host = new ApiIssuanceHost(app);
        const string ServerId = FakeIssuingCa.ServerProfileId;
        var client = await host.ClientAsync((SoftwareId, ClientProfileId), (SoftwareId, ServerId));
        await host.CaOffersAsync(SoftwareId, ServerId);

        // Each exists in the catalog, but not together.
        (await Should.ThrowAsync<ApiClientException>(() =>
            host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, ClientProfileId))))
            .Message.ShouldBe("The CA does not offer that trust domain and certificate profile.");
        await host.CaOffersAsync(FakeIssuingCa.RootTrustId, ClientProfileId);
        await Should.ThrowAsync<ApiClientException>(() =>
            host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, FakeIssuingCa.RootTrustId, ServerId)));
        await host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, FakeIssuingCa.RootTrustId, ClientProfileId));
        // Another trust domain still offers both.
        await host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, FakeIssuingCa.CsrTrustId, ServerId));

        var email = $"ra-{Guid.NewGuid():N}@example.test";
        var totp = await app.CreateUserAsync(email, authenticator: true, roles: "RA");
        using var browser = host.Browser();
        var twoFactor = await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        await Browser.SubmitAsync(browser, twoFactor.PathAndQuery, "login-with-2fa",
            new Dictionary<string, string> { ["Input.TwoFactorCode"] = Totp.Code(totp!) });

        var page = await Browser.GetAsync(browser, "/ra/api-clients");

        page.Status.ShouldBe(HttpStatusCode.OK);
        var start = page.Html.IndexOf(client.Client.ClientId, StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0);
        var grants = page.Html[page.Html.IndexOf("data-testid=\"api-client-grants\"", start, StringComparison.Ordinal)..];
        grants = grants[..grants.IndexOf("</section>", StringComparison.Ordinal)];
        // Four grants; only the one whose trust domain dropped the profile is marked, and it is still there to remove.
        grants.Split("<li>").Length.ShouldBe(5);
        grants.Split("data-testid=\"grant-not-offered\"").Length.ShouldBe(2);
        var marked = grants.Split("<li>").Single(item => item.Contains("grant-not-offered"));
        marked.ShouldContain(Client);
        marked.ShouldContain("No longer offered");
        marked.ShouldContain($"Remove {Client} in {Software}");
    }

    [Fact]
    public async Task Grants_AreForStaff_NameWhatTheCaOffers_AndAreAudited()
    {
        var client = await _host.ClientAsync();
        var owner = ApiIssuanceHost.Principal((await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail);

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantAsync(owner, client.Client.Id, SoftwareId, ClientProfileId)));
        await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, "td_no-such-trust", ClientProfileId)));
        await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, "prof_no-such-profile")));
        // What it is called does not say which it is.
        await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, Software, Client)));

        await _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, ClientProfileId));
        await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, ClientProfileId)));

        var listed = (await _host.WithAsync<ApiClientService, List<ApiClientListing>>(s => s.ListAllAsync(ApiIssuanceHost.Staff)))
            .Single(l => l.Client.Id == client.Client.Id);
        var grant = listed.Client.Grants.ShouldHaveSingleItem();
        grant.GrantedBy.ShouldBe("ra@example.test");
        // The grant goes by the ids; the names are kept beside them for people to read.
        (grant.TrustDomainId, grant.ProfileId).ShouldBe((SoftwareId, ClientProfileId));
        (grant.TrustDomainName, grant.ProfileName).ShouldBe((Software, Client));

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiClientService>(s => s.RemoveGrantAsync(owner, client.Client.Id, grant.Id)));
        await _host.WithAsync<ApiClientService>(s => s.RemoveGrantAsync(ApiIssuanceHost.Staff, client.Client.Id, grant.Id));

        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").GetArrayLength().ShouldBe(0);
        (await client.OrderAsync(KeyOrder())).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        var actions = (await app.AuditEventsAsync(client.OwnerEmail)).Select(e => e.Action).ToList();
        actions.ShouldContain(PortalAuditActions.ApiClientGrantAdded);
        actions.ShouldContain(PortalAuditActions.ApiClientGrantRemoved);
    }

    [Fact]
    public async Task ACsr_GetsACertificate_AndARecord()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var reply = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId,
            profileId = ClientProfileId,
            subjectAltNames = new object[]
            {
                new { type = "URI", value = "https://fhir.example.test/r4" },
                new { type = "dns", value = "fhir.example.test" },
                new { type = "uri", value = "https://fhir.example.test/other" },
            },
            validityDays = 30,
            requester = "  someone@example.test ",
            subject = new { commonName = "Example FHIR client", organization = "Example Org" },
            csr = new CertificateRequest("CN=ignored", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
        });

        reply.Status.ShouldBe(HttpStatusCode.Created, reply.Body);
        var serial = reply.Text("serialNumber")!;
        reply.Headers.Location!.OriginalString.ShouldBe($"/api/v1/certificates/{serial}");
        reply.Text("status").ShouldBe("issued");
        reply.Text("trustDomain").ShouldBe(Software);
        reply.Text("profile").ShouldBe(Client);
        reply.Text("requester").ShouldBe("someone@example.test");
        reply.Text("subject")!.ShouldContain("CN=Example FHIR client");
        reply.Json.GetProperty("serverMadeKey").GetBoolean().ShouldBeFalse();
        reply.Json.GetProperty("pkcs12").ValueKind.ShouldBe(JsonValueKind.Null);
        reply.Json.GetProperty("pkcs12IncludesRoot").ValueKind.ShouldBe(JsonValueKind.Null);
        reply.Json.GetProperty("subjectAltNames").EnumerateArray().Select(s => s.GetProperty("value").GetString()).ShouldBe(
            ["https://fhir.example.test/r4", "fhir.example.test", "https://fhir.example.test/other"]);
        reply.Json.GetProperty("subjectAltNames")[0].GetProperty("type").GetString().ShouldBe("uri");

        using var certificate = X509Certificate2.CreateFromPem(reply.Text("certificate")!);
        certificate.SerialNumber.ShouldBe(serial);
        certificate.Thumbprint.ShouldBe(reply.Text("thumbprint"));
        using var publicKey = certificate.GetECDsaPublicKey()!;
        publicKey.ExportSubjectPublicKeyInfo().ShouldBe(key.ExportSubjectPublicKeyInfo());
        reply.Json.GetProperty("notAfter").GetDateTime().ShouldBe(certificate.NotAfter.ToUniversalTime(), TimeSpan.FromSeconds(1));
        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(reply.Text("chain")!);
        chain.Count.ShouldBe(2);

        // The CA was asked for exactly this, in the app's name.
        var asked = _host.Ca.Requests.Single(r => r.ClientRef.Contains(client.Client.ClientId));
        asked.RequesterRef.ShouldBe("someone@example.test");
        asked.ValidityDays.ShouldBe(30);
        asked.KeyAlgorithm.ShouldBeNull();
        asked.P12Password.ShouldBeNull();
        asked.RequestedSans.Select(s => (s.Type, s.Value)).ShouldBe(
            [("uri", "https://fhir.example.test/r4"), ("dns", "fhir.example.test"), ("uri", "https://fhir.example.test/other")]);

        var one = await client.GetAsync($"/api/v1/certificates/{serial.ToLowerInvariant()}");
        one.Status.ShouldBe(HttpStatusCode.OK, one.Body);
        one.Text("certificate").ShouldBe(reply.Text("certificate"));
        one.Text("id").ShouldBe(reply.Text("id"));

        var list = await client.GetAsync("/api/v1/certificates");
        list.Status.ShouldBe(HttpStatusCode.OK, list.Body);
        var listed = list.Json.GetProperty("certificates").EnumerateArray().ShouldHaveSingleItem();
        listed.GetProperty("serialNumber").GetString().ShouldBe(serial);
        listed.TryGetProperty("certificate", out _).ShouldBeFalse();
        list.Json.GetProperty("nextCursor").ValueKind.ShouldBe(JsonValueKind.Null);

        var audit = (await app.AuditEventsAsync(client.OwnerEmail)).Single(e => e.Action == PortalAuditActions.ApiCertificateIssued);
        audit.Actor.ShouldBe(client.Client.ClientId);
        audit.Detail!.ShouldContain(serial);
        audit.Detail.ShouldContain("someone@example.test");
    }

    [Theory]
    [InlineData("RSA-2048", false)]
    [InlineData("ECDSA-P256", false)]
    [InlineData("ECDSA-P384", true)]
    [InlineData("ECDSA-P521", false)]
    [InlineData("ML-DSA-87", false)]
    public async Task AKeyMadeByTheCa_ComesBackOnceAsAP12ThatLoads(string algorithm, bool withRoot)
    {
        if (algorithm.StartsWith("ML-DSA") && !MLDsa.IsSupported) return;   // not on this platform's crypto library
        var trustDomainId = withRoot ? FakeIssuingCa.RootTrustId : SoftwareId;
        var client = await _host.ClientAsync((trustDomainId, ClientProfileId));

        var reply = await client.OrderAsync(KeyOrder(algorithm, trustDomainId));

        reply.Status.ShouldBe(HttpStatusCode.Created, reply.Body);
        reply.Headers.CacheControl!.NoStore.ShouldBeTrue();
        reply.Text("keyAlgorithm").ShouldBe(algorithm);
        reply.Json.GetProperty("serverMadeKey").GetBoolean().ShouldBeTrue();
        reply.Json.GetProperty("pkcs12IncludesRoot").GetBoolean().ShouldBe(withRoot);

        var p12 = Convert.FromBase64String(reply.Text("pkcs12")!);
        using var loaded = X509CertificateLoader.LoadPkcs12(p12, Password);
        loaded.HasPrivateKey.ShouldBeTrue();
        loaded.SerialNumber.ShouldBe(reply.Text("serialNumber"));
        if (algorithm.StartsWith("RSA")) loaded.GetRSAPrivateKey()!.KeySize.ShouldBe(2048);
        else if (algorithm.StartsWith("ECDSA")) loaded.GetECDsaPrivateKey()!.KeySize.ShouldBe(int.Parse(algorithm["ECDSA-P".Length..]));
        else loaded.GetMLDsaPrivateKey()!.Algorithm.ShouldBe(MLDsaAlgorithm.MLDsa87);
        var all = X509CertificateLoader.LoadPkcs12Collection(p12, Password);
        all.Count.ShouldBe(withRoot ? 3 : 2);
        all.Any(c => c.Subject == c.Issuer).ShouldBe(withRoot);
        Should.Throw<CryptographicException>(() => X509CertificateLoader.LoadPkcs12(p12, "another password"));

        // The P12 went out once. The record has the certificate, and neither the key nor the password.
        var serial = reply.Text("serialNumber")!;
        var one = await client.GetAsync($"/api/v1/certificates/{serial}");
        one.Json.GetProperty("pkcs12").ValueKind.ShouldBe(JsonValueKind.Null);
        one.Json.GetProperty("serverMadeKey").GetBoolean().ShouldBeTrue();
        var record = await _host.WithAsync<PortalDbContext, ApiCertificate>(db => db.ApiCertificates.AsNoTracking().SingleAsync(c => c.SerialNumber == serial));
        JsonSerializer.Serialize(record, new JsonSerializerOptions { ReferenceHandler = System.Text.Json.Serialization.ReferenceHandler.IgnoreCycles })
            .ShouldNotContain(Password);
        record.CertificatePem!.ShouldNotContain("PRIVATE KEY");
        (await app.AuditEventsAsync(client.OwnerEmail)).ShouldAllBe(e => !e.Detail!.Contains(Password));
    }

    [Fact]
    public async Task AKeyOrder_NeedsTheAppsOwnPassword()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        var before = _host.Ca.Requests.Count;

        (await client.OrderAsync(KeyOrder(password: null))).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request")
            .Text("detail")!.ShouldContain("p12Password is required");
        (await client.OrderAsync(KeyOrder(password: ""))).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");

        _host.Ca.Requests.Count.ShouldBe(before);
        (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").GetArrayLength().ShouldBe(0);
    }

    [Fact]
    public async Task AKeyOrder_IsRefusedWhereTheTrustDomainTakesCsrsOnly()
    {
        var client = await _host.ClientAsync((FakeIssuingCa.CsrTrustId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        (await client.OrderAsync(KeyOrder(trustDomainId: FakeIssuingCa.CsrTrustId)))
            .ShouldBeProblem(HttpStatusCode.Forbidden, "server-made-key-not-allowed");
        (await client.OrderAsync(CsrOrder(key, FakeIssuingCa.CsrTrustId))).Status.ShouldBe(HttpStatusCode.Created);
    }

    [Fact]
    public async Task ANameWithAnExchangePurpose_IsRefusedInTheCasOwnWords_AndNothingIsRecordedAsIssued()
    {
        // A portal of its own: what its CA's trust domain uses changes here.
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync(await host.OrganizationAsync(SoftwareId), (SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var names = Sans("https://fhir.example.test/r4", "https://fhir.example.test/r4/T-TRTMNT");
        object[] orders =
        [
            new
            {
                trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = names,
                csr = new CertificateRequest("CN=An app", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
            },
            // With a key the CA would make, the answer is still about the name and not about keys.
            new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = names, keyAlgorithm = "ECDSA-P256", p12Password = Password },
        ];

        // Where the trust domain adopted TEFCA: the app's organization is authorized for no purpose, so neither is the app.
        host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).AdoptTefca();
        await host.CatalogChangedAsync();
        foreach (var order in orders)
            ShouldSay(await client.OrderAsync(order), FakePurposeRule.NotAuthorized("T-TRTMNT"));

        host.Ca.Requests.Count.ShouldBe(2);
        host.Ca.Requests.ShouldAllBe(r => r.AuthorizedExchangePurposes != null && r.AuthorizedExchangePurposes.Count == 0 && !r.Renewal);
        (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").GetArrayLength().ShouldBe(0);
        var seen = await host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, client.Client.ClientId));
        seen.Count.ShouldBe(2);
        seen.ShouldAllBe(l => l.Certificate.Status == ApiCertificateStatus.Failed && l.Certificate.SerialNumber == null);
        (await app.AuditEventsAsync(client.OwnerEmail)).ShouldNotContain(e => e.Action == PortalAuditActions.ApiCertificateIssued);

        // Where it has not, the name is not read for a purpose, and the same orders are issued.
        host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).StopUsingTefca();
        await host.CatalogChangedAsync();
        foreach (var order in orders)
            (await client.OrderAsync(order)).Status.ShouldBe(HttpStatusCode.Created);

        static void ShouldSay(ApiReply reply, string reason)
        {
            var problem = reply.ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
            problem.Text("title").ShouldBe("The CA did not issue the certificate.");
            problem.Text("detail").ShouldBe(reason);
        }
    }

    [Fact]
    public async Task AnAppWithUriPrefixes_GetsOnlyNamesUnderThem()
    {
        const string prefix = "https://app.example.test/client/";
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        var owner = ApiIssuanceHost.Principal((await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        object Order(params object[] names) => new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = names,
            csr = new CertificateRequest("CN=An app", key, HashAlgorithmName.SHA256).CreateSigningRequestPem(),
        };

        // Staff set it; a prefix must be an address that ends in a slash.
        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(owner, client.Client.Id, prefix)));
        foreach (var bad in new[] { "https://app.example.test", "https://app.example.test/client", "app.example.test/", "urn:app:", "https://app.example.test/?a=/" })
        {
            await Should.ThrowAsync<ApiClientException>(() =>
                _host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(ApiIssuanceHost.Staff, client.Client.Id, bad)), bad);
        }
        await _host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(ApiIssuanceHost.Staff, client.Client.Id, $"  {prefix}\r\n\r\n"));

        var profiles = (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").EnumerateArray().ToList();
        profiles[0].GetProperty("uriPrefixes").EnumerateArray().Select(p => p.GetString()).ShouldBe([prefix]);

        var before = _host.Ca.Requests.Count;
        foreach (var names in new object[][]
        {
            Sans("https://fhir.example.test/r4"),
            Sans(prefix),                                             // the prefix alone names nothing
            Sans("https://app.example.test/client"),
            Sans("https://APP.example.test/client/one"),
            Sans($"{prefix}one", "https://app.example.test.other.test/client/two"),
            [new { type = "dns", value = "app.example.test" }],
        })
        {
            var refused = (await client.OrderAsync(Order(names))).ShouldBeProblem(HttpStatusCode.Forbidden, "name-not-allowed");
            refused.Text("detail")!.ShouldContain(prefix);
        }
        _host.Ca.Requests.Count.ShouldBe(before);

        (await client.OrderAsync(Order(Sans($"{prefix}one", $"{prefix}two")))).Status.ShouldBe(HttpStatusCode.Created);

        // Taking the prefixes away takes the limit away, and both changes are in the audit trail.
        await _host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(ApiIssuanceHost.Staff, client.Client.Id, ""));
        (await client.OrderAsync(Order(Sans("https://fhir.example.test/r4")))).Status.ShouldBe(HttpStatusCode.Created);
        (await app.AuditEventsAsync(client.OwnerEmail)).Count(e => e.Action == PortalAuditActions.ApiClientNameRuleChanged).ShouldBe(2);
    }

    [Fact]
    public async Task AnOrder_NeedsAGrant_ForThatTrustDomainAndProfile()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        var before = _host.Ca.Requests.Count;

        (await client.OrderAsync(KeyOrder(trustDomainId: FakeIssuingCa.RootTrustId))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        (await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = FakeIssuingCa.ServerProfileId,
            subjectAltNames = new[] { new { type = "dns", value = "a.example.test" } }, keyAlgorithm = "RSA-2048", p12Password = Password,
        })).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");

        _host.Ca.Requests.Count.ShouldBe(before);
    }

    [Fact]
    public async Task ABadOrder_IsAProblem_ThatSaysWhatIsWrong()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=An app", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var sans = Sans("https://fhir.example.test/r4");

        async Task Refused(object body, string says) =>
            (await client.OrderAsync(body)).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldContain(says);

        await Refused(new { profileId = ClientProfileId, subjectAltNames = sans, csr }, "trustDomainId is required");
        await Refused(new { trustDomainId = SoftwareId, subjectAltNames = sans, csr }, "profileId is required");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, csr }, "subjectAltNames");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = new[] { new { type = "uri", value = "" } }, csr }, "subjectAltNames");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = sans }, "either csr");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = sans, csr, keyAlgorithm = "RSA-2048", p12Password = Password }, "either csr");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = sans, csr, p12Password = Password }, "p12Password");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = sans, keyAlgorithm = "RSA-512", p12Password = Password }, "keyAlgorithm");
        await Refused(new { trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = sans, csr, validityDays = 0 }, "validityDays");
        (await client.OrderAsync(CsrOrder(key), idempotencyKey: "has a space"))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldContain("Idempotency-Key");

        using var notJson = new HttpRequestMessage(HttpMethod.Post, TestApiClient.Certificates)
        {
            Content = new StringContent("{not json", System.Text.Encoding.UTF8, "application/json"),
        };
        (await ApiReply.ReadAsync(await client.Http.SendAsync(notJson))).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        (await client.GetAsync("/api/v1/certificates?limit=0")).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        (await client.GetAsync("/api/v1/certificates?status=pending")).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
    }

    [Fact]
    public async Task ARepeatedOrder_WithTheSameKey_IsAnsweredFromTheRecord()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var order = CsrOrder(key);

        var first = await client.OrderAsync(order, "order-1");
        first.Status.ShouldBe(HttpStatusCode.Created, first.Body);
        first.Headers.Contains("Idempotency-Replayed").ShouldBeFalse();

        var again = await client.OrderAsync(order, "order-1");
        again.Status.ShouldBe(HttpStatusCode.OK, again.Body);
        again.Headers.GetValues("Idempotency-Replayed").ShouldBe(["true"]);
        again.Text("serialNumber").ShouldBe(first.Text("serialNumber"));
        again.Text("certificate").ShouldBe(first.Text("certificate"));
        _host.Ca.Requests.Count(r => r.ClientRef.Contains(client.Client.ClientId)).ShouldBe(1);

        // The same key for something else is refused; another key, or none, is a new order.
        (await client.OrderAsync(CsrOrder(key, requester: "someone-else@example.test"), "order-1"))
            .ShouldBeProblem(HttpStatusCode.UnprocessableEntity, "idempotency-key-reused");
        (await client.OrderAsync(order, "order-2")).Status.ShouldBe(HttpStatusCode.Created);
        (await client.OrderAsync(order)).Status.ShouldBe(HttpStatusCode.Created);
        _host.Ca.Requests.Count(r => r.ClientRef.Contains(client.Client.ClientId)).ShouldBe(3);

        // Another app's use of the same key is its own.
        var other = await _host.ClientAsync((SoftwareId, ClientProfileId));
        (await other.OrderAsync(order, "order-1")).Status.ShouldBe(HttpStatusCode.Created);

        // After a day the key is free again.
        var serial = first.Text("serialNumber")!;
        await app.ExecuteSqlAsync(
            $"""UPDATE portal."ApiCertificates" SET "CreatedAt" = "CreatedAt" - INTERVAL '25 hours' WHERE "SerialNumber" = '{serial}'""");
        var later = await client.OrderAsync(order, "order-1");
        later.Status.ShouldBe(HttpStatusCode.Created, later.Body);
        later.Text("serialNumber").ShouldNotBe(serial);
    }

    [Fact]
    public async Task ARepeatedKeyOrder_IsNotIssuedTwice_AndItsP12IsNotGivenAgain()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));

        var first = await client.OrderAsync(KeyOrder(), "p12-1");
        first.Status.ShouldBe(HttpStatusCode.Created, first.Body);

        var again = (await client.OrderAsync(KeyOrder(), "p12-1")).ShouldBeProblem(HttpStatusCode.Conflict, "p12-not-retained");
        again.Text("serialNumber").ShouldBe(first.Text("serialNumber"));
        again.Body.ShouldNotContain("pkcs12");
        // The password is not part of what makes a request the same one.
        (await client.OrderAsync(KeyOrder(password: "a different password"), "p12-1")).ShouldBeProblem(HttpStatusCode.Conflict, "p12-not-retained");
        _host.Ca.Requests.Count(r => r.ClientRef.Contains(client.Client.ClientId)).ShouldBe(1);
    }

    [Fact]
    public async Task AnOrderStillBeingAnswered_IsNotStartedAgain_AndAFailedOneCanBeSentAgain()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var order = CsrOrder(key);

        _host.Ca.RefuseWith = "The profile does not allow that name.";
        var refused = (await client.OrderAsync(order, "retry-1")).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
        refused.Text("detail").ShouldBe("The profile does not allow that name.");
        _host.Ca.RefuseWith = null;

        _host.Ca.Down = true;
        (await client.OrderAsync(order, "retry-1")).ShouldBeProblem(HttpStatusCode.BadGateway, "ca-unavailable");
        _host.Ca.Down = false;

        var issued = await client.OrderAsync(order, "retry-1");
        issued.Status.ShouldBe(HttpStatusCode.Created, issued.Body);

        // The app sees what it was issued; staff also see what failed.
        (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").GetArrayLength().ShouldBe(1);
        var seen = (await _host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, client.Client.ClientId)))
            .Select(l => l.Certificate).ToList();
        seen.Select(c => c.Status).ShouldBe([ApiCertificateStatus.Issued, ApiCertificateStatus.Failed, ApiCertificateStatus.Failed]);
        seen[2].Error.ShouldBe("The profile does not allow that name.");

        // A request the portal has not finished answering.
        await _host.WithAsync<PortalDbContext>(async db =>
        {
            db.ApiCertificates.Add(new ApiCertificate
            {
                ApiClientId = client.Client.Id, TrustDomainId = SoftwareId, ProfileId = ClientProfileId,
                TrustDomainName = Software, ProfileName = Client, SubjectAltNames = "[]",
                Status = ApiCertificateStatus.Pending, IdempotencyKey = "busy-1", RequestHash = seen[0].RequestHash, CreatedAt = DateTime.UtcNow,
            });
            await db.SaveChangesAsync();
        });
        var busy = (await client.OrderAsync(order, "busy-1")).ShouldBeProblem(HttpStatusCode.Conflict, "request-in-progress");
        busy.Headers.RetryAfter!.Delta.ShouldNotBeNull();

        // One that was cut off long ago is given up: its key works again, and staff see what happened.
        await _host.WithAsync<PortalDbContext>(async db =>
        {
            db.ApiCertificates.Add(new ApiCertificate
            {
                ApiClientId = client.Client.Id, TrustDomainId = SoftwareId, ProfileId = ClientProfileId,
                TrustDomainName = Software, ProfileName = Client, SubjectAltNames = "[]",
                Status = ApiCertificateStatus.Pending, IdempotencyKey = "cut-off-1", RequestHash = seen[0].RequestHash,
                CreatedAt = DateTime.UtcNow - ApiIssuanceService.AbandonedAfter - TimeSpan.FromMinutes(1),
            });
            await db.SaveChangesAsync();
        });
        (await client.OrderAsync(order, "cut-off-1")).Status.ShouldBe(HttpStatusCode.Created);
        (await _host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, client.Client.ClientId)))
            .Select(l => l.Certificate).ShouldContain(c => c.Status == ApiCertificateStatus.Failed && c.Error == ApiIssuanceService.AbandonedError);
    }

    [Fact]
    public async Task AnApp_SeesAndRevokes_OnlyItsOwnCertificates()
    {
        var mine = await _host.ClientAsync((SoftwareId, ClientProfileId));
        var theirs = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var my = (await mine.OrderAsync(CsrOrder(key))).Text("serialNumber")!;
        var their = (await theirs.OrderAsync(CsrOrder(key))).Text("serialNumber")!;

        (await mine.GetAsync($"/api/v1/certificates/{their}")).ShouldBeProblem(HttpStatusCode.NotFound, "not-found");
        (await mine.PostAsync($"/api/v1/certificates/{their}/revoke", new { reason = "keyCompromise" })).ShouldBeProblem(HttpStatusCode.NotFound, "not-found");
        (await mine.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").EnumerateArray()
            .Select(c => c.GetProperty("serialNumber").GetString()).ShouldBe([my]);
        _host.Ca.Revocations.ShouldNotContain(r => r.SerialNumber == their);
        (await theirs.GetAsync($"/api/v1/certificates/{their}")).Text("status").ShouldBe("issued");
    }

    [Fact]
    public async Task AnApp_RevokesItsCertificate_Once()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serial = (await client.OrderAsync(CsrOrder(key))).Text("serialNumber")!;
        var keep = (await client.OrderAsync(CsrOrder(key))).Text("serialNumber")!;

        (await client.PostAsync($"/api/v1/certificates/{serial}/revoke", new { reason = "certificateHold" }))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");

        var revoked = await client.PostAsync($"/api/v1/certificates/{serial}/revoke", new { reason = "keyCompromise" });
        revoked.Status.ShouldBe(HttpStatusCode.OK, revoked.Body);
        revoked.Text("status").ShouldBe("revoked");
        revoked.Text("revocationReason").ShouldBe("keyCompromise");
        revoked.Json.GetProperty("revokedAt").GetDateTime().ShouldBe(DateTime.UtcNow, TimeSpan.FromMinutes(1));

        var asked = _host.Ca.Revocations.Single(r => r.SerialNumber == serial);
        asked.Reason.ShouldBe(1);
        asked.RequestedBy.ShouldBe(client.Client.ClientId);

        // Again, with or without a body: the same answer, and the CA is not asked twice.
        var again = await client.PostAsync($"/api/v1/certificates/{serial}/revoke", null);
        again.Status.ShouldBe(HttpStatusCode.OK, again.Body);
        again.Text("revocationReason").ShouldBe("keyCompromise");
        _host.Ca.Revocations.Count(r => r.SerialNumber == serial).ShouldBe(1);

        // No body: reason unspecified.
        var plain = await client.PostAsync($"/api/v1/certificates/{keep}/revoke", null);
        plain.Status.ShouldBe(HttpStatusCode.OK, plain.Body);
        plain.Text("revocationReason").ShouldBe("unspecified");

        var list = await client.GetAsync("/api/v1/certificates?status=revoked");
        list.Json.GetProperty("certificates").GetArrayLength().ShouldBe(2);
        (await client.GetAsync("/api/v1/certificates?status=issued")).Json.GetProperty("certificates").GetArrayLength().ShouldBe(0);
        (await app.AuditEventsAsync(client.OwnerEmail)).Count(e => e.Action == PortalAuditActions.ApiCertificateRevoked).ShouldBe(2);
    }

    [Fact]
    public async Task Staff_SeeWhoAskedForWhat_AndRevoke()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var requester = $"dr-{Guid.NewGuid():N}@example.test";
        var serial = (await client.OrderAsync(CsrOrder(key, requester: requester))).Text("serialNumber")!;
        var owner = ApiIssuanceHost.Principal((await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail);

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(owner, null)));
        var found = (await _host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, requester)))
            .ShouldHaveSingleItem();
        found.ClientId.ShouldBe(client.Client.ClientId);
        found.ClientName.ShouldBe("Test app");
        found.Owner.ShouldBe(client.OwnerEmail);
        found.Certificate.SerialNumber.ShouldBe(serial);
        found.Certificate.Requester.ShouldBe(requester);
        (await _host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, serial[..10].ToLowerInvariant())))
            .ShouldContain(l => l.Certificate.Id == found.Certificate.Id);
        (await _host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, "100%_no_such")))
            .ShouldBeEmpty();

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiIssuanceService, ApiCertificate>(s => s.RevokeAsStaffAsync(owner, found.Certificate.Id, 0)));
        await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiIssuanceService, ApiCertificate>(s => s.RevokeAsStaffAsync(ApiIssuanceHost.Staff, found.Certificate.Id, 6)));
        var revoked = await _host.WithAsync<ApiIssuanceService, ApiCertificate>(s => s.RevokeAsStaffAsync(ApiIssuanceHost.Staff, found.Certificate.Id, 9));

        revoked.Status.ShouldBe(ApiCertificateStatus.Revoked);
        revoked.RevokedBy.ShouldBe("ra@example.test");
        _host.Ca.Revocations.Single(r => r.SerialNumber == serial).Reason.ShouldBe(9);
        var seen = await client.GetAsync($"/api/v1/certificates/{serial}");
        seen.Text("status").ShouldBe("revoked");
        seen.Text("revocationReason").ShouldBe("privilegeWithdrawn");
        (await app.AuditEventsAsync(client.OwnerEmail)).Single(e => e.Action == PortalAuditActions.ApiCertificateRevoked)
            .Actor.ShouldBe("ra@example.test");
    }

    [Fact]
    public async Task TheList_ComesInPages_NewestFirst()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serials = new List<string>();
        for (var i = 0; i < 3; i++)
            serials.Add((await client.OrderAsync(CsrOrder(key))).Text("serialNumber")!);

        var first = await client.GetAsync("/api/v1/certificates?limit=2");
        first.Json.GetProperty("certificates").EnumerateArray().Select(c => c.GetProperty("serialNumber").GetString())
            .ShouldBe([serials[2], serials[1]]);
        var cursor = first.Text("nextCursor").ShouldNotBeNull();

        var second = await client.GetAsync($"/api/v1/certificates?limit=2&before={cursor}");
        second.Json.GetProperty("certificates").EnumerateArray().Select(c => c.GetProperty("serialNumber").GetString())
            .ShouldBe([serials[0]]);
        second.Json.GetProperty("nextCursor").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    [Fact]
    public async Task AnAppOverItsCertificateLimit_IsToldWhenToComeBack()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.CertificatesPerHour = 2);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        // What the CA refused does not count.
        host.Ca.RefuseWith = "No.";
        for (var i = 0; i < 3; i++)
            (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
        host.Ca.RefuseWith = null;

        (await client.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);
        (await client.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);
        var asked = host.Ca.Requests.Count;

        var over = (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
        over.Headers.RetryAfter!.Delta!.Value.ShouldBeInRange(TimeSpan.FromMinutes(50), TimeSpan.FromHours(1));
        over.Json.GetProperty("retryAfterSeconds").GetInt64().ShouldBe((long)over.Headers.RetryAfter.Delta.Value.TotalSeconds);
        host.Ca.Requests.Count.ShouldBe(asked);

        // Reading is not issuing, and another app has its own count.
        (await client.GetAsync("/api/v1/certificates")).Status.ShouldBe(HttpStatusCode.OK);
        var other = await host.ClientAsync((SoftwareId, ClientProfileId));
        (await other.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);
    }

    [Fact]
    public async Task RequestsSentTogether_DoNotPassTheLimitTogether()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.CertificatesPerHour = 3);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var orders = Enumerable.Range(0, 12).Select(_ => CsrOrder(key)).ToList();

        var answers = await Task.WhenAll(orders.Select(order => Task.Run(() => client.OrderAsync(order))));

        answers.Count(a => a.Status == HttpStatusCode.Created).ShouldBe(3);
        foreach (var answer in answers.Where(a => a.Status != HttpStatusCode.Created))
            answer.ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
        host.Ca.Requests.Count.ShouldBe(3);
    }

    [Fact]
    public async Task AnAppWithALimitOfItsOwn_IsHeldToThat_AndToldItsOwnNumbers()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.CertificatesPerHour = 1);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        var other = await host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Task SetAsync(int? hour, int? day) =>
            host.WithAsync<ApiClientService>(s => s.SetLimitsAsync(ApiIssuanceHost.Admin, client.Client.Id, hour, day));
        async Task<JsonElement> LimitsAsync(TestApiClient who) => (await who.GetAsync("/api/v1/profiles")).Json.GetProperty("limits");

        // Without numbers of its own, an app has the defaults.
        var defaults = await LimitsAsync(client);
        defaults.GetProperty("certificatesPerHour").GetInt32().ShouldBe(1);
        defaults.GetProperty("certificatesPerDay").GetInt32().ShouldBe(100);
        defaults.GetProperty("requestsPerMinute").GetInt32().ShouldBe(120);

        // Its own hourly number replaces the default; the daily one, left alone, stays the default.
        await SetAsync(3, null);
        var own = await LimitsAsync(client);
        own.GetProperty("certificatesPerHour").GetInt32().ShouldBe(3);
        own.GetProperty("certificatesPerDay").GetInt32().ShouldBe(100);
        for (var i = 0; i < 3; i++)
            (await client.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);
        var over = (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
        over.Text("detail").ShouldBe("At most 3 requests for certificates in any hour. A run of a recipe counts as one, and so does a renewal.");
        over.Headers.RetryAfter!.Delta!.Value.ShouldBeInRange(TimeSpan.FromMinutes(50), TimeSpan.FromHours(1));

        // Another app is still on the default.
        (await LimitsAsync(other)).GetProperty("certificatesPerHour").GetInt32().ShouldBe(1);
        (await other.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);
        (await other.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited")
            .Text("detail").ShouldBe("At most 1 requests for certificates in any hour. A run of a recipe counts as one, and so does a renewal.");

        // A daily number of its own holds too, and is the one named.
        await SetAsync(50, 4);
        (await client.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);
        (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited")
            .Text("detail").ShouldBe("At most 4 requests for certificates in any 24 hours. A run of a recipe counts as one, and so does a renewal.");

        // 0 is no limit for this app, stated as null.
        await SetAsync(0, 0);
        var none = await LimitsAsync(client);
        none.GetProperty("certificatesPerHour").ValueKind.ShouldBe(JsonValueKind.Null);
        none.GetProperty("certificatesPerDay").ValueKind.ShouldBe(JsonValueKind.Null);
        none.GetProperty("requestsPerMinute").GetInt32().ShouldBe(120);
        (await client.OrderAsync(CsrOrder(key))).Status.ShouldBe(HttpStatusCode.Created);

        // Taking its numbers away puts it back on the defaults.
        await SetAsync(null, null);
        (await LimitsAsync(client)).GetProperty("certificatesPerHour").GetInt32().ShouldBe(1);
        (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
    }

    [Fact]
    public async Task OnlyAPortalAdmin_SetsAnAppsLimits_AndEveryChangeIsInTheAuditTrail()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        var owner = ApiIssuanceHost.Principal((await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail);
        Task SetAsync(ClaimsPrincipal who, int? hour, int? day) =>
            _host.WithAsync<ApiClientService>(s => s.SetLimitsAsync(who, client.Client.Id, hour, day));

        // Not the owner, and not RA staff: they approve apps, but the limits are an admin's.
        await Should.ThrowAsync<UnauthorizedAccessException>(() => SetAsync(owner, 500, 1000));
        await Should.ThrowAsync<UnauthorizedAccessException>(() => SetAsync(ApiIssuanceHost.Staff, 500, 1000));

        (await Should.ThrowAsync<ApiClientException>(() => SetAsync(ApiIssuanceHost.Admin, -1, null))).Message.ShouldContain("whole number from 0");
        (await Should.ThrowAsync<ApiClientException>(() => SetAsync(ApiIssuanceHost.Admin, null, EffectiveApiLimits.Max + 1))).Message.ShouldContain("whole number from 0");
        (await Should.ThrowAsync<ApiClientException>(() => SetAsync(ApiIssuanceHost.Admin, null, null))).Message.ShouldBe("That is what the app already has.");

        await SetAsync(ApiIssuanceHost.Admin, 500, 2000);
        await SetAsync(ApiIssuanceHost.Admin, null, 0);

        var changes = (await app.AuditEventsAsync(client.OwnerEmail))
            .Where(e => e.Action == PortalAuditActions.ApiClientLimitsChanged).OrderBy(e => e.Id).ToList();
        changes.Count.ShouldBe(2);
        changes.ShouldAllBe(e => e.Actor == "admin@example.test");
        changes[0].Detail.ShouldNotBeNull().ShouldContain("changed from the default an hour, the default in 24 hours to 500 an hour, 2,000 in 24 hours");
        changes[1].Detail.ShouldNotBeNull().ShouldContain("changed from 500 an hour, 2,000 in 24 hours to the default an hour, no limit in 24 hours");
        changes[0].Detail!.ShouldContain(client.Client.ClientId);
    }

    [Fact]
    public async Task AnAppCallingTooOften_IsToldToWait()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.RequestsPerMinute = 3);
        var client = await host.ClientAsync();
        var other = await host.ClientAsync();

        // Eight calls against three a minute: even across a change of minute, one of them is over.
        var replies = new List<ApiReply>();
        for (var i = 0; i < 8; i++)
            replies.Add(await client.GetAsync("/api/v1/profiles"));

        replies[0].Status.ShouldBe(HttpStatusCode.OK);
        var over = replies.First(r => r.Status != HttpStatusCode.OK).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
        over.Headers.RetryAfter!.Delta!.Value.ShouldBeInRange(TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(60));
        (await other.GetAsync("/api/v1/profiles")).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ASuspendedApp_IsRefused_WithTheTokenItHolds()
    {
        var client = await _host.ClientAsync((SoftwareId, ClientProfileId));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serial = (await client.OrderAsync(CsrOrder(key))).Text("serialNumber")!;
        var before = _host.Ca.Requests.Count;

        await _host.WithAsync<ApiClientService>(s => s.SuspendAsync(ApiIssuanceHost.Staff, client.Client.Id));

        (await client.OrderAsync(CsrOrder(key))).ShouldBeProblem(HttpStatusCode.Forbidden, "client-not-approved");
        (await client.GetAsync($"/api/v1/certificates/{serial}")).ShouldBeProblem(HttpStatusCode.Forbidden, "client-not-approved");
        (await client.PostAsync($"/api/v1/certificates/{serial}/revoke", null)).ShouldBeProblem(HttpStatusCode.Forbidden, "client-not-approved");
        _host.Ca.Requests.Count.ShouldBe(before);
        _host.Ca.Revocations.ShouldNotContain(r => r.SerialNumber == serial);
    }

    [Fact]
    public async Task TheStaffPage_IsForStaff()
    {
        using var anonymous = app.Browser();
        (await Browser.GetAsync(anonymous, "/ra/api-certificates")).Url.AbsolutePath.ShouldBe("/Account/Login");

        var email = $"api-{Guid.NewGuid():N}@example.test";
        await app.CreateUserAsync(email);
        using var browser = app.Browser();
        await Browser.SubmitAsync(browser, "/Account/Login", "login", new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = PortalApp.Password,
        });
        (await Browser.GetAsync(browser, "/ra/api-certificates")).Url.AbsolutePath.ShouldBe("/Account/AccessDenied");
    }
}
