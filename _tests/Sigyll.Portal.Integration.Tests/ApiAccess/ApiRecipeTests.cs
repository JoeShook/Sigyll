#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// Recipes in the certificate API end to end over PostgreSQL, with a stand-in for the CA: what an app may run, the
/// zip a run answers with, what is recorded, and that a run counts once towards the app's limits.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiRecipeTests(PortalApp app) : IAsyncLifetime
{
    private const string Password = "a-password-the-app-chose";
    private const string Software = FakeIssuingCa.SoftwareTrust;
    private const string TestSet = FakeIssuingCa.TestSet;
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string TestSetId = FakeIssuingCa.TestSetId;
    private const string Recipes = "/api/v1/recipes";
    private const string RunPath = "/api/v1/recipes/run";
    private const string Name = "https://fhir.example.test/client/1";

    private ApiIssuanceHost _host = null!;

    public async Task InitializeAsync()
    {
        _host = new ApiIssuanceHost(app);
        await _host.CaOffersRecipesAsync(SoftwareId, TestSetId);
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private static object Order(string trustDomainId = SoftwareId, string recipeId = TestSetId, string? password = Password,
        string name = Name, string? requester = "someone@example.test") => new
    {
        trustDomainId,
        recipeId,
        subjectAltNames = new[] { new { type = "uri", value = name } },
        p12Password = password,
        requester,
    };

    /// <summary>An approved app that may run <see cref="TestSet"/> in each of <paramref name="trustDomainIds"/>.</summary>
    private static async Task<TestApiClient> ClientAsync(ApiIssuanceHost host, params string[] trustDomainIds)
    {
        var client = await host.ClientAsync();
        foreach (var trustDomainId in trustDomainIds)
            await host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, trustDomainId, TestSetId));
        return client;
    }

    /// <summary>A run that was answered with a zip: its headers, its manifest, and its P12s by file name.</summary>
    private sealed record Ran(HttpResponseMessage Response, JsonElement Manifest, Dictionary<string, byte[]> Files);

    private static async Task<Ran> RunAsync(TestApiClient client, object order, string? idempotencyKey = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, RunPath) { Content = JsonContent.Create(order) };
        if (idempotencyKey is not null)
            request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
        var response = await client.Http.SendAsync(request);
        var bytes = await response.Content.ReadAsByteArrayAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, System.Text.Encoding.UTF8.GetString(bytes));
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/zip");

        var files = new Dictionary<string, byte[]>();
        using var zip = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
        foreach (var entry in zip.Entries)
        {
            using var content = new MemoryStream();
            await using (var stream = entry.Open())
                await stream.CopyToAsync(content);
            files[entry.FullName] = content.ToArray();
        }
        var manifest = JsonDocument.Parse(files[ApiRecipeService.ManifestFileName]).RootElement;
        files.Remove(ApiRecipeService.ManifestFileName);
        return new Ran(response, manifest, files);
    }

    private static JsonElement Certificate(JsonElement manifest, string label) =>
        manifest.GetProperty("certificates").EnumerateArray().Single(c => c.GetProperty("label").GetString() == label);

    [Fact]
    public async Task NoRecipe_IsOfferedOrGranted_UntilStaffSaySo_AndGrantsAreAudited()
    {
        var client = await _host.ClientAsync();
        var owner = ApiIssuanceHost.Principal((await app.FindUserAsync(client.OwnerEmail))!.Id, client.OwnerEmail);
        (await client.GetAsync(Recipes)).Json.GetProperty("recipes").GetArrayLength().ShouldBe(0);
        (await client.PostAsync(RunPath, Order())).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");

        // Only staff, and only a recipe the trust domain offers.
        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(owner, client.Client.Id, SoftwareId, TestSetId)));
        (await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, FakeIssuingCa.RootTrustId, TestSetId))))
            .Message.ShouldBe("The CA does not offer that recipe in that trust domain.");
        await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, "rcp_no-such-recipe")));

        await _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));
        (await Should.ThrowAsync<ApiClientException>(() =>
            _host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId))))
            .Message.ShouldBe("The app already has that.");

        var listed = (await _host.WithAsync<ApiClientService, List<ApiClientListing>>(s => s.ListAllAsync(ApiIssuanceHost.Staff)))
            .Single(l => l.Client.Id == client.Client.Id);
        var grant = listed.Client.RecipeGrants.ShouldHaveSingleItem();
        grant.GrantedBy.ShouldBe("ra@example.test");
        (grant.TrustDomainId, grant.RecipeId).ShouldBe((SoftwareId, TestSetId));
        (grant.TrustDomainName, grant.RecipeName).ShouldBe((Software, TestSet));
        // A recipe is its own grant: it gives no certificate profile.
        listed.Client.Grants.ShouldBeEmpty();
        (await client.GetAsync("/api/v1/profiles")).Json.GetProperty("profiles").GetArrayLength().ShouldBe(0);
        (await client.GetAsync(Recipes)).Json.GetProperty("recipes").GetArrayLength().ShouldBe(1);

        await Should.ThrowAsync<UnauthorizedAccessException>(() =>
            _host.WithAsync<ApiClientService>(s => s.RemoveRecipeGrantAsync(owner, client.Client.Id, grant.Id)));
        await _host.WithAsync<ApiClientService>(s => s.RemoveRecipeGrantAsync(ApiIssuanceHost.Staff, client.Client.Id, grant.Id));
        (await client.GetAsync(Recipes)).Json.GetProperty("recipes").GetArrayLength().ShouldBe(0);

        var events = await app.AuditEventsAsync(client.OwnerEmail);
        events.Single(e => e.Action == PortalAuditActions.ApiClientRecipeGranted).Detail!
            .ShouldEndWith($"may now run recipe '{TestSet}' in '{Software}' ({TestSetId} in {SoftwareId}).");
        events.Single(e => e.Action == PortalAuditActions.ApiClientRecipeRemoved).Detail!
            .ShouldEndWith($"may no longer run recipe '{TestSet}' in '{Software}'.");
    }

    [Fact]
    public async Task ARenameAtTheCa_ChangesNothingForAnApp_ButTheNamesItIsShown()
    {
        const string recipeNow = "Client test suite";
        const string trustDomainNow = "Software (renamed)";
        await using var host = new ApiIssuanceHost(app);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await ClientAsync(host, SoftwareId);

        await host.CaRenamesRecipeAsync(TestSetId, recipeNow);
        await host.CaRenamesTrustDomainAsync(SoftwareId, trustDomainNow);

        // The same ids, under the names they have now.
        var reply = await client.GetAsync(Recipes);
        reply.Status.ShouldBe(HttpStatusCode.OK, reply.Body);
        var listed = reply.Json.GetProperty("recipes").EnumerateArray().ShouldHaveSingleItem();
        listed.GetProperty("trustDomainId").GetString().ShouldBe(SoftwareId);
        listed.GetProperty("trustDomain").GetString().ShouldBe(trustDomainNow);
        listed.GetProperty("recipeId").GetString().ShouldBe(TestSetId);
        listed.GetProperty("recipe").GetString().ShouldBe(recipeNow);

        // The same run still works, and its manifest has the names of now.
        var manifest = (await RunAsync(client, Order())).Manifest;
        manifest.GetProperty("recipeId").GetString().ShouldBe(TestSetId);
        manifest.GetProperty("recipe").GetString().ShouldBe(recipeNow);
        manifest.GetProperty("trustDomainId").GetString().ShouldBe(SoftwareId);
        manifest.GetProperty("trustDomain").GetString().ShouldBe(trustDomainNow);

        // It is one recipe: it can't be granted a second time under the new name.
        (await Should.ThrowAsync<ApiClientException>(() =>
                host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId))))
            .Message.ShouldBe("The app already has that.");
    }

    [Fact]
    public async Task ARun_ByNameOnly_IsRefused_AndSaysWhichIdToSend()
    {
        var client = await ClientAsync(_host, SoftwareId);

        (await client.PostAsync(RunPath, new
        {
            trustDomain = Software, recipe = TestSet, p12Password = Password, subjectAltNames = new[] { new { type = "uri", value = Name } },
        })).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldStartWith("trustDomainId is required");
        (await client.PostAsync(RunPath, new
        {
            trustDomainId = SoftwareId, recipe = TestSet, p12Password = Password, subjectAltNames = new[] { new { type = "uri", value = Name } },
        })).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldStartWith("recipeId is required");
        // A name in the place of an id is an id nothing was granted for.
        (await client.PostAsync(RunPath, Order(Software, TestSet))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        _host.Ca.RecipeRuns.ShouldBeEmpty();
    }

    [Fact]
    public async Task Recipes_SayWhatARunTakes_AndEveryCertificateItMakes()
    {
        await using var host = new ApiIssuanceHost(app);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        await host.CaOffersRecipesAsync(FakeIssuingCa.RootTrustId, TestSetId);
        await host.CaOffersRecipesAsync(FakeIssuingCa.CsrTrustId, TestSetId);
        var client = await ClientAsync(host, SoftwareId, FakeIssuingCa.RootTrustId, FakeIssuingCa.CsrTrustId);
        await host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(ApiIssuanceHost.Staff, client.Client.Id, "https://fhir.example.test/client/"));

        var reply = await client.GetAsync(Recipes);
        reply.Status.ShouldBe(HttpStatusCode.OK, reply.Body);
        var recipes = reply.Json.GetProperty("recipes").EnumerateArray().ToList();
        // The trust domain that takes CSRs only makes no keys, so its recipe cannot be run and is not listed.
        recipes.Select(r => r.GetProperty("trustDomain").GetString()).ShouldBe([FakeIssuingCa.RootTrust, Software]);
        recipes[0].GetProperty("p12IncludesRoot").GetBoolean().ShouldBeTrue();

        var recipe = recipes[1];
        recipe.GetProperty("recipe").GetString().ShouldBe(TestSet);
        recipe.GetProperty("recipeId").GetString().ShouldBe(TestSetId);
        recipe.GetProperty("trustDomainId").GetString().ShouldBe(SoftwareId);
        recipe.GetProperty("description").GetString().ShouldBe("Client certificates that work and some that should be refused.");
        recipe.GetProperty("p12IncludesRoot").GetBoolean().ShouldBeFalse();
        recipe.GetProperty("uriPrefixes").EnumerateArray().Select(p => p.GetString()).ShouldBe(["https://fhir.example.test/client/"]);

        var names = recipe.GetProperty("inputs").GetProperty("subjectAltNames");
        names.GetProperty("min").GetInt32().ShouldBe(1);
        names.GetProperty("max").GetInt32().ShouldBe(50);
        names.GetProperty("types").EnumerateArray().Select(t => t.GetString()).ShouldBe(["uri", "dns"]);
        names.GetProperty("requiredTypes").EnumerateArray().Select(t => t.GetString()).ShouldBe(["uri", "dns"]);
        recipe.GetProperty("inputs").GetProperty("p12Password").GetProperty("required").GetBoolean().ShouldBeTrue();

        var certificates = recipe.GetProperty("certificates").EnumerateArray().ToList();
        certificates.Select(c => c.GetProperty("label").GetString()).ShouldBe(["good-ec", "good-rsa", "revoked", "expired"]);
        certificates.Select(c => c.GetProperty("id").GetString()).ShouldBe(["rce_good-ec", "rce_good-rsa", "rce_revoked", "rce_expired"]);
        var good = certificates[0];
        good.GetProperty("fileName").GetString().ShouldBe("good-ec.p12");
        good.GetProperty("description").GetString().ShouldBe("A good one.");
        good.GetProperty("profile").GetString().ShouldBe(FakeIssuingCa.ClientProfile);
        good.GetProperty("profileId").GetString().ShouldBe(FakeIssuingCa.ClientProfileId);
        good.GetProperty("certificateType").GetString().ShouldBe("EndEntityClient");
        good.GetProperty("keyAlgorithm").GetString().ShouldBe("ECDSA-P256");
        good.GetProperty("validityDays").GetInt32().ShouldBe(30);
        good.GetProperty("sanTypes").EnumerateArray().Select(t => t.GetString()).ShouldBe(["uri", "dns"]);
        good.GetProperty("expectedToWork").GetBoolean().ShouldBeTrue();
        good.GetProperty("fault").ValueKind.ShouldBe(JsonValueKind.Null);
        good.GetProperty("namePatterns").ValueKind.ShouldBe(JsonValueKind.Null);

        var revoked = certificates[2];
        revoked.GetProperty("expectedToWork").GetBoolean().ShouldBeFalse();
        revoked.GetProperty("fault").GetProperty("code").GetString().ShouldBe("revoked");
        revoked.GetProperty("fault").GetProperty("description").GetString().ShouldBe("The certificate is revoked straight after it is issued.");
        revoked.GetProperty("namePatterns").GetProperty("uri").GetString().ShouldBe("{name}/revoked");
        revoked.GetProperty("namePatterns").GetProperty("dns").GetString().ShouldBe("revoked.{name}");

        // No longer on offer: the grant stays, and the recipe leaves the list until it is offered again.
        await host.CaOffersRecipesAsync(SoftwareId);
        (await client.GetAsync(Recipes)).Json.GetProperty("recipes").GetArrayLength().ShouldBe(1);
        (await client.PostAsync(RunPath, Order())).ShouldBeProblem(HttpStatusCode.Forbidden, "recipe-not-offered");
        (await client.PostAsync(RunPath, Order(FakeIssuingCa.CsrTrustId))).ShouldBeProblem(HttpStatusCode.Forbidden, "server-made-key-not-allowed");
        host.Ca.RecipeRuns.ShouldBeEmpty();
    }

    [Fact]
    public async Task ARun_ComesBackAsAZipOfP12s_WithAManifestThatSaysEverything()
    {
        var client = await ClientAsync(_host, SoftwareId);
        await _host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(ApiIssuanceHost.Staff, client.Client.Id, "https://fhir.example.test/client/"));

        var ran = await RunAsync(client, Order());

        ran.Response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        ran.Response.Headers.GetValues(ApiRecipeEndpoints.CompleteHeader).ShouldBe(["true"]);
        var runId = ran.Response.Headers.GetValues(ApiRecipeEndpoints.RunIdHeader).Single();
        ran.Response.Content.Headers.ContentDisposition!.FileNameStar.ShouldBe($"{TestSet}-{runId}.zip");
        ran.Files.Keys.Order().ShouldBe(["expired.p12", "good-ec.p12", "good-rsa.p12", "revoked.p12"]);

        // What the CA was asked: the names as sent, the app's own password, who asked.
        var asked = _host.Ca.RecipeRuns.Last();
        (asked.TrustDomainId, asked.RecipeId).ShouldBe((SoftwareId, TestSetId));
        asked.ClientRef.ShouldBe($"{client.Client.ClientId} ('Test app')");
        asked.RequesterRef.ShouldBe("someone@example.test");
        asked.P12Password.ShouldBe(Password);
        asked.RequestedSans.ShouldHaveSingleItem().Value.ShouldBe(Name);

        var manifest = ran.Manifest;
        manifest.GetProperty("runId").GetString().ShouldBe(runId);
        manifest.GetProperty("trustDomainId").GetString().ShouldBe(SoftwareId);
        manifest.GetProperty("trustDomain").GetString().ShouldBe(Software);
        manifest.GetProperty("recipeId").GetString().ShouldBe(TestSetId);
        manifest.GetProperty("recipe").GetString().ShouldBe(TestSet);
        manifest.GetProperty("requester").GetString().ShouldBe("someone@example.test");
        manifest.GetProperty("complete").GetBoolean().ShouldBeTrue();
        manifest.GetProperty("p12IncludesRoot").GetBoolean().ShouldBeFalse();
        manifest.GetRawText().ShouldNotContain(Password);
        manifest.GetRawText().ShouldNotContain("PRIVATE KEY");
        manifest.GetProperty("certificates").GetArrayLength().ShouldBe(4);
        manifest.GetProperty("certificates").EnumerateArray().ShouldAllBe(c => c.GetProperty("profileId").GetString() == FakeIssuingCa.ClientProfileId);

        // Every P12 opens with the one password and holds the certificate the manifest describes.
        foreach (var (fileName, p12) in ran.Files)
        {
            var described = manifest.GetProperty("certificates").EnumerateArray().Single(c => c.GetProperty("fileName").GetString() == fileName);
            using var loaded = X509CertificateLoader.LoadPkcs12(p12, Password);
            loaded.HasPrivateKey.ShouldBeTrue();
            loaded.SerialNumber.ShouldBe(described.GetProperty("serialNumber").GetString());
            loaded.Thumbprint.ShouldBe(described.GetProperty("thumbprint").GetString());
            described.GetProperty("certificate").GetString().ShouldBe(loaded.ExportCertificatePem());
            described.GetProperty("chain").GetString()!.ShouldContain("BEGIN CERTIFICATE");
            described.GetProperty("subject").GetString().ShouldBe(loaded.Subject);
            described.GetProperty("notAfter").GetDateTime().ShouldBe(loaded.NotAfter.ToUniversalTime(), TimeSpan.FromSeconds(1));
            Should.Throw<CryptographicException>(() => X509CertificateLoader.LoadPkcs12(p12, "another password"));
        }
        using (var rsa = X509CertificateLoader.LoadPkcs12(ran.Files["good-rsa.p12"], Password))
            rsa.GetRSAPrivateKey()!.KeySize.ShouldBe(2048);

        // A certificate that should work carries the name sent; one that is wrong on purpose says so in its name.
        var good = Certificate(manifest, "good-ec");
        good.GetProperty("status").GetString().ShouldBe("issued");
        good.GetProperty("expectedToWork").GetBoolean().ShouldBeTrue();
        good.GetProperty("fault").ValueKind.ShouldBe(JsonValueKind.Null);
        good.GetProperty("keyAlgorithm").GetString().ShouldBe("ECDSA-P256");
        good.GetProperty("validityDays").GetInt32().ShouldBe(30);
        good.GetProperty("subjectAltNames")[0].GetProperty("type").GetString().ShouldBe("uri");
        good.GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name);
        good.GetProperty("revokedAt").ValueKind.ShouldBe(JsonValueKind.Null);

        var revoked = Certificate(manifest, "revoked");
        revoked.GetProperty("status").GetString().ShouldBe("revoked");
        revoked.GetProperty("expectedToWork").GetBoolean().ShouldBeFalse();
        revoked.GetProperty("fault").GetProperty("code").GetString().ShouldBe("revoked");
        revoked.GetProperty("fault").GetProperty("description").GetString().ShouldBe("The certificate is revoked straight after it is issued.");
        revoked.GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name + "/revoked");
        revoked.GetProperty("revocationReason").GetString().ShouldBe("cessationOfOperation");
        revoked.GetProperty("revokedAt").ValueKind.ShouldBe(JsonValueKind.String);
        var expired = Certificate(manifest, "expired");
        expired.GetProperty("status").GetString().ShouldBe("issued");
        expired.GetProperty("fault").GetProperty("code").GetString().ShouldBe("expired");
        expired.GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name + "/expired");

        // The run and each of its certificates are on record, with neither key nor password.
        var run = await _host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking()
            .Include(r => r.Certificates).SingleAsync(r => r.ApiClientId == client.Client.Id));
        run.Id.ToString().ShouldBe(runId);
        run.Status.ShouldBe(ApiRecipeRunStatus.Completed);
        (run.TrustDomainId, run.RecipeId).ShouldBe((SoftwareId, TestSetId));
        run.Certificates.ShouldAllBe(c => c.TrustDomainId == SoftwareId && c.ProfileId == FakeIssuingCa.ClientProfileId);
        (run.Asked, run.Made).ShouldBe((4, 4));
        run.Requester.ShouldBe("someone@example.test");
        run.Certificates.Count.ShouldBe(4);
        run.Certificates.ShouldAllBe(c => c.ServerMadeKey && c.SerialNumber != null && c.CertificatePem != null && c.RecipeLabel != null);
        JsonSerializer.Serialize(run, new JsonSerializerOptions { ReferenceHandler = System.Text.Json.Serialization.ReferenceHandler.IgnoreCycles })
            .ShouldNotContain(Password);
        var revokedRecord = run.Certificates.Single(c => c.RecipeLabel == "revoked");
        revokedRecord.Status.ShouldBe(ApiCertificateStatus.Revoked);
        revokedRecord.RevokedBy.ShouldBe($"recipe '{TestSet}'");
        revokedRecord.RevocationReason.ShouldBe(5);
        revokedRecord.RecipeFault.ShouldBe("revoked");
        run.Certificates.Where(c => c.RecipeLabel != "revoked").ShouldAllBe(c => c.Status == ApiCertificateStatus.Issued);

        // They are the app's certificates like any other: listed, read and revoked one by one.
        var list = (await client.GetAsync(TestApiClient.Certificates)).Json.GetProperty("certificates").EnumerateArray().ToList();
        list.Count.ShouldBe(4);
        list.ShouldAllBe(c => c.GetProperty("recipe").GetProperty("runId").GetString() == runId);
        list.Single(c => c.GetProperty("recipe").GetProperty("label").GetString() == "revoked").GetProperty("status").GetString().ShouldBe("revoked");
        var serial = good.GetProperty("serialNumber").GetString()!;
        var one = await client.GetAsync($"{TestApiClient.Certificates}/{serial}");
        one.Json.GetProperty("recipe").GetProperty("label").GetString().ShouldBe("good-ec");
        one.Json.GetProperty("pkcs12").ValueKind.ShouldBe(JsonValueKind.Null);
        (await client.PostAsync($"{TestApiClient.Certificates}/{serial}/revoke", new { reason = "superseded" })).Text("status").ShouldBe("revoked");

        var audit = (await app.AuditEventsAsync(client.OwnerEmail)).Single(e => e.Action == PortalAuditActions.ApiRecipeRun);
        audit.Succeeded.ShouldBeTrue();
        audit.Detail!.ShouldContain($"ran recipe '{TestSet}' in '{Software}' (run {runId}). Made 4 of 4");
        audit.Detail.ShouldContain($"'revoked' {revokedRecord.SerialNumber} (revoked)");
        audit.Detail.ShouldContain("Requester: someone@example.test.");
        audit.Detail.ShouldNotContain(Password);
    }

    [Fact]
    public async Task ARun_NeedsTheAppsOwnPassword_AndNamesTheAppMayAskFor()
    {
        var client = await ClientAsync(_host, SoftwareId);

        (await client.PostAsync(RunPath, Order(password: null))).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request")
            .Text("detail").ShouldBe("p12Password is required.");
        (await client.PostAsync(RunPath, Order(password: ""))).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        (await client.PostAsync(RunPath, new { trustDomainId = SoftwareId, recipeId = TestSetId, p12Password = Password }))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail").ShouldBe("subjectAltNames needs at least one entry.");
        (await client.PostAsync(RunPath, new { trustDomainId = SoftwareId, subjectAltNames = new[] { new { type = "uri", value = Name } }, p12Password = Password }))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request").Text("detail")!.ShouldStartWith("recipeId is required");
        (await client.PostAsync(RunPath, Order(recipeId: "rcp_another-recipe"))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        (await client.PostAsync(RunPath, Order(FakeIssuingCa.RootTrustId))).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");

        await _host.WithAsync<ApiClientService>(s => s.SetNameRuleAsync(ApiIssuanceHost.Staff, client.Client.Id, "https://fhir.example.test/client/"));
        var refused = (await client.PostAsync(RunPath, Order(name: "https://other.example.test/client/1")))
            .ShouldBeProblem(HttpStatusCode.Forbidden, ApiNameRule.ProblemCode);
        refused.Text("detail")!.ShouldContain("https://other.example.test/client/1");

        // None of that reached the CA or left a run behind.
        _host.Ca.RecipeRuns.ShouldBeEmpty();
        (await _host.WithAsync<PortalDbContext, int>(db => db.ApiRecipeRuns.CountAsync(r => r.ApiClientId == client.Client.Id))).ShouldBe(0);
    }

    [Fact]
    public async Task ACertificateFromAThrowawayCa_SaysItCannotBeRevoked_AndAskingIsRefused()
    {
        await using var host = new ApiIssuanceHost(app);
        host.Ca.Recipes.Add(FakeIssuingCa.UntrustedRecipe());
        await host.CaOffersRecipesAsync(SoftwareId, FakeIssuingCa.UntrustedSetId);
        var client = await host.ClientAsync();
        await host.WithAsync<ApiClientService>(s =>
            s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, FakeIssuingCa.UntrustedSetId));

        // Before a run, the recipe says so.
        var described = (await client.GetAsync(Recipes)).Json.GetProperty("recipes").EnumerateArray().Single()
            .GetProperty("certificates").EnumerateArray().ToDictionary(c => c.GetProperty("label").GetString()!);
        described["good"].GetProperty("revocable").GetBoolean().ShouldBeTrue();
        described["untrusted"].GetProperty("revocable").GetBoolean().ShouldBeFalse();
        described["untrusted"].GetProperty("expectedToWork").GetBoolean().ShouldBeFalse();
        described["untrusted"].GetProperty("fault").GetProperty("code").GetString().ShouldBe("untrusted");
        described["untrusted"].GetProperty("fault").GetProperty("description").GetString().ShouldBe(FakeIssuingCa.UntrustedDescription);

        // So does the manifest, and the certificate when it is read later.
        var ran = await RunAsync(client, Order(recipeId: FakeIssuingCa.UntrustedSetId));
        Certificate(ran.Manifest, "good").GetProperty("revocable").GetBoolean().ShouldBeTrue();
        var untrusted = Certificate(ran.Manifest, "untrusted");
        untrusted.GetProperty("revocable").GetBoolean().ShouldBeFalse();
        untrusted.GetProperty("status").GetString().ShouldBe("issued");
        var serial = untrusted.GetProperty("serialNumber").GetString()!;
        var goodSerial = Certificate(ran.Manifest, "good").GetProperty("serialNumber").GetString()!;

        var read = await client.GetAsync($"/api/v1/certificates/{serial}");
        read.Json.GetProperty("revocable").GetBoolean().ShouldBeFalse();
        read.Json.GetProperty("recipe").GetProperty("fault").GetString().ShouldBe("untrusted");
        var listed = (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").EnumerateArray()
            .ToDictionary(c => c.GetProperty("serialNumber").GetString()!, c => c.GetProperty("revocable").GetBoolean());
        listed[serial].ShouldBeFalse();
        listed[goodSerial].ShouldBeTrue();

        // Asking is refused with the reason, by the app and by staff, and the CA is never asked.
        var refused = (await client.PostAsync($"/api/v1/certificates/{serial}/revoke", new { reason = "keyCompromise" }))
            .ShouldBeProblem(HttpStatusCode.Conflict, "not-revocable");
        refused.Text("detail").ShouldBe(ApiIssuanceService.NotRevocableReason);
        var record = (await host.WithAsync<ApiIssuanceService, List<ApiCertificateListing>>(s => s.ListForStaffAsync(ApiIssuanceHost.Staff, serial)))
            .Single().Certificate;
        ApiIssuanceService.Revocable(record).ShouldBeFalse();
        (await Should.ThrowAsync<ApiClientException>(() =>
            host.WithAsync<ApiIssuanceService, ApiCertificate>(s => s.RevokeAsStaffAsync(ApiIssuanceHost.Staff, record.Id, 1))))
            .Message.ShouldBe(ApiIssuanceService.NotRevocableReason);
        host.Ca.Revocations.ShouldBeEmpty();
        (await client.GetAsync($"/api/v1/certificates/{serial}")).Text("status").ShouldBe("issued");

        // The good one beside it is revoked as ever.
        var revoked = await client.PostAsync($"/api/v1/certificates/{goodSerial}/revoke", new { reason = "superseded" });
        revoked.Status.ShouldBe(HttpStatusCode.OK, revoked.Body);
        revoked.Text("status").ShouldBe("revoked");
        revoked.Json.GetProperty("revocable").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public async Task ARun_CountsOnce_TowardsTheAppsLimit()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.CertificatesPerHour = 2);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await ClientAsync(host, SoftwareId);
        await host.WithAsync<ApiClientService>(s => s.GrantAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, FakeIssuingCa.ClientProfileId));
        object single = new
        {
            trustDomainId = SoftwareId, profileId = FakeIssuingCa.ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = Password,
            subjectAltNames = new[] { new { type = "uri", value = Name } },
        };

        // A run the CA refuses does not count.
        host.Ca.RefuseRecipeWith = "Not now.";
        for (var i = 0; i < 3; i++)
            (await client.PostAsync(RunPath, Order())).ShouldBeProblem(HttpStatusCode.BadRequest, "recipe-failed");
        host.Ca.RefuseRecipeWith = null;

        // Four certificates, one request; then one more request fits under a limit of two.
        (await RunAsync(client, Order())).Files.Count.ShouldBe(4);
        (await client.OrderAsync(single)).Status.ShouldBe(HttpStatusCode.Created);

        var over = (await client.PostAsync(RunPath, Order())).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
        over.Headers.RetryAfter!.Delta!.Value.ShouldBeInRange(TimeSpan.FromMinutes(50), TimeSpan.FromHours(1));
        over.Text("detail").ShouldBe("At most 2 requests for certificates in any hour. A run of a recipe counts as one, and so does a renewal.");
        (await client.OrderAsync(single)).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
        host.Ca.RecipeRuns.Count.ShouldBe(4);

        // The app's own limit, once an admin gives it one, is what a run is counted against and what it is told.
        await host.WithAsync<ApiClientService>(s => s.SetLimitsAsync(ApiIssuanceHost.Admin, client.Client.Id, 3, null));
        (await client.GetAsync(Recipes)).Json.GetProperty("limits").GetProperty("certificatesPerHour").GetInt32().ShouldBe(3);
        await RunAsync(client, Order());
        (await client.PostAsync(RunPath, Order())).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited")
            .Text("detail").ShouldBe("At most 3 requests for certificates in any hour. A run of a recipe counts as one, and so does a renewal.");

        // Two runs fill the limit too, in an app of its own.
        var other = await ClientAsync(host, SoftwareId);
        await RunAsync(other, Order());
        await RunAsync(other, Order());
        (await other.PostAsync(RunPath, Order())).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
    }

    [Fact]
    public async Task ARepeatedRun_IsNotRunAgain_AndSaysWhichCertificatesItMade()
    {
        var client = await ClientAsync(_host, SoftwareId);
        var key = Guid.NewGuid().ToString("N");

        var ran = await RunAsync(client, Order(), key);
        var serials = ran.Manifest.GetProperty("certificates").EnumerateArray().Select(c => c.GetProperty("serialNumber").GetString()).ToList();

        // The zip went out once and is not kept; the answer names the certificates so they can be revoked.
        var again = (await client.PostAsync(RunPath, Order(), key)).ShouldBeProblem(HttpStatusCode.Conflict, "p12-not-retained");
        again.Json.GetProperty("serialNumbers").EnumerateArray().Select(s => s.GetString()).ShouldBe(serials);
        (await client.PostAsync(RunPath, Order(name: Name + "0"), key)).ShouldBeProblem(HttpStatusCode.UnprocessableEntity, "idempotency-key-reused");
        (await client.PostAsync(RunPath, Order(), "has a space")).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        _host.Ca.RecipeRuns.Count.ShouldBe(1);

        // A run still with the CA is not started again; one that was cut off is given up and can be sent again.
        var pending = Guid.NewGuid().ToString("N");
        var open = await _host.WithAsync<PortalDbContext, ApiRecipeRun>(async db =>
        {
            var copy = await db.ApiRecipeRuns.AsNoTracking().SingleAsync(r => r.ApiClientId == client.Client.Id);
            var run = new ApiRecipeRun
            {
                ApiClientId = copy.ApiClientId, TrustDomainId = copy.TrustDomainId, RecipeId = copy.RecipeId, TrustDomainName = copy.TrustDomainName, RecipeName = copy.RecipeName, Requester = copy.Requester,
                Status = ApiRecipeRunStatus.Pending, Asked = 4, IdempotencyKey = pending, RequestHash = copy.RequestHash, CreatedAt = DateTime.UtcNow,
            };
            db.ApiRecipeRuns.Add(run);
            await db.SaveChangesAsync();
            return run;
        });
        (await client.PostAsync(RunPath, Order(), pending)).ShouldBeProblem(HttpStatusCode.Conflict, "request-in-progress");
        await _host.WithAsync<PortalDbContext>(db => db.ApiRecipeRuns.Where(r => r.Id == open.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.CreatedAt, DateTime.UtcNow - ApiIssuanceService.AbandonedAfter - TimeSpan.FromMinutes(1))));
        (await RunAsync(client, Order(), pending)).Files.Count.ShouldBe(4);
        var given = await _host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking().SingleAsync(r => r.Id == open.Id));
        given.Status.ShouldBe(ApiRecipeRunStatus.Failed);
        given.Error.ShouldBe(ApiRecipeService.AbandonedError);
    }

    /// <summary>A run of the entries first labelled <paramref name="labels"/>, by their ids.</summary>
    private static object SomeOf(params string[] labels) => WithEntryIds([.. labels.Select(FakeIssuingCa.EntryId)]);

    private static object WithEntryIds(params string?[] entryIds) => new
    {
        trustDomainId = SoftwareId, recipeId = TestSetId, subjectAltNames = new[] { new { type = "uri", value = Name } },
        p12Password = Password, requester = "someone@example.test", entryIds,
    };

    [Fact]
    public async Task ARunOfSomeEntries_HandsOverOnlyThose_NamedAsInAFullRun()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.CertificatesPerHour = 2);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await ClientAsync(host, SoftwareId);
        var whole = await RunAsync(client, Order());
        host.Ca.RecipeRuns.Last().EntryIds.ShouldBeNull();

        // A certificate is added to the recipe after the set was made; the set gains it, and one more.
        await host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.Add(new Sigyll.Contracts.CatalogRecipeEntry
        {
            Id = "rce_added", Label = "added", ProfileId = FakeIssuingCa.ClientProfileId, ProfileName = FakeIssuingCa.ClientProfile,
            KeyAlgorithm = "ECDSA-P256", ValidityDays = 30,
        }));
        var ran = await RunAsync(client, WithEntryIds("rce_added", FakeIssuingCa.EntryId("expired")));

        var asked = host.Ca.RecipeRuns.Last();
        asked.EntryIds.ShouldBe(["rce_added", FakeIssuingCa.EntryId("expired")]);
        asked.OnlyEntryId.ShouldBeNull();
        ran.Response.Headers.GetValues(ApiRecipeEndpoints.CompleteHeader).ShouldBe(["true"]);
        ran.Files.Keys.Order().ShouldBe(["added.p12", "expired.p12"]);
        // In the recipe's order, whatever order they were asked for in.
        ran.Manifest.GetProperty("certificates").EnumerateArray().Select(c => c.GetProperty("id").GetString()).ShouldBe(["rce_expired", "rce_added"]);
        Certificate(ran.Manifest, "expired").GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name + "/expired");
        Certificate(ran.Manifest, "added").GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name);
        var runId = ran.Manifest.GetProperty("runId").GetString();
        runId.ShouldNotBe(whole.Manifest.GetProperty("runId").GetString());

        // On record as a run of two, each with the entry it was made from.
        var run = await host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking()
            .Include(r => r.Certificates).OrderByDescending(r => r.Id).FirstAsync(r => r.ApiClientId == client.Client.Id));
        (run.Asked, run.Made).ShouldBe((2, 2));
        run.Certificates.OrderBy(c => c.Id).Select(c => (c.RecipeEntryId, c.RecipeLabel)).ShouldBe([("rce_expired", "expired"), ("rce_added", "added")]);
        var one = await client.GetAsync($"{TestApiClient.Certificates}/{Certificate(ran.Manifest, "added").GetProperty("serialNumber").GetString()}");
        one.Json.GetProperty("recipe").GetProperty("entryId").GetString().ShouldBe("rce_added");
        (await app.AuditEventsAsync(client.OwnerEmail)).Where(e => e.Action == PortalAuditActions.ApiRecipeRun).ShouldContain(e =>
            e.Detail!.Contains($"(run {runId}), for 2 of its 5 certificate(s). Made 2 of 2"));

        // It was one request: with the full run that makes two, the app's limit here.
        (await client.PostAsync(RunPath, SomeOf("good-ec"))).ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited");
    }

    [Fact]
    public async Task ARunThatNamesEntriesTheRecipeDoesNotHave_OrNamesThemWrongly_MakesNothing()
    {
        var client = await ClientAsync(_host, SoftwareId);

        foreach (var malformed in new object[] { WithEntryIds(), WithEntryIds("rce_good-ec", "rce_good-ec"), WithEntryIds("rce_good-ec", " "), WithEntryIds((string?)null) })
            (await client.PostAsync(RunPath, malformed)).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request")
                .Text("detail")!.ShouldStartWith("entryIds, when sent, names at least one");
        // A label is not an id, and one that is wrong stops the ones that are right.
        var unknown = (await client.PostAsync(RunPath, WithEntryIds("rce_good-ec", "rce_gone", "good-rsa"))).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        unknown.Text("detail")!.ShouldStartWith($"entryIds names 'rce_gone', 'good-rsa', which recipe '{TestSet}' does not have.");

        _host.Ca.RecipeRuns.ShouldBeEmpty();
        (await _host.WithAsync<PortalDbContext, int>(db => db.ApiRecipeRuns.CountAsync(r => r.ApiClientId == client.Client.Id))).ShouldBe(0);
    }

    [Fact]
    public async Task ACaThatGivesEntriesNoIds_IsNotAskedForSomeOfThem_AndStillRunsTheWholeRecipe()
    {
        var client = await ClientAsync(_host, SoftwareId);
        await _host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.ForEach(e => e.Id = null));

        (await client.GetAsync(Recipes)).Json.GetProperty("recipes")[0].GetProperty("certificates").EnumerateArray()
            .ShouldAllBe(c => c.GetProperty("id").ValueKind == JsonValueKind.Null);
        (await client.PostAsync(RunPath, SomeOf("good-ec"))).ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused")
            .Text("detail").ShouldBe("The CA is older than the portal. Nothing was issued.");
        _host.Ca.RecipeRuns.ShouldBeEmpty();

        var ran = await RunAsync(client, Order());
        ran.Files.Count.ShouldBe(4);
        ran.Manifest.GetProperty("certificates").EnumerateArray().ShouldAllBe(c => c.GetProperty("id").ValueKind == JsonValueKind.Null);
    }

    [Fact]
    public async Task TheEntriesNamed_ArePartOfWhatAnIdempotencyKeyStandsFor()
    {
        var client = await ClientAsync(_host, SoftwareId);
        var (some, all) = (Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N"));

        var ran = await RunAsync(client, SomeOf("good-ec"), some);
        var serial = Certificate(ran.Manifest, "good-ec").GetProperty("serialNumber").GetString();
        (await client.PostAsync(RunPath, SomeOf("good-ec"), some)).ShouldBeProblem(HttpStatusCode.Conflict, "p12-not-retained")
            .Json.GetProperty("serialNumbers").EnumerateArray().Select(s => s.GetString()).ShouldBe([serial]);
        foreach (var different in new[] { SomeOf("good-rsa"), SomeOf("good-ec", "good-rsa"), Order() })
            (await client.PostAsync(RunPath, different, some)).ShouldBeProblem(HttpStatusCode.UnprocessableEntity, "idempotency-key-reused");

        // A run of the whole recipe is the request it was before a run could name entries, so a repeat of one made
        // just before the upgrade is known. This is how it was hashed then.
        await RunAsync(client, Order(), all);
        var then = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            trustDomainId = SoftwareId, recipeId = TestSetId, subjectAltNames = new[] { new { type = "uri", value = Name } },
            requester = "someone@example.test", subject = (object?)null,
        })));
        (await _host.WithAsync<PortalDbContext, string?>(db => db.ApiRecipeRuns.Where(r => r.ApiClientId == client.Client.Id && r.IdempotencyKey == all)
            .Select(r => r.RequestHash).SingleAsync())).ShouldBe(then);
        _host.Ca.RecipeRuns.Count.ShouldBe(2);
    }

    [Fact]
    public async Task ACertificateThatFails_DoesNotHideTheOthers_AndIsOnRecord()
    {
        await using var host = new ApiIssuanceHost(app);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await ClientAsync(host, SoftwareId);
        host.Ca.FailLabels.Add("good-rsa");

        var ran = await RunAsync(client, Order());

        ran.Response.Headers.GetValues(ApiRecipeEndpoints.CompleteHeader).ShouldBe(["false"]);
        ran.Files.Keys.Order().ShouldBe(["expired.p12", "good-ec.p12", "revoked.p12"]);
        ran.Manifest.GetProperty("complete").GetBoolean().ShouldBeFalse();
        var failed = Certificate(ran.Manifest, "good-rsa");
        failed.GetProperty("status").GetString().ShouldBe("failed");
        failed.GetProperty("error").GetString().ShouldBe("The CA could not sign 'good-rsa'.");
        failed.GetProperty("fileName").ValueKind.ShouldBe(JsonValueKind.Null);
        failed.GetProperty("serialNumber").ValueKind.ShouldBe(JsonValueKind.Null);
        failed.GetProperty("expectedToWork").GetBoolean().ShouldBeTrue();

        var run = await host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking()
            .Include(r => r.Certificates).SingleAsync(r => r.ApiClientId == client.Client.Id));
        (run.Status, run.Asked, run.Made).ShouldBe((ApiRecipeRunStatus.Completed, 4, 3));
        var record = run.Certificates.Single(c => c.RecipeLabel == "good-rsa");
        record.Status.ShouldBe(ApiCertificateStatus.Failed);
        record.Error.ShouldBe("The CA could not sign 'good-rsa'.");
        record.SerialNumber.ShouldBeNull();
        var audit = (await app.AuditEventsAsync(client.OwnerEmail)).Single(e => e.Action == PortalAuditActions.ApiRecipeRun);
        audit.Succeeded.ShouldBeFalse();
        audit.Detail!.ShouldContain("Made 3 of 4");
        audit.Detail.ShouldContain("Failed: 'good-rsa': The CA could not sign 'good-rsa'.");
        // The app's list holds what exists, not what failed.
        (await client.GetAsync(TestApiClient.Certificates)).Json.GetProperty("certificates").GetArrayLength().ShouldBe(3);
    }

    [Fact]
    public async Task ARunThatMakesNothing_IsAProblem_AndCanBeSentAgain()
    {
        await using var host = new ApiIssuanceHost(app);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await ClientAsync(host, SoftwareId);
        var key = Guid.NewGuid().ToString("N");
        Task<ApiRecipeRun> LastRun() => host.WithAsync<PortalDbContext, ApiRecipeRun>(db => db.ApiRecipeRuns.AsNoTracking()
            .Include(r => r.Certificates).OrderByDescending(r => r.Id).FirstAsync(r => r.ApiClientId == client.Client.Id));

        // Every certificate fails: nothing to hand over, and each failure is on record.
        foreach (var label in new[] { "good-ec", "good-rsa", "revoked", "expired" })
            host.Ca.FailLabels.Add(label);
        var nothing = (await client.PostAsync(RunPath, Order(), key)).ShouldBeProblem(HttpStatusCode.BadRequest, "recipe-failed");
        nothing.Text("detail")!.ShouldContain("'expired': The CA could not sign 'expired'.");
        var run = await LastRun();
        (run.Status, run.Made, run.IdempotencyKey).ShouldBe((ApiRecipeRunStatus.Failed, 0, null));
        run.Certificates.Count.ShouldBe(4);
        run.Certificates.ShouldAllBe(c => c.Status == ApiCertificateStatus.Failed);
        host.Ca.FailLabels.Clear();

        // The CA says no before it issues anything: its own words, and a refusal is a 403.
        host.Ca.RefuseRecipeWith = "Recipe 'Client test set' needs a Subject Alternative Name of type DNS for 'good-ec' (profile 'Client').";
        (await client.PostAsync(RunPath, Order(), key)).ShouldBeProblem(HttpStatusCode.BadRequest, "recipe-failed")
            .Text("detail").ShouldBe(host.Ca.RefuseRecipeWith);
        (await LastRun()).Error.ShouldBe(host.Ca.RefuseRecipeWith);
        host.Ca.RefuseRecipeWith = null;
        host.Ca.OfferedRecipes[SoftwareId] = [];   // the CA stopped offering it; the portal's copy of the catalog still has it
        (await client.PostAsync(RunPath, Order(), key)).ShouldBeProblem(HttpStatusCode.Forbidden, "recipe-refused")
            .Text("detail")!.ShouldContain("is not offered in Trust Domain");
        host.Ca.OfferedRecipes[SoftwareId] = [TestSetId];

        // The CA does not answer.
        host.Ca.Down = true;
        (await client.PostAsync(RunPath, Order(), key)).ShouldBeProblem(HttpStatusCode.BadGateway, "ca-unavailable");
        (await LastRun()).Status.ShouldBe(ApiRecipeRunStatus.Failed);
        host.Ca.Down = false;

        // Nor does its catalog: what the ids mean cannot be said, and that is not the app's grant being gone.
        host.Ca.CatalogDown = true;
        await host.CatalogChangedAsync();
        (await client.PostAsync(RunPath, Order(), key)).ShouldBeProblem(HttpStatusCode.BadGateway, "ca-unavailable");
        host.Ca.CatalogDown = false;

        // None of those holds the key: the same request goes through once the CA can do it.
        (await RunAsync(client, Order(), key)).Files.Count.ShouldBe(4);
    }
}
