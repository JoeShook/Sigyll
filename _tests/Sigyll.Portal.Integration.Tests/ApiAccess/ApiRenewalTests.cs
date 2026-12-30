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
using Sigyll.Portal.Integration.Tests.Acme;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>
/// Recipe versions and renewing one certificate, end to end over PostgreSQL with a stand-in for the CA: what a
/// client is told a recipe is now and what a set was made from, a renewal made from the recipe as it is now, what
/// becomes of the certificate renewed, and that a renewal counts as one request.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiRenewalTests(PortalApp app)
{
    private const string Password = "a-password-the-app-chose";
    private const string SoftwareId = FakeIssuingCa.SoftwareTrustId;
    private const string TestSetId = FakeIssuingCa.TestSetId;
    private const string ClientProfileId = FakeIssuingCa.ClientProfileId;
    private const string Name = "https://fhir.example.test/client/1";

    private static object RunOrder() => new
    {
        trustDomainId = SoftwareId, recipeId = TestSetId, p12Password = Password, requester = "someone@example.test",
        subjectAltNames = new[] { new { type = "uri", value = Name } },
        subject = new { commonName = "Renewal test", organization = "Example" },
    };

    private static string Renew(string serial) => $"/api/v1/certificates/{serial}/renew";

    private static async Task<TestApiClient> RecipeClientAsync(ApiIssuanceHost host)
    {
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await host.ClientAsync();
        await host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));
        return client;
    }

    /// <summary>Runs the recipe and returns the manifest's certificates by label, with the manifest.</summary>
    private static async Task<(JsonElement Manifest, Dictionary<string, JsonElement> Certificates)> RunAsync(TestApiClient client)
    {
        using var response = await client.Http.PostAsync("/api/v1/recipes/run", JsonContent.Create(RunOrder()));
        var bytes = await response.Content.ReadAsByteArrayAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, System.Text.Encoding.UTF8.GetString(bytes));
        using var zip = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
        using var stream = zip.GetEntry("manifest.json")!.Open();
        var manifest = (await JsonDocument.ParseAsync(stream)).RootElement.Clone();
        return (manifest, manifest.GetProperty("certificates").EnumerateArray().ToDictionary(c => c.GetProperty("label").GetString()!));
    }

    private static Dictionary<string, JsonElement> Entries(ApiReply recipes) =>
        recipes.Json.GetProperty("recipes")[0].GetProperty("certificates").EnumerateArray().ToDictionary(c => c.GetProperty("label").GetString()!);

    [Fact]
    public async Task ARecipe_SaysItsVersion_AndASetSaysWhatItWasMadeFrom_SoAClientSeesWhatChanged()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);

        var before = await client.GetAsync("/api/v1/recipes");
        before.Json.GetProperty("recipes")[0].GetProperty("version").GetInt32().ShouldBe(1);
        var (manifest, made) = await RunAsync(client);
        manifest.GetProperty("recipeVersion").GetInt32().ShouldBe(1);
        foreach (var (label, entry) in Entries(before))
            made[label].GetProperty("fingerprint").GetString().ShouldBe(entry.GetProperty("fingerprint").GetString());

        // The CA changes one entry's key. The recipe is the next version, and only that entry's fingerprint moved.
        await host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.Single(e => e.Label == "good-ec").KeyAlgorithm = "ECDSA-P384");
        var after = await client.GetAsync("/api/v1/recipes");
        var now = after.Json.GetProperty("recipes")[0];
        now.GetProperty("version").GetInt32().ShouldBe(2);
        now.GetProperty("changedAt").GetDateTime().ShouldBe(DateTime.UtcNow, TimeSpan.FromMinutes(1));
        Entries(after).Where(e => e.Value.GetProperty("fingerprint").GetString() != made[e.Key].GetProperty("fingerprint").GetString())
            .Select(e => e.Key).ShouldBe(["good-ec"]);

        // The record of each certificate keeps what it was made from.
        var kept = await client.GetAsync($"/api/v1/certificates/{made["good-ec"].GetProperty("serialNumber").GetString()}");
        kept.Json.GetProperty("recipe").GetProperty("version").GetInt32().ShouldBe(1);
        kept.Json.GetProperty("recipe").GetProperty("fingerprint").GetString().ShouldBe(made["good-ec"].GetProperty("fingerprint").GetString());
        kept.Json.GetProperty("replaces").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    [Fact]
    public async Task ARenewal_MakesOneCertificateOfASet_FromTheRecipeAsItIsNow_AndLeavesTheRestAlone()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (manifest, made) = await RunAsync(client);
        var old = made["good-ec"];
        var serial = old.GetProperty("serialNumber").GetString()!;
        await host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.Single(e => e.Label == "good-ec").KeyAlgorithm = "ECDSA-P384");

        var renewed = await client.PostAsync(Renew(serial), new { p12Password = Password });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);

        // One certificate, asked of the CA by its entry's id, with the names and subject of the one it replaces.
        var asked = host.Ca.RecipeRuns.Last();
        (asked.OnlyEntryId, asked.EntryIds, asked.OnlyLabel).ShouldBe((FakeIssuingCa.EntryId("good-ec"), null, null));
        asked.RequestedSans.Select(s => s.Value).ShouldBe([Name]);
        asked.Subject!.CommonName.ShouldBe("Renewal test");
        asked.RequesterRef.ShouldBe("someone@example.test");
        host.Ca.RecipeRuns.Count.ShouldBe(2);

        renewed.Text("replaces").ShouldBe(serial);
        renewed.Text("serialNumber").ShouldNotBe(serial);
        renewed.Text("keyAlgorithm").ShouldBe("ECDSA-P384");
        renewed.Text("status").ShouldBe("issued");
        renewed.Json.GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name);
        var recipe = renewed.Json.GetProperty("recipe");
        recipe.GetProperty("runId").GetString().ShouldBe(manifest.GetProperty("runId").GetString());
        recipe.GetProperty("entryId").GetString().ShouldBe(FakeIssuingCa.EntryId("good-ec"));
        recipe.GetProperty("label").GetString().ShouldBe("good-ec");
        recipe.GetProperty("version").GetInt32().ShouldBe(2);
        recipe.GetProperty("fingerprint").GetString().ShouldNotBe(old.GetProperty("fingerprint").GetString());

        // The same certificate as a run's manifest would give it, and its P12 opens under the password sent.
        var entry = renewed.Json.GetProperty("recipeEntry");
        entry.GetProperty("id").GetString().ShouldBe(FakeIssuingCa.EntryId("good-ec"));
        entry.GetProperty("label").GetString().ShouldBe("good-ec");
        entry.GetProperty("expectedToWork").GetBoolean().ShouldBeTrue();
        entry.GetProperty("serialNumber").GetString().ShouldBe(renewed.Text("serialNumber"));
        entry.GetProperty("fingerprint").GetString().ShouldBe(recipe.GetProperty("fingerprint").GetString());
        using var p12 = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(renewed.Text("pkcs12")!), Password);
        p12.HasPrivateKey.ShouldBeTrue();
        p12.SerialNumber.ShouldBe(renewed.Text("serialNumber"), StringCompareShould.IgnoreCase);

        // The one renewed is still valid, and nothing else of the set was touched.
        (await client.GetAsync($"/api/v1/certificates/{serial}")).Text("status").ShouldBe("issued");
        host.Ca.Revocations.ShouldNotContain(r => r.SerialNumber == serial);
        var mine = (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates");
        mine.GetArrayLength().ShouldBe(5);

        (await app.AuditEventsAsync(client.OwnerEmail)).Single(e => e.Action == PortalAuditActions.ApiCertificateRenewed)
            .Detail!.ShouldContain($"renewed certificate {serial}: the new one is {renewed.Text("serialNumber")}");
    }

    [Fact]
    public async Task ARenewal_RevokesTheOneItReplaces_OnlyWhenAsked_AndOnlyOnceTheNewOneIsIssued()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (_, made) = await RunAsync(client);
        var serial = made["good-rsa"].GetProperty("serialNumber").GetString()!;

        // The CA refuses: nothing is issued, so nothing is revoked.
        host.Ca.RefuseRecipeWith = "Not now.";
        (await client.PostAsync(Renew(serial), new { p12Password = Password, revokeReplaced = true }))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused").Text("detail").ShouldBe("Not now.");
        host.Ca.Revocations.ShouldBeEmpty();
        host.Ca.RefuseRecipeWith = null;

        var renewed = await client.PostAsync(Renew(serial), new { p12Password = Password, revokeReplaced = true });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        renewed.Json.GetProperty("warning").ValueKind.ShouldBe(JsonValueKind.Null);
        var revoked = host.Ca.Revocations.ShouldHaveSingleItem();
        revoked.SerialNumber.ShouldBe(serial);
        revoked.Reason.ShouldBe(4);
        var replaced = await client.GetAsync($"/api/v1/certificates/{serial}");
        replaced.Text("status").ShouldBe("revoked");
        replaced.Text("revocationReason").ShouldBe("superseded");
        renewed.Text("status").ShouldBe("issued");
    }

    [Fact]
    public async Task ACertificateThatIsWrongOnPurpose_IsRenewedWrongInTheSameWay_UnderTheNamesItHad()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (_, made) = await RunAsync(client);
        var old = made["revoked"];
        var name = old.GetProperty("subjectAltNames")[0].GetProperty("value").GetString()!;
        name.ShouldBe(Name + "/revoked");

        var renewed = await client.PostAsync(Renew(old.GetProperty("serialNumber").GetString()!), new { p12Password = Password });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        renewed.Text("status").ShouldBe("revoked");
        renewed.Json.GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(name);
        renewed.Json.GetProperty("recipe").GetProperty("fault").GetString().ShouldBe("revoked");
        var entry = renewed.Json.GetProperty("recipeEntry");
        entry.GetProperty("expectedToWork").GetBoolean().ShouldBeFalse();
        entry.GetProperty("status").GetString().ShouldBe("revoked");
        entry.GetProperty("fault").GetProperty("code").GetString().ShouldBe("revoked");
    }

    [Fact]
    public async Task ARenewal_IsRefused_WhenTheRecipeNoLongerMakesTheCertificate_OrTheAppMayNoLongerRunIt()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var other = await host.ClientAsync();
        var (_, made) = await RunAsync(client);
        var serial = made["good-ec"].GetProperty("serialNumber").GetString()!;
        var expired = made["expired"].GetProperty("serialNumber").GetString()!;

        // Not another app's, and not one that was never issued.
        (await other.PostAsync(Renew(serial), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.NotFound, "not-found");
        (await client.PostAsync(Renew("00FF"), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.NotFound, "not-found");

        // The CA made the key, so the renewal takes a password and no CSR.
        (await client.PostAsync(Renew(serial), new { })).ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        (await client.PostAsync(Renew(serial), new { csr = "-----BEGIN CERTIFICATE REQUEST-----" }))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");

        await host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.RemoveAll(e => e.Label == "expired"));
        (await client.PostAsync(Renew(expired), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.Conflict, "entry-gone");

        await host.WithAsync<PortalDbContext>(async db =>
        {
            db.ApiClientRecipeGrants.RemoveRange(db.ApiClientRecipeGrants.Where(g => g.ApiClientId == client.Client.Id));
            await db.SaveChangesAsync();
        });
        (await client.PostAsync(Renew(serial), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
        host.Ca.RecipeRuns.Count.ShouldBe(1);
    }

    [Fact]
    public async Task ARelabelledEntry_StillRenewsItsCertificates_AndTheLabelItHadLeadsNowhere()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (manifest, made) = await RunAsync(client);
        string SerialOf(string label) => made[label].GetProperty("serialNumber").GetString()!;

        // One entry is relabelled and another takes the label it had; a third goes, and a new one takes its label.
        await host.CaChangesRecipeAsync(TestSetId, recipe =>
        {
            recipe.Entries.Single(e => e.Label == "revoked").Label = "withdrawn";
            recipe.Entries.Single(e => e.Label == "good-rsa").Label = "revoked";
            recipe.Entries.Single(e => e.Label == "expired").Id = "rce_another";
        });

        var renewed = await client.PostAsync(Renew(SerialOf("revoked")), new { p12Password = Password });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        host.Ca.RecipeRuns.Last().OnlyEntryId.ShouldBe(FakeIssuingCa.EntryId("revoked"));
        // The entry it was made from, under the label it has now; the certificate's names are the ones it had.
        var recipe = renewed.Json.GetProperty("recipe");
        (recipe.GetProperty("entryId").GetString(), recipe.GetProperty("label").GetString(), recipe.GetProperty("fault").GetString())
            .ShouldBe((FakeIssuingCa.EntryId("revoked"), "withdrawn", "revoked"));
        recipe.GetProperty("runId").GetString().ShouldBe(manifest.GetProperty("runId").GetString());
        renewed.Json.GetProperty("subjectAltNames")[0].GetProperty("value").GetString().ShouldBe(Name + "/revoked");
        var entry = renewed.Json.GetProperty("recipeEntry");
        (entry.GetProperty("id").GetString(), entry.GetProperty("label").GetString()).ShouldBe((FakeIssuingCa.EntryId("revoked"), "withdrawn"));
        // The one it replaces keeps what the entry was called when it was made.
        (await client.GetAsync($"/api/v1/certificates/{SerialOf("revoked")}")).Json.GetProperty("recipe").GetProperty("label").GetString().ShouldBe("revoked");

        // The entry that has the label now is another one, so there is nothing to renew this certificate from.
        (await client.PostAsync(Renew(SerialOf("expired")), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.Conflict, "entry-gone")
            .Text("detail")!.ShouldContain("('expired')");
        host.Ca.RecipeRuns.Count.ShouldBe(2);
    }

    [Fact]
    public async Task ACertificateFromBeforeEntryIds_IsFoundByItsLabelOnce_AndWhatReplacesItHasTheId()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (_, made) = await RunAsync(client);
        var serial = made["good-ec"].GetProperty("serialNumber").GetString()!;
        await host.WithAsync<PortalDbContext>(db => db.ApiCertificates.Where(c => c.ApiClientId == client.Client.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.RecipeEntryId, (string?)null)));
        var before = (await client.GetAsync($"/api/v1/certificates/{serial}")).Json.GetProperty("recipe");
        before.GetProperty("entryId").ValueKind.ShouldBe(JsonValueKind.Null);
        before.GetProperty("label").GetString().ShouldBe("good-ec");

        var renewed = await client.PostAsync(Renew(serial), new { p12Password = Password });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        renewed.Json.GetProperty("recipe").GetProperty("entryId").GetString().ShouldBe(FakeIssuingCa.EntryId("good-ec"));

        // From here the label may change: the new certificate is renewed by the id, the old one has nothing to go by.
        await host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.Single(e => e.Label == "good-ec").Label = "good-p256");
        var again = await client.PostAsync(Renew(renewed.Text("serialNumber")!), new { p12Password = Password });
        again.Status.ShouldBe(HttpStatusCode.Created, again.Body);
        again.Json.GetProperty("recipe").GetProperty("label").GetString().ShouldBe("good-p256");
        (await client.PostAsync(Renew(serial), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.Conflict, "entry-gone");
    }

    [Fact]
    public async Task ACaThatGivesEntriesNoIds_IsNotAskedToRenewOne_AndTheEntryIsNotSaidToBeGone()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (_, made) = await RunAsync(client);
        await host.WithAsync<PortalDbContext>(db => db.ApiCertificates.Where(c => c.ApiClientId == client.Client.Id && c.RecipeLabel == "good-rsa")
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.RecipeEntryId, (string?)null)));
        await host.CaChangesRecipeAsync(TestSetId, recipe => recipe.Entries.ForEach(e => e.Id = null));

        // One with an id on record, as when the CA is put back to an older version, and one without.
        foreach (var label in new[] { "good-ec", "good-rsa" })
            (await client.PostAsync(Renew(made[label].GetProperty("serialNumber").GetString()!), new { p12Password = Password }))
                .ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused").Text("detail").ShouldBe("The CA is older than the portal. Nothing was issued.");
        host.Ca.RecipeRuns.Count.ShouldBe(1);
    }

    [Fact]
    public async Task ACertificateAskedForOnItsOwn_IsRenewedFromItsProfile_WithTheSameNamesAndLifetime()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        var first = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, keyAlgorithm = "ECDSA-P256", p12Password = Password, validityDays = 10,
            subjectAltNames = new[] { new { type = "uri", value = Name } }, subject = new { commonName = "On its own" },
        });
        first.Status.ShouldBe(HttpStatusCode.Created, first.Body);
        var serial = first.Text("serialNumber")!;

        var renewed = await client.PostAsync(Renew(serial), new { p12Password = Password, requester = "renewer@example.test" });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        renewed.Text("replaces").ShouldBe(serial);
        renewed.Text("requester").ShouldBe("renewer@example.test");
        renewed.Json.GetProperty("recipe").ValueKind.ShouldBe(JsonValueKind.Null);
        renewed.Json.GetProperty("recipeEntry").ValueKind.ShouldBe(JsonValueKind.Null);
        renewed.Text("pkcs12").ShouldNotBeNullOrEmpty();

        var asked = host.Ca.Requests.Last();
        (asked.TrustDomainId, asked.ProfileId).ShouldBe((SoftwareId, ClientProfileId));
        asked.KeyAlgorithm.ShouldBe("ECDSA-P256");
        asked.ValidityDays.ShouldBe(10);
        asked.Subject!.CommonName.ShouldBe("On its own");
        asked.RequestedSans.Select(s => s.Value).ShouldBe([Name]);

        // One issued from a CSR is renewed from a new CSR.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string Csr() => new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=csr", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var fromCsr = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, csr = Csr(), subjectAltNames = new[] { new { type = "uri", value = Name } },
        });
        fromCsr.Status.ShouldBe(HttpStatusCode.Created, fromCsr.Body);
        (await client.PostAsync(Renew(fromCsr.Text("serialNumber")!), new { p12Password = Password }))
            .ShouldBeProblem(HttpStatusCode.BadRequest, "invalid-request");
        var again = await client.PostAsync(Renew(fromCsr.Text("serialNumber")!), new { csr = Csr() });
        again.Status.ShouldBe(HttpStatusCode.Created, again.Body);
        again.Json.GetProperty("pkcs12").ValueKind.ShouldBe(JsonValueKind.Null);
        again.Text("replaces").ShouldBe(fromCsr.Text("serialNumber"));
    }

    [Fact]
    public async Task ARenewal_GoesByTheIdsOnTheCertificate_WhateverTheCaRenamedOrMergedSince()
    {
        const string oldId = "prof_client-rsa-2048";
        await using var host = new ApiIssuanceHost(app);
        host.Ca.Profiles.Add(new Sigyll.Contracts.CatalogProfile
        {
            Id = oldId, Name = "Client (RSA 2048)", CertificateType = "EndEntityClient", AllowedSanTypes = "URI;DNS", ValidityDays = 90,
        });
        await host.CaOffersAsync(SoftwareId, ClientProfileId, oldId);
        await host.CaOffersRecipesAsync(SoftwareId, TestSetId);
        var client = await host.ClientAsync((SoftwareId, oldId));
        await host.WithAsync<ApiClientService>(s => s.GrantRecipeAsync(ApiIssuanceHost.Staff, client.Client.Id, SoftwareId, TestSetId));
        var single = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = oldId, keyAlgorithm = "ECDSA-P256", p12Password = Password,
            subjectAltNames = new[] { new { type = "uri", value = Name } },
        });
        single.Status.ShouldBe(HttpStatusCode.Created, single.Body);
        single.Text("profileId").ShouldBe(oldId);
        var (_, made) = await RunAsync(client);

        await host.CaMergesProfileAsync(oldId, ClientProfileId);
        await host.CaRenamesTrustDomainAsync(SoftwareId, "Software (renamed)");
        await host.CaRenamesRecipeAsync(TestSetId, "Client test suite");

        // From the profile that stayed, under the names of now.
        var renewed = await client.PostAsync(Renew(single.Text("serialNumber")!), new { p12Password = Password });
        renewed.Status.ShouldBe(HttpStatusCode.Created, renewed.Body);
        (renewed.Text("trustDomainId"), renewed.Text("profileId")).ShouldBe((SoftwareId, ClientProfileId));
        (renewed.Text("trustDomain"), renewed.Text("profile")).ShouldBe(("Software (renamed)", FakeIssuingCa.ClientProfile));
        host.Ca.Requests.Last().ProfileId.ShouldBe(ClientProfileId);

        // One of a set, from the renamed recipe.
        var ofASet = await client.PostAsync(Renew(made["good-ec"].GetProperty("serialNumber").GetString()!), new { p12Password = Password });
        ofASet.Status.ShouldBe(HttpStatusCode.Created, ofASet.Body);
        (ofASet.Text("trustDomainId"), ofASet.Text("profileId")).ShouldBe((SoftwareId, ClientProfileId));
        var asked = host.Ca.RecipeRuns.Last();
        (asked.TrustDomainId, asked.RecipeId).ShouldBe((SoftwareId, TestSetId));
        (ofASet.Text("trustDomain"), ofASet.Text("profile")).ShouldBe(("Software (renamed)", FakeIssuingCa.ClientProfile));

        // The grant is what allows it: without it, the certificate's own ids give nothing.
        await host.WithAsync<PortalDbContext>(db => db.ApiClientGrants.Where(g => g.ApiClientId == client.Client.Id).ExecuteDeleteAsync());
        (await client.PostAsync(Renew(single.Text("serialNumber")!), new { p12Password = Password })).ShouldBeProblem(HttpStatusCode.Forbidden, "not-granted");
    }

    [Fact]
    public async Task ACertificateWhoseNameCarriesAnExchangePurpose_IsNotRenewed_AndTheOldOneIsLeftAsItWas()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await host.ClientAsync((SoftwareId, ClientProfileId));
        var first = await client.OrderAsync(new
        {
            trustDomainId = SoftwareId, profileId = ClientProfileId, subjectAltNames = new[] { new { type = "uri", value = Name } },
            keyAlgorithm = "ECDSA-P256", p12Password = Password,
        });
        first.Status.ShouldBe(HttpStatusCode.Created, first.Body);
        var serial = first.Text("serialNumber")!;
        // Issued while nothing refused such a name.
        await host.WithAsync<PortalDbContext>(db => db.ApiCertificates.Where(c => c.ApiClientId == client.Client.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.SubjectAltNames, $$"""[{"type":"uri","value":"{{Name}}/T-TRTMNT"}]""")));

        foreach (var (used, reason) in new[]
                 {
                     (false, FakePurposeRule.NotUsed(FakeIssuingCa.SoftwareTrust, "T-TRTMNT")), (true, FakePurposeRule.NotAuthorized("T-TRTMNT")),
                 })
        {
            host.Ca.TrustDomains.Single(t => t.Id == SoftwareId).UsesExchangePurposes = used;
            var problem = (await client.PostAsync(Renew(serial), new { p12Password = Password, revokeReplaced = true }))
                .ShouldBeProblem(HttpStatusCode.BadRequest, "issuance-refused");
            problem.Text("title").ShouldBe("The CA did not issue the certificate.");
            problem.Text("detail").ShouldBe(reason);
            var asked = host.Ca.Requests.Last();
            asked.Renewal.ShouldBeTrue();
            asked.AuthorizedExchangePurposes.ShouldNotBeNull().ShouldBeEmpty();
        }

        // No new certificate, and the old one was not revoked though the app asked for that.
        host.Ca.Revocations.ShouldBeEmpty();
        var mine = (await client.GetAsync("/api/v1/certificates")).Json.GetProperty("certificates").EnumerateArray().ShouldHaveSingleItem();
        (mine.GetProperty("serialNumber").GetString(), mine.GetProperty("status").GetString()).ShouldBe((serial, "issued"));
        (await app.AuditEventsAsync(client.OwnerEmail)).ShouldNotContain(e => e.Action == PortalAuditActions.ApiCertificateRenewed);
    }

    [Fact]
    public async Task WithoutACatalog_ARenewalSaysTheCaCannotBeReached()
    {
        await using var host = new ApiIssuanceHost(app);
        var client = await RecipeClientAsync(host);
        var (_, made) = await RunAsync(client);
        host.Ca.CatalogDown = true;
        await host.CatalogChangedAsync();

        (await client.PostAsync(Renew(made["good-ec"].GetProperty("serialNumber").GetString()!), new { p12Password = Password }))
            .ShouldBeProblem(HttpStatusCode.BadGateway, "ca-unavailable");
        host.Ca.RecipeRuns.Count.ShouldBe(1);
    }

    [Fact]
    public async Task EachRenewal_CountsAsOne_TowardsTheAppsLimit_AlsoForACertificateOfASet()
    {
        await using var host = new ApiIssuanceHost(app, limits => limits.CertificatesPerHour = 3);
        var client = await RecipeClientAsync(host);
        var (_, made) = await RunAsync(client);

        // The run was one; two renewals make three.
        foreach (var label in new[] { "good-ec", "good-rsa" })
            (await client.PostAsync(Renew(made[label].GetProperty("serialNumber").GetString()!), new { p12Password = Password }))
                .Status.ShouldBe(HttpStatusCode.Created);
        (await client.PostAsync(Renew(made["expired"].GetProperty("serialNumber").GetString()!), new { p12Password = Password }))
            .ShouldBeProblem(HttpStatusCode.TooManyRequests, "rate-limited")
            .Text("detail").ShouldBe("At most 3 requests for certificates in any hour. A run of a recipe counts as one, and so does a renewal.");
        host.Ca.RecipeRuns.Count.ShouldBe(3);
    }
}
