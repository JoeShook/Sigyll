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
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Recipes;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// Recipes on PostgreSQL with the schema Flyway builds, through the RA API the portal calls: the catalog names a
/// recipe only where a trust domain offers it, a run makes every certificate with its fault, and the database
/// keeps a recipe's rows in step with its profiles and trust domains.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class RecipesPostgresTests(SigyllApp app)
{
    private const string Password = "recipe-test-pw";
    private const string Name = "https://app.example.test/client/1";

    [Fact]
    public async Task ARecipe_IsInTheCatalogOnlyWhereItIsOffered_AndARunMakesEveryCertificateWithItsFault()
    {
        var lab = await Lab.CreateAsync(app);
        using var ra = app.RaClient();
        RecipeRunApiRequest Run() => new()
        {
            TrustDomainId = lab.TrustDomainPublicId, RecipeId = lab.RecipeId, ClientRef ="api-client-1 ('Test app')",
            RequesterRef = "someone@example.test", AuthorizedExchangePurposes = [], P12Password = Password, RequestedSans = [new() { Type = "uri", Value = Name }],
        };

        // Made, and offered nowhere: the catalog does not have it and a run is refused.
        var before = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!;
        before.Recipes.Select(r => r.Name).ShouldNotContain(lab.RecipeName);
        before.TrustDomains.Single(t => t.Name == lab.TrustDomainName).RecipeIds.ShouldBeEmpty();
        var notOffered = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", Run());
        notOffered.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var refusal = (await notOffered.Content.ReadFromJsonAsync<RecipeRunApiResult>())!;
        refusal.Refused.ShouldBeTrue();
        refusal.Error.ShouldBe(RecipeRunService.NotOffered(lab.RecipeName, lab.TrustDomainName));

        await lab.OfferAsync();

        var catalog = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!;
        var (trustDomain, recipe) = catalog.FindRecipeById(lab.TrustDomainPublicId, lab.RecipeId).ShouldNotBeNull();
        recipe.Name.ShouldBe(lab.RecipeName);
        trustDomain.RecipeIds.ShouldBe([lab.RecipeId]);
        trustDomain.ApiSoftwareP12.ShouldBeTrue();
        recipe.Entries.Select(e => e.Label).ShouldBe(["good", "expired", "revoked", "other-name", "untrusted"]);
        recipe.Entries.ShouldAllBe(e => e.ProfileName == lab.Client);
        recipe.Entries[4].Fault.ShouldBe(RecipeFaultCodes.Untrusted);
        recipe.Entries[4].FaultDescription.ShouldBe(RecipeFault.Untrusted.Description);
        recipe.Entries[0].ValidityDays.ShouldBe(365);   // the profile's
        recipe.Entries[1].ValidityDays.ShouldBe(30);
        recipe.Entries[0].Fault.ShouldBeNull();
        recipe.Entries[2].Fault.ShouldBe("revoked");
        recipe.Entries[2].FaultDescription.ShouldBe(RecipeFault.Revoked.Description);

        var answer = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", Run());
        answer.StatusCode.ShouldBe(HttpStatusCode.OK, await answer.Content.ReadAsStringAsync());
        answer.Headers.CacheControl!.NoStore.ShouldBeTrue();
        var result = (await answer.Content.ReadFromJsonAsync<RecipeRunApiResult>())!;
        result.Success.ShouldBeTrue();
        result.Entries.Select(e => e.Label).ShouldBe(["good", "expired", "revoked", "other-name", "untrusted"]);
        result.Entries.ShouldAllBe(e => e.Certificate.Success);
        result.Entries.ShouldAllBe(e => e.ProfileName == lab.Client);

        var now = DateTime.UtcNow;
        var good = result.Entries[0];
        good.SubjectAltNames.ShouldHaveSingleItem().Value.ShouldBe(Name);
        using (var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(good.Certificate.Pkcs12Base64!), Password))
        {
            loaded.HasPrivateKey.ShouldBeTrue();
            loaded.GetECDsaPrivateKey()!.KeySize.ShouldBe(256);
            loaded.NotAfter.ToUniversalTime().ShouldBeGreaterThan(now.AddDays(360));
        }

        var expired = result.Entries[1];
        expired.SubjectAltNames.Single().Value.ShouldBe(Name + "/expired");
        expired.Certificate.NotAfter!.Value.ShouldBeLessThan(now);
        (expired.Certificate.NotAfter.Value - expired.Certificate.NotBefore!.Value).TotalDays.ShouldBe(30, 0.01);
        using (var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(expired.Certificate.Pkcs12Base64!), Password))
            loaded.GetRSAPrivateKey()!.KeySize.ShouldBe(2048);

        var revoked = result.Entries[2];
        revoked.RevokedAt.ShouldNotBeNull();
        revoked.RevocationReason.ShouldBe((int)X509RevocationReason.CessationOfOperation);
        result.Entries[3].SubjectAltNames.Single().Value.ShouldBe(Name + "/other-name");
        result.Entries[3].RevokedAt.ShouldBeNull();

        // The untrusted one comes back with the throwaway root that signed it, which is no CA of the trust domain.
        var untrusted = result.Entries[4];
        untrusted.SubjectAltNames.Single().Value.ShouldBe(Name + "/untrusted");
        using var untrustedCertificate = X509Certificate2.CreateFromPem(untrusted.Certificate.CertificatePem!);
        using var throwaway = X509Certificate2.CreateFromPem(untrusted.Certificate.ChainPem!);
        throwaway.Subject.ShouldBe(throwaway.Issuer);
        throwaway.Subject.ShouldContain("CN=Untrusted test CA ");
        untrustedCertificate.Issuer.ShouldBe(throwaway.Subject);
        using (var goodCertificate = X509Certificate2.CreateFromPem(good.Certificate.CertificatePem!))
            untrustedCertificate.Issuer.ShouldNotBe(goodCertificate.Issuer);

        await lab.WithDbAsync(async db =>
        {
            var issued = await db.IssuedCertificates.Where(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId).ToListAsync();
            // The untrusted one is not the CA's certificate, so it is not among them; the audit trail has it.
            issued.Count.ShouldBe(4);
            issued.ShouldNotContain(c => c.Thumbprint == untrustedCertificate.Thumbprint);
            (await db.CaCertificates.AnyAsync(c => c.Thumbprint == throwaway.Thumbprint)).ShouldBeFalse();
            var made = await db.AuditEvents.Where(e => e.Action == AuditActions.UntrustedCertificateMade).OrderByDescending(e => e.Id).FirstAsync();
            made.Detail!.ShouldContain(untrustedCertificate.SerialNumber);
            issued.Single(c => c.IsRevoked).SerialNumber.ShouldBe(revoked.Certificate.SerialNumber, StringCompareShould.IgnoreCase);
            var audit = await db.AuditEvents.Where(e => e.Action == AuditActions.RecipeRun).OrderByDescending(e => e.Id).FirstAsync();
            audit.Succeeded.ShouldBeTrue();
            audit.Detail!.ShouldContain("Made 5 of 5");
            audit.Detail.ShouldNotContain(Password);
        });

        // A trust domain that stops making keys for API clients runs no recipe.
        await lab.WithDbAsync(async db =>
        {
            (await db.TrustDomains.SingleAsync(t => t.Id == lab.TrustDomainId)).ApiSoftwareP12 = false;
            await db.SaveChangesAsync();
        });
        var noKeys = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", Run());
        noKeys.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await noKeys.Content.ReadFromJsonAsync<RecipeRunApiResult>())!.Refused.ShouldBeTrue();

        using var stranger = app.Browser();
        (await stranger.PostAsJsonAsync("/api/ra/run-recipe-for-client", Run())).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ARun_GoesByTheIdsAlone_WhateverTheTrustDomainTheProfileAndTheRecipeAreCalledNow()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.OfferAsync();
        string trustDomainNow = $"Renamed {lab.TrustDomainName}", profileNow = $"Renamed {lab.Client}", recipeNow = $"Renamed {lab.RecipeName}";
        await lab.WithDbAsync(async db =>
        {
            (await db.TrustDomains.SingleAsync(t => t.Id == lab.TrustDomainId)).Name = trustDomainNow;
            (await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client)).Name = profileNow;
            await db.SaveChangesAsync();
        });
        await lab.WithRecipesAsync(async recipes =>
        {
            var renamed = lab.NewRecipe();
            renamed.Id = (await recipes.GetAllAsync()).Single(r => r.Recipe.Name == lab.RecipeName).Recipe.Id;
            renamed.Name = recipeNow;
            renamed.Entries = [renamed.Entries[0]];
            (await recipes.SaveAsync(renamed)).PublicId.ShouldBe(lab.RecipeId);

            // The name it had is free for another recipe, which is another recipe: it is not the one that is offered.
            (await recipes.SaveAsync(lab.NewRecipe())).PublicId.ShouldNotBe(lab.RecipeId);
        });
        using var ra = app.RaClient();

        // What a caller from before ids sent, a name in a field of its own, is not read.
        async Task<(HttpStatusCode Status, RecipeRunApiResult Result)> RunAsync(string? trustDomainId, string? recipeId)
        {
            var reply = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", new
            {
                trustDomainId, recipeId, trustDomainName = trustDomainNow, recipeName = recipeNow, clientRef = "client-1",
                authorizedExchangePurposes = Array.Empty<string>(), p12Password = Password,
                requestedSans = new[] { new { type = "uri", value = Name } },
            });
            return (reply.StatusCode, (await reply.Content.ReadFromJsonAsync<RecipeRunApiResult>())!);
        }

        var ran = await RunAsync(lab.TrustDomainPublicId, lab.RecipeId);
        ran.Status.ShouldBe(HttpStatusCode.OK, ran.Result.Error);
        var made = ran.Result.Entries.ShouldHaveSingleItem();
        made.Certificate.Success.ShouldBeTrue(made.Certificate.Error);
        made.ProfileName.ShouldBe(profileNow);

        foreach (var notAnId in new[] { null, "", recipeNow, lab.RecipeName, "rcp_00000000000000000000000000000000" })
        {
            var refused = await RunAsync(lab.TrustDomainPublicId, notAnId);
            refused.Status.ShouldBe(HttpStatusCode.Forbidden, notAnId);
            refused.Result.Error.ShouldBe(string.IsNullOrWhiteSpace(notAnId) ? RecipeRunService.NoRecipeId : RecipeRunService.NotOffered(notAnId, trustDomainNow));
        }
        foreach (var notAnId in new[] { null, "", trustDomainNow, lab.TrustDomainName, "td_00000000000000000000000000000000" })
        {
            var refused = await RunAsync(notAnId, lab.RecipeId);
            refused.Status.ShouldBe(HttpStatusCode.BadRequest, notAnId);
            refused.Result.Error.ShouldBe($"Unknown or disabled trust domain '{notAnId}'.");
        }
        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId)).ShouldBe(1));
    }

    [Fact]
    public async Task ARecipeWithAKeyItsProfileNoLongerAllows_IsRefusedForAnApp_AndLeavesNoCertificateBehind()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.OfferAsync();
        await lab.WithDbAsync(async db =>
        {
            // The recipe has an RSA-2048 certificate; its first one is ECDSA-P256, which stays allowed.
            (await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client)).AllowedKeys = "ECDSA-P384";
            await db.SaveChangesAsync();
        });

        using var ra = app.RaClient();
        var answer = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", new RecipeRunApiRequest
        {
            TrustDomainId = lab.TrustDomainPublicId, RecipeId = lab.RecipeId, ClientRef ="client-1", AuthorizedExchangePurposes = [], P12Password = Password,
            RequestedSans = [new ApiSanEntry { Type = "Uri", Value = "https://app.example.test/client" }],
        });

        answer.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await answer.Content.ReadFromJsonAsync<RecipeRunApiResult>())!.Error!
            .ShouldContain($"Certificate Profile '{lab.Client}' does not allow a RSA-2048 key.");
        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId && !c.IsRevoked)).ShouldBe(0));
    }

    [Fact]
    public async Task ARun_SaysWhichClientAndWhichPurposes_AndANameItMayNotHave_MakesNoCertificateAtAll()
    {
        const string purposeName = "https://app.example.test/client/T-TRTMNT";
        var lab = await Lab.CreateAsync(app);
        await lab.OfferAsync();
        var entryIds = await lab.EntryIdsAsync();
        using var ra = app.RaClient();
        System.Text.Json.Nodes.JsonObject Run(string name = purposeName, string? onlyEntry = null, params string[] codes) => new()
        {
            ["trustDomainId"] = lab.TrustDomainPublicId, ["recipeId"] = lab.RecipeId, ["clientRef"] = "client-1", ["p12Password"] = Password,
            ["authorizedExchangePurposes"] = new System.Text.Json.Nodes.JsonArray([.. codes.Select(c => System.Text.Json.Nodes.JsonValue.Create(c))]),
            ["requestedSans"] = new System.Text.Json.Nodes.JsonArray(new System.Text.Json.Nodes.JsonObject { ["type"] = "uri", ["value"] = name }),
            ["onlyEntryId"] = onlyEntry is null ? null : entryIds[onlyEntry],
        };
        async Task<(HttpStatusCode Status, RecipeRunApiResult Result)> AskAsync(System.Text.Json.Nodes.JsonObject run)
        {
            var reply = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", run);
            return (reply.StatusCode, (await reply.Content.ReadFromJsonAsync<RecipeRunApiResult>())!);
        }
        async Task ShouldBeAsync(System.Text.Json.Nodes.JsonObject run, HttpStatusCode status, string error)
        {
            var (answered, result) = await AskAsync(run);
            (answered, result.Error, result.Entries.Count).ShouldBe((status, error, 0));
            result.NamesRefused.ShouldBe(status == HttpStatusCode.Forbidden);
        }

        // Not said: a bad request.
        const string noClient = "The run does not say which API client it is for (clientRef).";
        foreach (var client in new[] { null, "", "  " })
            await ShouldBeAsync(Run(Name).With("clientRef", client), HttpStatusCode.BadRequest, noClient);
        await ShouldBeAsync(Run(Name).Without("clientRef"), HttpStatusCode.BadRequest, noClient);
        const string noPurposes = "The run does not say which exchange purposes the client is authorized for (authorizedExchangePurposes; an empty list for none).";
        await ShouldBeAsync(Run(Name).With("authorizedExchangePurposes", null), HttpStatusCode.BadRequest, noPurposes);
        await ShouldBeAsync(Run(Name).Without("authorizedExchangePurposes"), HttpStatusCode.BadRequest, noPurposes);

        // Said, and not allowed: refused, for the whole set and for one certificate of it.
        foreach (var label in new[] { null, "good" })
            await ShouldBeAsync(Run(onlyEntry: label, codes: "T-TRTMNT"), HttpStatusCode.Forbidden,
                $"Trust Domain '{lab.TrustDomainName}' does not use exchange purposes, so a name may not carry one: T-TRTMNT.");
        await lab.WithDbAsync(async db =>
        {
            (await db.TrustDomains.SingleAsync(t => t.Id == lab.TrustDomainId)).UsesExchangePurposes = true;
            await db.SaveChangesAsync();
        });
        foreach (var label in new[] { null, "good" })
        {
            await ShouldBeAsync(Run(onlyEntry: label), HttpStatusCode.Forbidden, "The subscriber is not authorized for exchange purpose(s): T-TRTMNT");
            await ShouldBeAsync(Run(onlyEntry: label, codes: "T-PYMNT"), HttpStatusCode.Forbidden, "The subscriber is not authorized for exchange purpose(s): T-TRTMNT");
        }
        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId)).ShouldBe(0));

        // Authorized: every certificate, and one of them on its own.
        foreach (var (label, count) in new[] { (null, 5), ("good", 1) })
        {
            var (status, made) = await AskAsync(Run(onlyEntry: label, codes: "T-TRTMNT"));
            status.ShouldBe(HttpStatusCode.OK, made.Error);
            made.Entries.Count.ShouldBe(count);
            made.Entries.ShouldAllBe(e => e.Certificate.Success);
            made.Entries.Single(e => e.Label == "good").SubjectAltNames.ShouldHaveSingleItem().Value.ShouldBe(purposeName);
        }
    }

    [Fact]
    public async Task TheCatalog_GivesEachEntryItsId_AndARunMakesOnlyTheOnesNamed()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.OfferAsync();
        var ids = await lab.EntryIdsAsync();
        using var ra = app.RaClient();
        var listed = (await ra.GetFromJsonAsync<CatalogResponse>("/api/ra/catalog"))!.Recipes.Single(r => r.Name == lab.RecipeName);
        listed.Entries.ToDictionary(e => e.Label, e => e.Id).ShouldBe(ids.ToDictionary(e => e.Key, e => (string?)e.Value), ignoreOrder: true);

        async Task<(HttpStatusCode Status, RecipeRunApiResult Result)> AskAsync(Action<RecipeRunApiRequest> change)
        {
            var run = new RecipeRunApiRequest
            {
                TrustDomainId = lab.TrustDomainPublicId, RecipeId = lab.RecipeId, ClientRef = "client-1", AuthorizedExchangePurposes = [],
                P12Password = Password, RequestedSans = [new() { Type = "uri", Value = Name }],
            };
            change(run);
            var reply = await ra.PostAsJsonAsync("/api/ra/run-recipe-for-client", run);
            return (reply.StatusCode, (await reply.Content.ReadFromJsonAsync<RecipeRunApiResult>())!);
        }

        // Refused with nothing made: one of the ids is not the recipe's, and a label from a portal that knows no ids.
        var (status, refused) = await AskAsync(r => r.EntryIds = [ids["good"], "rce_gone"]);
        (status, refused.Error).ShouldBe((HttpStatusCode.BadRequest, $"Recipe '{lab.RecipeName}' has no certificate with id 'rce_gone'."));
        (status, refused) = await AskAsync(r => r.OnlyLabel = "good");
        (status, refused.Error).ShouldBe((HttpStatusCode.BadRequest, RecipeRunService.ByLabelRefused));
        await lab.WithDbAsync(async db =>
            (await db.IssuedCertificates.CountAsync(c => c.IssuingCaCertificate.TrustDomainId == lab.TrustDomainId)).ShouldBe(0));

        (status, var made) = await AskAsync(r => r.EntryIds = [ids["other-name"], ids["good"]]);
        status.ShouldBe(HttpStatusCode.OK, made.Error);
        made.Entries.Select(e => (e.EntryId, e.SubjectAltNames.Single().Value))
            .ShouldBe([(ids["good"], Name), (ids["other-name"], $"{Name}/other-name")]);
    }

    [Fact]
    public async Task AnEntrysId_StaysThroughEdits_AndASaveThatFailsLosesNothing()
    {
        var lab = await Lab.CreateAsync(app, withCa: false);
        var other = await Lab.CreateAsync(app, withCa: false);
        var (ids, othersIds) = (await lab.EntryIdsAsync(), await other.EntryIdsAsync());

        // Two entries trade labels, one claims an id twice and one claims another recipe's: none of it meets the
        // database's own rule that an id is used once, and each entry keeps what is its own.
        await lab.WithRecipesAsync(async recipes =>
        {
            var recipe = (await recipes.GetAllAsync()).Single(r => r.Recipe.Name == lab.RecipeName).Recipe;
            var e = recipe.Entries;
            (e[0].Label, e[1].Label) = (e[1].Label, e[0].Label);
            e[2].PublicId = e[0].PublicId;
            e[3].PublicId = othersIds["good"];
            await recipes.SaveAsync(recipe);
        });
        var now = await lab.EntryIdsAsync();
        (now["expired"], now["good"], now["untrusted"]).ShouldBe((ids["good"], ids["expired"], ids["untrusted"]));
        now.Values.ShouldBeUnique();
        now.Values.ShouldNotContain(othersIds["good"]);
        (await other.EntryIdsAsync()).ShouldBe(othersIds, ignoreOrder: true);

        // PostgreSQL takes no zero character in text, so this save fails when the new rows are written.
        await lab.WithRecipesAsync(async recipes =>
        {
            var recipe = (await recipes.GetAllAsync()).Single(r => r.Recipe.Name == lab.RecipeName).Recipe;
            recipe.Entries[0].Description = "a\0b";
            await Should.ThrowAsync<DbUpdateException>(() => recipes.SaveAsync(recipe));
        });
        (await lab.EntryIdsAsync()).ShouldBe(now, ignoreOrder: true);
    }

    [Fact]
    public async Task TheDatabase_KeepsARecipesRowsInStep_WithItsProfilesAndTrustDomains()
    {
        var lab = await Lab.CreateAsync(app);
        await lab.OfferAsync();

        // A second recipe of the same name is refused by the service, and by the database itself.
        await lab.WithRecipesAsync(async recipes =>
            (await Should.ThrowAsync<RecipeException>(() => recipes.SaveAsync(lab.NewRecipe())))
                .Message.ShouldBe($"There is already a recipe named '{lab.RecipeName}'."));
        await lab.WithDbAsync(async db =>
        {
            db.CertificateRecipes.Add(new CertificateRecipe { Name = lab.RecipeName });
            await Should.ThrowAsync<DbUpdateException>(() => db.SaveChangesAsync());
        });

        // A profile a recipe uses stays: the service says which recipe, and the database refuses on its own too.
        await lab.WithDbAsync(async db =>
        {
            var profile = await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client);
            db.CertificateProfiles.Remove(profile);
            await Should.ThrowAsync<DbUpdateException>(() => db.SaveChangesAsync());
        });

        // Changing a recipe replaces its certificates, labels reused included.
        await lab.WithRecipesAsync(async recipes =>
        {
            var held = (await recipes.GetAllAsync()).Single(r => r.Recipe.Name == lab.RecipeName);
            held.OfferedIn.ShouldBe([lab.TrustDomainName]);
            var changed = lab.NewRecipe();
            changed.Id = held.Recipe.Id;
            changed.Entries = [changed.Entries[2], changed.Entries[0]];
            await recipes.SaveAsync(changed);
            (await recipes.GetAllAsync()).Single(r => r.Recipe.Id == held.Recipe.Id).Recipe.Entries.Select(e => e.Label)
                .ShouldBe(["revoked", "good"]);
        });

        // Deleting the trust domain takes its offer along and leaves the recipe; deleting the recipe takes its certificates.
        var other = await Lab.CreateAsync(app, withCa: false);
        await other.OfferAsync();
        await other.WithDbAsync(async db =>
        {
            db.TrustDomains.Remove(await db.TrustDomains.SingleAsync(t => t.Id == other.TrustDomainId));
            await db.SaveChangesAsync();
            (await db.TrustDomainCertificateRecipes.AnyAsync(o => o.TrustDomainId == other.TrustDomainId)).ShouldBeFalse();
            (await db.CertificateRecipes.AnyAsync(r => r.Name == other.RecipeName)).ShouldBeTrue();
        });
        await lab.WithRecipesAsync(async recipes =>
        {
            var held = (await recipes.GetAllAsync()).Single(r => r.Recipe.Name == lab.RecipeName).Recipe;
            await recipes.DeleteAsync(held.Id);
        });
        await lab.WithDbAsync(async db =>
        {
            (await db.CertificateRecipeEntries.AnyAsync(e => e.CertificateRecipe.Name == lab.RecipeName)).ShouldBeFalse();
            (await db.TrustDomainCertificateRecipes.AnyAsync(o => o.TrustDomainId == lab.TrustDomainId)).ShouldBeFalse();
            // With the recipe gone, its profile can go.
            db.CertificateProfiles.Remove(await db.CertificateProfiles.SingleAsync(p => p.Name == lab.Client));
            await db.SaveChangesAsync();
        });
    }

    /// <summary>A trust domain that makes keys for API clients, a client profile, a recipe over it, and a root CA when asked for.</summary>
    private sealed class Lab
    {
        private SigyllApp _app = null!;
        private int _clientProfileId;

        public string Tag { get; } = Guid.NewGuid().ToString("N")[..8];
        public string TrustDomainName => $"Recipes {Tag}";
        public string RecipeName => $"Set {Tag}";
        public string Client => $"Recipe client {Tag}";
        public int TrustDomainId { get; private set; }
        public string TrustDomainPublicId { get; private set; } = "";
        public string RecipeId { get; private set; } = "";

        public static async Task<Lab> CreateAsync(SigyllApp app, bool withCa = true)
        {
            var lab = new Lab { _app = app };
            await lab.WithServicesAsync(async (dbFactory, operatorContext) =>
            {
                await using (var db = await dbFactory.CreateDbContextAsync())
                {
                    var root = Profile($"Recipe root {lab.Tag}", CertificateType.RootCa);
                    var client = Profile(lab.Client, CertificateType.EndEntityClient);
                    client.SubjectAltNameTypes = "URI";
                    client.AllowedKeys = "RSA-2048;ECDSA-P384";
                    db.CertificateProfiles.AddRange(root, client);
                    var trustDomain = new TrustDomain { Name = lab.TrustDomainName, ApiSoftwareP12 = true };
                    db.TrustDomains.Add(trustDomain);
                    await db.SaveChangesAsync();
                    (lab.TrustDomainId, lab.TrustDomainPublicId) = (trustDomain.Id, trustDomain.PublicId);
                    lab._clientProfileId = client.Id;

                    if (withCa)
                    {
                        var issued = await new CertificateIssuanceService(dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance)
                            .IssueCertificateAsync(new CertificateIssuanceRequest
                            {
                                ProfileId = root.Id, TrustDomainId = lab.TrustDomainId, SubjectDn = $"CN=Recipe root {lab.Tag}",
                                PfxPassword = Password,
                            });
                        issued.Success.ShouldBeTrue(issued.Error);
                    }
                }
                lab.RecipeId = (await new CertificateRecipeService(dbFactory, operatorContext).SaveAsync(lab.NewRecipe())).PublicId;
            });
            return lab;
        }

        public CertificateRecipe NewRecipe() => new()
        {
            Name = RecipeName,
            Description = "For a test.",
            Entries =
            [
                new CertificateRecipeEntry { Label = "good", CertificateProfileId = _clientProfileId, KeyAlgorithm = "ECDSA-P256" },
                new CertificateRecipeEntry { Label = "expired", CertificateProfileId = _clientProfileId, KeyAlgorithm = "RSA-2048", ValidityDays = 30, Fault = "expired" },
                new CertificateRecipeEntry { Label = "revoked", CertificateProfileId = _clientProfileId, KeyAlgorithm = "ECDSA-P256", Fault = "revoked" },
                new CertificateRecipeEntry { Label = "other-name", CertificateProfileId = _clientProfileId, KeyAlgorithm = "ECDSA-P384", Fault = "wrongName" },
                new CertificateRecipeEntry { Label = "untrusted", CertificateProfileId = _clientProfileId, KeyAlgorithm = "ECDSA-P256", Fault = "untrusted" },
            ],
        };

        /// <summary>The id of each entry the recipe has now, by its label.</summary>
        public async Task<Dictionary<string, string>> EntryIdsAsync()
        {
            Dictionary<string, string> ids = [];
            await WithDbAsync(async db => ids = await db.CertificateRecipeEntries.Where(e => e.CertificateRecipe.Name == RecipeName)
                .ToDictionaryAsync(e => e.Label, e => e.PublicId));
            return ids;
        }

        /// <summary>Offers the recipe in the trust domain, as an administrator does in its settings.</summary>
        public Task OfferAsync() => WithRecipesAsync(async recipes =>
        {
            var id = (await recipes.GetAllAsync()).Single(r => r.Recipe.Name == RecipeName).Recipe.Id;
            await recipes.SetOfferedAsync(TrustDomainId, [id]);
        });

        public Task WithRecipesAsync(Func<CertificateRecipeService, Task> work) =>
            WithServicesAsync((dbFactory, operatorContext) => work(new CertificateRecipeService(dbFactory, operatorContext)));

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
