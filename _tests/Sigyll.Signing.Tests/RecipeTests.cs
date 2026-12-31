#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Recipes;
using Sigyll.Common.Services.Signing;
using Sigyll.Contracts;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Recipes: a named set of test certificates, keys included, made in one go for an API client of the portal, some
/// with a deliberate fault. Run only where the trust domain offers the recipe and makes keys for API clients.
/// </summary>
public class RecipeTests
{
    private const string Password = "client-chosen-p12-password";
    private const string TrustDomainName = "Test TD";
    private const string TrustDomainId = "td_test";
    private readonly TestDbContextFactory _dbFactory = new();

    private CertificateRecipeService Recipes(IOperatorContext? operatorContext = null) =>
        new(_dbFactory, operatorContext ?? TestOperators.Full);

    private RecipeRunService Runner(IOperatorContext? operatorContext = null)
    {
        operatorContext ??= TestOperators.With(Permission.IssueFromRa, Permission.RevokeFromRa);
        return new RecipeRunService(_dbFactory, operatorContext,
            new ClientIssuanceService(_dbFactory, operatorContext,
                new CertificateIssuanceService(_dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance)),
            new CertificateManagementService(_dbFactory, operatorContext,
                NullLogger<CertificateManagementService>.Instance,
                new ChainValidationService(_dbFactory, operatorContext, new NoHttpClientFactory(), NullLogger<ChainValidationService>.Instance),
                new CrlGenerationService(_dbFactory, operatorContext, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider())));
    }

    /// <summary>A run of the recipe <see cref="SaveAsync"/> made, or of the one with <paramref name="recipeId"/>.</summary>
    private RecipeRunApiRequest Run(string? recipeId = null) => new()
    {
        TrustDomainId = TrustDomainId,
        RecipeId = recipeId ?? _recipeId,
        ClientId = "client-1", ClientRef = "client-1",
        RequesterRef = "someone@example.test",
        AuthorizedExchangePurposes = [], P12Password = Password,
        RequestedSans = [new ApiSanEntry { Type = "uri", Value = "https://fhir.example.test/client/1" }],
    };

    [Fact]
    public async Task ARecipe_MakesEveryCertificateItLists_EachWithItsOwnKey_AsAP12()
    {
        await SeedAsync(softwareP12: true);
        await OfferAsync(await SaveAsync(Entry("rsa", "RSA-2048"), Entry("ec", "ECDSA-P384")));

        var result = await Runner().RunAsync(Run());

        result.Success.ShouldBeTrue(result.Error);
        result.Entries.Select(e => e.Label).ShouldBe(["rsa", "ec"]);
        result.Entries.ShouldAllBe(e => e.Certificate.Success && e.Fault == null && e.RevokedAt == null && e.Warning == null);
        result.Entries.Select(e => e.Certificate.KeyAlgorithm).ShouldBe(["RSA-2048", "ECDSA-P384"]);
        // The portal records what the profile was called, and its manifest says it.
        result.Entries.ShouldAllBe(e => e.ProfileName == "Client");
        foreach (var entry in result.Entries)
        {
            using var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(entry.Certificate.Pkcs12Base64!), Password);
            loaded.HasPrivateKey.ShouldBeTrue();
            loaded.SerialNumber.ShouldBe(entry.Certificate.SerialNumber);
            loaded.NotAfter.ToUniversalTime().ShouldBeGreaterThan(DateTime.UtcNow.AddDays(300));
        }

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(2);
        // The CA keeps no key and no P12 of what it made.
        db.IssuedCertificates.ShouldAllBe(c => c.EncryptedPfxBytes == null && c.PfxPassword == null);
        var run = db.AuditEvents.Single(e => e.Action == AuditActions.RecipeRun);
        run.Succeeded.ShouldBeTrue();
        run.Detail!.ShouldContain("client-1");
        run.Detail.ShouldContain("Made 2 of 2: rsa, ec.");
    }

    /// <summary>An entry with a P-521 key is made like any other, and so is one signed by a CA made just for it.</summary>
    [Fact]
    public async Task ARecipe_MakesP521Keys_FromTheTrustDomainsCaAndFromAThrowawayOne()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("good", "ecdsa-p521"), Entry("untrusted", "ECDSA-P521", fault: "untrusted"));
        await OfferAsync(recipe);

        var result = await Runner().RunAsync(Run());

        result.Success.ShouldBeTrue(result.Error);
        result.Entries.Select(e => e.Label).ShouldBe(["good", "untrusted"]);
        foreach (var entry in result.Entries)
        {
            entry.Certificate.Success.ShouldBeTrue(entry.Certificate.Error);
            entry.Certificate.KeyAlgorithm.ShouldBe("ECDSA-P521");
            using var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(entry.Certificate.Pkcs12Base64!), Password);
            using var key = loaded.GetECDsaPrivateKey();
            key.ShouldNotBeNull().KeySize.ShouldBe(521);
        }

        // Saved under the key's own name, whatever case it was given in.
        await using var db = _dbFactory.CreateDbContext();
        db.CertificateRecipes.SelectMany(r => r.Entries).Select(e => e.KeyAlgorithm).ToList().ShouldBe(["ECDSA-P521", "ECDSA-P521"]);
    }

    [Fact]
    public async Task ARecipe_CannotAskForAP521Key_ItsProfileDoesNotAllow()
    {
        await SeedAsync(softwareP12: true);
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.CertificateProfiles.Single(p => p.Id == _clientProfileId).AllowedKeys = "ECDSA-P384";
            await db.SaveChangesAsync();
        }

        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(Entry("ec", "ECDSA-P521")))).Message.ShouldBe(
            "'ec' can't have a ECDSA-P521 key. Certificate Profile 'Client' does not allow a ECDSA-P521 key. It allows: RSA-2048, ECDSA-P384.");
    }

    [Fact]
    public async Task AnExpiredEntry_IsExpired_ARevokedOneIsOnTheCrl_AndAWrongNameIsNotTheNameAskedFor()
    {
        await SeedAsync(softwareP12: true);
        await OfferAsync(await SaveAsync(
            Entry("good", "ECDSA-P256"),
            Entry("expired", "ECDSA-P256", fault: "expired", validityDays: 30),
            Entry("revoked", "ECDSA-P256", fault: "revoked"),
            Entry("wrong-name", "ECDSA-P256", fault: "wrongName")));

        var result = await Runner().RunAsync(Run());

        result.Success.ShouldBeTrue(result.Error);
        result.Entries.ShouldAllBe(e => e.Certificate.Success);
        var byLabel = result.Entries.ToDictionary(e => e.Label);

        var expired = byLabel["expired"].Certificate;
        expired.NotAfter!.Value.ShouldBeLessThan(DateTime.UtcNow.AddHours(-23));
        (expired.NotAfter.Value - expired.NotBefore!.Value).TotalDays.ShouldBe(30, 0.01);
        using (var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(expired.Pkcs12Base64!), Password))
            loaded.NotAfter.ToUniversalTime().ShouldBeLessThan(DateTime.UtcNow.AddHours(-23));

        byLabel["revoked"].RevokedAt.ShouldNotBeNull();
        byLabel["revoked"].RevocationReason.ShouldBe((int)X509RevocationReason.CessationOfOperation);
        byLabel["revoked"].Warning.ShouldBeNull();

        // A certificate that is wrong on purpose is named for its entry; a good one as the client asked.
        byLabel["wrong-name"].SubjectAltNames.Single().Value.ShouldBe("https://fhir.example.test/client/1/wrong-name");
        using (var misnamed = X509Certificate2.CreateFromPem(byLabel["wrong-name"].Certificate.CertificatePem!))
        {
            misnamed.Subject.ShouldContain("wrong-name");
            misnamed.NotAfter.ToUniversalTime().ShouldBeGreaterThan(DateTime.UtcNow.AddDays(300));
        }
        byLabel["expired"].SubjectAltNames.Single().Value.ShouldBe("https://fhir.example.test/client/1/expired");
        byLabel["revoked"].SubjectAltNames.Single().Value.ShouldBe("https://fhir.example.test/client/1/revoked");
        byLabel["good"].SubjectAltNames.Single().Value.ShouldBe("https://fhir.example.test/client/1");
        // An exchange purpose stays where it is read from: the label goes before a query, a fragment, or a last
        // path segment that is a code.
        RecipeEntryNames.Faulted("uri", "https://fhir.example.test/r4#T-TRTMNT", "expired").ShouldBe("https://fhir.example.test/r4/expired#T-TRTMNT");
        RecipeEntryNames.Faulted("uri", "https://fhir.example.test/r4/?xp=T-TRTMNT#frag", "expired").ShouldBe("https://fhir.example.test/r4/expired?xp=T-TRTMNT#frag");
        RecipeEntryNames.Faulted("uri", "https://fhir.example.test/r4/T-TRTMNT", "expired").ShouldBe("https://fhir.example.test/r4/expired/T-TRTMNT");
        RecipeEntryNames.Faulted("uri", "urn:oid:1.2.3#T-TRTMNT", "expired").ShouldBe("urn:oid:1.2.3/expired#T-TRTMNT");
        RecipeEntryNames.Faulted("uri", "https://T-HOST", "expired").ShouldBe("https://T-HOST/expired");
        foreach (var name in new[] { "https://fhir.example.test/r4#T-TRTMNT", "https://fhir.example.test/r4/T-TRTMNT", "https://fhir.example.test/r4?xp=T-TRTMNT" })
            ExchangePurposeSan.Extract(RecipeEntryNames.Faulted("uri", name, "expired"), "xp").ShouldBe("T-TRTMNT");
        RecipeEntryNames.Faulted("dns", "*.example.test", "expired").ShouldBe("expired.example.test");
        RecipeEntryNames.Faulted("email", "a@example.test", "expired").ShouldBe("a+expired@example.test");
        RecipeEntryNames.Faulted("npi", "1234567893", "expired").ShouldBe("1234567893");

        await using var db = _dbFactory.CreateDbContext();
        var revokedSerial = byLabel["revoked"].Certificate.SerialNumber!;
        db.IssuedCertificates.Single(c => c.SerialNumber == revokedSerial).IsRevoked.ShouldBeTrue();
        db.IssuedCertificates.Count(c => c.IsRevoked).ShouldBe(1);
        // The CRL made by the revocation lists it.
        var crl = db.Crls.OrderByDescending(c => c.CrlNumber).First();
        var listed = new List<string>();
        var builder = CertificateRevocationListBuilder.Load(crl.RawBytes, out _);
        foreach (var serial in new[] { revokedSerial, byLabel["good"].Certificate.SerialNumber! })
            if (!builder.RemoveEntry(Convert.FromHexString(serial))) continue; else listed.Add(serial);
        listed.ShouldBe([revokedSerial]);
    }

    [Fact]
    public async Task NoTrustDomainOffersARecipe_UntilAnAdminSaysSo()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("rsa", "RSA-2048"));

        (await Recipes().GetOfferedAsync(await TrustDomainIdAsync())).ShouldAllBe(r => !r.Offered);
        var refused = await Runner().RunAsync(Run());
        refused.Success.ShouldBeFalse();
        refused.Refused.ShouldBeTrue();
        refused.Error.ShouldBe(RecipeRunService.NotOffered("Client set", TrustDomainName));
        (await Runner().RunAsync(Run("rcp_no-such-recipe"))).Refused.ShouldBeTrue();

        await Should.ThrowAsync<OperatorAccessDeniedException>(
            () => Recipes(TestOperators.With(Permission.View, Permission.Operate)).SetOfferedAsync(1, [recipe.Id]));
        await OfferAsync(recipe);
        (await Runner().RunAsync(Run())).Success.ShouldBeTrue();

        await Recipes().SetOfferedAsync(await TrustDomainIdAsync(), []);
        (await Runner().RunAsync(Run())).Refused.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(1);
        var changes = db.AuditEvents.Where(e => e.Action == AuditActions.TrustDomainRecipesChanged).OrderBy(e => e.Id).ToList();
        changes.Count.ShouldBe(2);
        changes[0].Detail!.ShouldContain("Now offered: Client set.");
        changes[1].Detail!.ShouldContain("No longer offered: Client set.");
    }

    [Fact]
    public async Task ATrustDomainThatMakesNoKeysForApiClients_RunsNoRecipe()
    {
        await SeedAsync(softwareP12: false);
        await OfferAsync(await SaveAsync(Entry("expired", "RSA-2048", fault: "expired")));

        var refused = await Runner().RunAsync(Run());

        refused.Success.ShouldBeFalse();
        refused.Refused.ShouldBeTrue();
        refused.Error!.ShouldContain("does not make keys for API clients");
        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
    }

    [Fact]
    public void ARequestForOneCertificate_HasNoWayToAskForDatesOrAFault()
    {
        // A certificate that is wrong on purpose comes from a recipe and from nowhere else.
        typeof(ClientIssuanceApiRequest).GetProperties().Select(p => p.Name)
            .ShouldNotContain(n => n.Contains("NotBefore") || n.Contains("NotAfter") || n.Contains("Fault") || n.Contains("Window"));
    }

    [Fact]
    public async Task WhatCanBeChecked_IsCheckedBeforeAnythingIsIssued()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("first", "RSA-2048"), Entry("second", "ECDSA-P256"));
        await OfferAsync(recipe);

        var noPassword = Run();
        noPassword.P12Password = "";
        (await Runner().RunAsync(noPassword)).Error!.ShouldContain("P12 password is required");

        var noNames = Run();
        noNames.RequestedSans = [];
        (await Runner().RunAsync(noNames)).Error!.ShouldContain("At least one");

        // The profile wants a URI; a DNS name alone gives its certificates nothing.
        var wrongKind = Run();
        wrongKind.RequestedSans = [new ApiSanEntry { Type = "dns", Value = "fhir.example.test" }];
        (await Runner().RunAsync(wrongKind)).Error!.ShouldContain("needs a Subject Alternative Name of type URI");

        // The trust domain stops offering the profile the recipe's certificates come from.
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = await db.TrustDomains.SingleAsync();
            var kept = await db.CertificateProfiles.Where(p => p.Name != "Client").Select(p => p.Id).ToListAsync();
            await TrustDomainProfiles.SetAsync(db, trustDomain.Id, kept);
            await db.SaveChangesAsync();
        }
        var notOffered = await Runner().RunAsync(Run());
        notOffered.Success.ShouldBeFalse();
        notOffered.Error!.ShouldContain(TrustDomainProfiles.NotOffered("Client", TrustDomainName));

        await Should.ThrowAsync<OperatorAccessDeniedException>(() => Runner(TestOperators.With(Permission.View)).RunAsync(Run()));

        await using var after = _dbFactory.CreateDbContext();
        after.IssuedCertificates.ShouldBeEmpty();
        after.AuditEvents.Where(e => e.Action == AuditActions.RecipeRun).ShouldBeEmpty();
    }

    [Fact]
    public async Task EachCertificate_GetsTheNamesOfTheKindsItsProfileAsksFor()
    {
        await SeedAsync(softwareP12: true);
        int serverProfileId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var server = new CertificateProfile
            {
                Name = "Server", CertificateType = CertificateType.EndEntityServer, KeyAlgorithm = "RSA", KeySize = 2048, AllowedKeys = TestKeys.AnySigning,
                ValidityDays = 90, KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature, ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.1",
                HashAlgorithm = "SHA256", SubjectAltNameTypes = "DNS",
            };
            db.CertificateProfiles.Add(server);
            await db.SaveChangesAsync();
            serverProfileId = server.Id;
        }
        var serverEntry = Entry("server", "ECDSA-P256");
        serverEntry.CertificateProfileId = serverProfileId;
        await OfferAsync(await SaveAsync(Entry("client", "ECDSA-P256"), serverEntry));

        var request = Run();
        request.RequestedSans.Add(new ApiSanEntry { Type = "dns", Value = "fhir.example.test" });
        var result = await Runner().RunAsync(request);

        result.Success.ShouldBeTrue(result.Error);
        result.Entries.ShouldAllBe(e => e.Certificate.Success);
        result.Entries[0].SubjectAltNames.Select(s => s.Type).ShouldBe(["uri"]);
        result.Entries[1].SubjectAltNames.Select(s => $"{s.Type}:{s.Value}").ShouldBe(["dns:fhir.example.test"]);
        // Valid for the profile's own 90 days where the entry names none.
        (result.Entries[1].Certificate.NotAfter!.Value - result.Entries[1].Certificate.NotBefore!.Value).TotalDays.ShouldBe(90, 0.01);
    }

    [Fact]
    public async Task ACertificateThatFails_DoesNotHideTheOnesThatWereMade()
    {
        await SeedAsync(softwareP12: true);
        await OfferAsync(await SaveAsync(Entry("first", "ECDSA-P256"), Entry("second", "ECDSA-P256", validityDays: 200), Entry("third", "ECDSA-P256")));
        // After the recipe was saved the profile's validity was cut, so the second entry now asks for too long.
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Name == "Client")).ValidityDays = 100;
            await db.SaveChangesAsync();
        }

        var result = await Runner().RunAsync(Run());

        result.Success.ShouldBeTrue(result.Error);
        result.Entries.Select(e => e.Certificate.Success).ShouldBe([true, false, true]);
        result.Entries[1].Certificate.Error!.ShouldContain("between 1 and 100");
        result.Entries[1].Certificate.Pkcs12Base64.ShouldBeNull();

        await using var after = _dbFactory.CreateDbContext();
        after.IssuedCertificates.Count().ShouldBe(2);
        var run = after.AuditEvents.Single(e => e.Action == AuditActions.RecipeRun);
        run.Succeeded.ShouldBeFalse();
        run.Detail!.ShouldContain("Made 2 of 3: first, third.");
        run.Detail.ShouldContain("Failed: second");
    }

    [Fact]
    public async Task ARecipe_IsSavedOnlyWhenEveryCertificateCanBeMade()
    {
        await SeedAsync(softwareP12: true);
        int caProfileId;
        await using (var db = _dbFactory.CreateDbContext())
            caProfileId = (await db.CertificateProfiles.SingleAsync(p => p.Name == "Intermediate")).Id;

        (await Should.ThrowAsync<RecipeException>(() => SaveAsync())).Message.ShouldContain("at least one certificate");
        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(Entry("Has Spaces", "RSA-2048")))).Message.ShouldContain("lowercase letters");
        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(Entry("same", "RSA-2048"), Entry("same", "RSA-2048")))).Message.ShouldContain("used once");
        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(Entry("key", "RSA-1024")))).Message.ShouldContain("needs a key");
        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(Entry("long", "RSA-2048", validityDays: 366)))).Message.ShouldContain("1 to 365 days");
        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(Entry("fault", "RSA-2048", fault: "selfSigned")))).Message.ShouldContain("unknown fault");
        var ca = Entry("ca", "RSA-2048");
        ca.CertificateProfileId = caProfileId;
        (await Should.ThrowAsync<RecipeException>(() => SaveAsync(ca))).Message.ShouldContain("end-entity");
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => Recipes(TestOperators.With(Permission.View, Permission.Operate))
            .SaveAsync(new CertificateRecipe { Name = "Client set", Entries = [Entry("rsa", "RSA-2048")] }));

        await using var none = _dbFactory.CreateDbContext();
        none.CertificateRecipes.ShouldBeEmpty();
    }

    [Fact]
    public async Task ChangingARecipe_ReplacesItsCertificates_AndEveryChangeIsInTheAuditTrail()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("rsa", "RSA-2048"), Entry("ec", "ECDSA-P256"));
        (await Should.ThrowAsync<RecipeException>(() => Recipes().SaveAsync(
            new CertificateRecipe { Name = "Client set", Entries = [Entry("rsa", "RSA-2048")] }))).Message.ShouldContain("already a recipe");

        await Recipes().SaveAsync(new CertificateRecipe
        {
            Id = recipe.Id, Name = "Client set", Description = "For client tests",
            Entries = [Entry("ec", "ECDSA-P384", fault: "expired"), Entry("pq", "ML-DSA-65")],
        });

        var listed = (await Recipes().GetAllAsync()).Single();
        listed.Recipe.Description.ShouldBe("For client tests");
        listed.Recipe.Entries.Select(e => $"{e.Position}:{e.Label}:{e.KeyAlgorithm}:{e.Fault}").ShouldBe(["0:ec:ECDSA-P384:expired", "1:pq:ML-DSA-65:"]);
        listed.OfferedIn.ShouldBeEmpty();

        await OfferAsync(recipe);
        (await Recipes().GetAllAsync()).Single().OfferedIn.ShouldBe([TrustDomainName]);
        await Recipes().DeleteAsync(recipe.Id);

        await using var db = _dbFactory.CreateDbContext();
        db.CertificateRecipes.ShouldBeEmpty();
        db.AuditEvents.Where(e => e.EntityType == "CertificateRecipe").OrderBy(e => e.Id).Select(e => e.Action)
            .ShouldBe([AuditActions.RecipeCreated, AuditActions.RecipeChanged, AuditActions.RecipeDeleted]);
        db.AuditEvents.Single(e => e.Action == AuditActions.RecipeChanged).Detail!.ShouldContain("ec (Client, ECDSA-P384, expired)");
        db.AuditEvents.Single(e => e.Action == AuditActions.RecipeDeleted).Detail!.ShouldContain(TrustDomainName);
    }

    [Fact]
    public async Task AProfileARecipeUses_IsNotDeletedFromUnderIt()
    {
        await SeedAsync(softwareP12: true);
        await SaveAsync(Entry("rsa", "RSA-2048"));
        var profiles = new CertificateProfileService(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);
        int profileId;
        await using (var db = _dbFactory.CreateDbContext())
            profileId = (await db.CertificateProfiles.SingleAsync(p => p.Name == "Client")).Id;

        (await profiles.GetDeletionImpactAsync(profileId)).ShouldContain(i => i.Label.Contains("Client set"));
        (await Should.ThrowAsync<InvalidOperationException>(() => profiles.DeleteAsync(profileId))).Message.ShouldContain("Client set");

        await using var after = _dbFactory.CreateDbContext();
        after.CertificateProfiles.Count(p => p.Name == "Client").ShouldBe(1);
    }

    [Fact]
    public void EveryFault_HasANameAndWordsThatSayWhatItDoes()
    {
        RecipeFault.All.Select(f => f.Name).ShouldBeUnique();
        RecipeFault.All.ShouldAllBe(f => f.Title.Length > 0 && f.Description.EndsWith('.'));
        RecipeFault.Find("expired").ShouldBe(RecipeFault.Expired);
        RecipeFault.Find("Expired").ShouldBeNull();
        RecipeFault.Find(null).ShouldBeNull();
    }

    private int _clientProfileId;

    private CertificateRecipeEntry Entry(string label, string keyAlgorithm, string? fault = null, int? validityDays = null) => new()
    {
        Label = label, Description = $"The {label} certificate", CertificateProfileId = _clientProfileId,
        KeyAlgorithm = keyAlgorithm, Fault = fault, ValidityDays = validityDays,
    };

    [Fact]
    public async Task ARun_WithoutTheIdsOfItsTrustDomainAndRecipe_IsRefused_AndANameIsNotAnId()
    {
        await SeedAsync(softwareP12: true);
        await OfferAsync(await SaveAsync(Entry("rsa", "RSA-2048")));

        foreach (var notAnId in new[] { null, "", " ", "Client set" })
        {
            var noRecipe = Run();
            noRecipe.RecipeId = notAnId;
            var refused = await Runner().RunAsync(noRecipe);
            refused.Refused.ShouldBeTrue();
            refused.Error.ShouldBe(string.IsNullOrWhiteSpace(notAnId) ? RecipeRunService.NoRecipeId : RecipeRunService.NotOffered(notAnId, TrustDomainName));
        }
        foreach (var notAnId in new[] { null, "", " ", TrustDomainName })
        {
            var noTrustDomain = Run();
            noTrustDomain.TrustDomainId = notAnId;
            var refused = await Runner().RunAsync(noTrustDomain);
            refused.Success.ShouldBeFalse();
            refused.Error.ShouldBe($"Unknown or disabled trust domain '{notAnId}'.");
        }

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
    }

    [Fact]
    public async Task ARenamedRecipe_IsRunByItsId_AndAnotherMayTakeTheNameItHad()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("rsa", "RSA-2048"));
        await OfferAsync(recipe);

        await Recipes().SaveAsync(new CertificateRecipe { Id = recipe.Id, Name = "Client suite", Entries = [Entry("rsa", "RSA-2048")] });

        var listed = (await Recipes().GetAllAsync()).Single();
        (listed.Recipe.Name, listed.Recipe.PublicId).ShouldBe(("Client suite", recipe.PublicId));
        await using (var db = _dbFactory.CreateDbContext())
            db.AuditEvents.Where(e => e.Action == AuditActions.RecipeChanged).OrderBy(e => e.Id).Last().Detail
                .ShouldStartWith($"Renamed from 'Client set'; its id {recipe.PublicId} stays. ");

        // The name it has is taken; the one it had is free. Each recipe is run by its own id.
        (await Should.ThrowAsync<RecipeException>(() => Recipes().SaveAsync(
                new CertificateRecipe { Name = "Client suite", Entries = [Entry("ec", "ECDSA-P256")] })))
            .Message.ShouldBe("There is already a recipe named 'Client suite'.");
        var successor = await SaveAsync(Entry("ec", "ECDSA-P256"));
        successor.PublicId.ShouldNotBe(recipe.PublicId);
        await Recipes().SetOfferedAsync(await TrustDomainIdAsync(), [recipe.Id, successor.Id]);
        (await Runner().RunAsync(Run(recipe.PublicId))).Entries.Select(e => e.Label).ShouldBe(["rsa"]);
        (await Runner().RunAsync(Run(successor.PublicId))).Entries.Select(e => e.Label).ShouldBe(["ec"]);

        // An edit that keeps the name is not recorded as a rename.
        await Recipes().SaveAsync(new CertificateRecipe { Id = recipe.Id, Name = "Client suite", Entries = [Entry("rsa", "RSA-3072")] });
        await using (var db = _dbFactory.CreateDbContext())
            db.AuditEvents.Where(e => e.Action == AuditActions.RecipeChanged).OrderBy(e => e.Id).Last().Detail.ShouldStartWith("Makes 1 certificate(s)");
    }

    [Fact]
    public async Task ARecipe_CountsItsChanges_AndAnEntrysFingerprintMovesWithWhatItMakes()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("rsa", "RSA-2048"), Entry("ec", "ECDSA-P256"));
        await OfferAsync(recipe);
        recipe.Version.ShouldBe(1);

        var first = await Runner().RunAsync(Run());
        first.RecipeVersion.ShouldBe(1);
        var prints = first.Entries.ToDictionary(e => e.Label, e => e.Fingerprint!);
        prints["rsa"].Length.ShouldBe(16);
        prints["rsa"].ShouldNotBe(prints["ec"]);

        // Saved as it was, it is the version it was.
        (await Recipes().SaveAsync(new CertificateRecipe
            { Id = recipe.Id, Name = "Client set", Entries = [Edited(recipe.Entries[0]), Edited(recipe.Entries[1])] })).Version.ShouldBe(1);

        // One entry's key changed: the next version, and only that entry's fingerprint moved.
        (await Recipes().SaveAsync(new CertificateRecipe
            { Id = recipe.Id, Name = "Client set", Entries = [Edited(recipe.Entries[0]), Edited(recipe.Entries[1], e => e.KeyAlgorithm = "ECDSA-P384")] })).Version.ShouldBe(2);
        var second = await Runner().RunAsync(Run());
        second.RecipeVersion.ShouldBe(2);
        second.Entries.Single(e => e.Label == "rsa").Fingerprint.ShouldBe(prints["rsa"]);
        second.Entries.Single(e => e.Label == "ec").Fingerprint.ShouldNotBe(prints["ec"]);

        // What the profile is called changes no certificate; what it puts in one changes them all. The recipe was
        // not edited, so its version stays.
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Id == _clientProfileId)).Description = "Said differently.";
            await db.SaveChangesAsync();
        }
        (await Runner().RunAsync(Run())).Entries.Single(e => e.Label == "rsa").Fingerprint.ShouldBe(prints["rsa"]);
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Id == _clientProfileId)).HashAlgorithm = "SHA384";
            await db.SaveChangesAsync();
        }
        var third = await Runner().RunAsync(Run());
        third.RecipeVersion.ShouldBe(2);
        third.Entries.Single(e => e.Label == "rsa").Fingerprint.ShouldNotBe(prints["rsa"]);
    }

    [Fact]
    public async Task OneCertificateOfARecipe_IsMadeAlone_UnderTheNamesItIsGiven()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("good", "ECDSA-P256"), Entry("revoked", "ECDSA-P256", fault: "revoked"));
        await OfferAsync(recipe);
        var whole = await Runner().RunAsync(Run());
        var names = whole.Entries.Single(e => e.Label == "revoked").SubjectAltNames;

        // The names are those of the certificate being replaced: they are not named for the entry a second time.
        var one = Run();
        one.OnlyEntryId = recipe.Entries[1].PublicId;
        one.RequestedSans = names;
        var renewed = await Runner().RunAsync(one);
        renewed.Success.ShouldBeTrue(renewed.Error);
        var made = renewed.Entries.ShouldHaveSingleItem();
        (made.EntryId, made.Label).ShouldBe((recipe.Entries[1].PublicId, "revoked"));
        made.SubjectAltNames.Select(s => s.Value).ShouldBe(names.Select(s => s.Value));
        made.Certificate.Success.ShouldBeTrue(made.Certificate.Error);
        made.Certificate.SerialNumber.ShouldNotBe(whole.Entries.Single(e => e.Label == "revoked").Certificate.SerialNumber);
        made.RevokedAt.ShouldNotBeNull();

        var gone = Run();
        gone.OnlyEntryId = "rce_no-longer-here";
        var refused = await Runner().RunAsync(gone);
        refused.Success.ShouldBeFalse();
        refused.Refused.ShouldBeTrue();
        refused.Error.ShouldBe("Recipe 'Client set' no longer makes the certificate with id 'rce_no-longer-here'.");

        await using var db = _dbFactory.CreateDbContext();
        db.AuditEvents.Where(e => e.Action == AuditActions.RecipeRun).OrderBy(e => e.Id).Last().Detail.ShouldStartWith("'revoked' renewed in ");
    }

    [Fact]
    public async Task AnEntry_KeepsItsId_WhateverIsEditedAboutIt()
    {
        await SeedAsync(softwareP12: true);
        int otherProfileId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var other = new CertificateProfile
            {
                Name = "Other client", CertificateType = CertificateType.EndEntityClient, KeyAlgorithm = "RSA", KeySize = 2048,
                AllowedKeys = TestKeys.AnySigning, ValidityDays = 90, HashAlgorithm = "SHA256", SubjectAltNameTypes = "URI",
            };
            db.CertificateProfiles.Add(other);
            await db.SaveChangesAsync();
            otherProfileId = other.Id;
        }
        var recipe = await SaveAsync(Entry("first", "RSA-2048"), Entry("second", "ECDSA-P256"));
        var (first, second) = (recipe.Entries[0].PublicId, recipe.Entries[1].PublicId);
        first.ShouldMatch("^rce_[0-9a-f]{32}$");
        second.ShouldNotBe(first);

        // Each edit is a change to the recipe, so it is the next version; the ids stay where they are.
        var edits = new Action<List<CertificateRecipeEntry>>[]
        {
            entries => entries[0].Label = "renamed",
            entries => entries.Reverse(),
            entries => entries.Single(e => e.PublicId == first).CertificateProfileId = otherProfileId,
            entries => entries.Single(e => e.PublicId == first).KeyAlgorithm = "ECDSA-P384",
            entries => entries.Single(e => e.PublicId == first).Fault = "expired",
            entries => entries.Single(e => e.PublicId == first).ValidityDays = 12,
            entries => entries.Single(e => e.PublicId == first).Description = "Said differently.",
            // Each takes the other's label.
            entries => (entries[0].Label, entries[1].Label) = (entries[1].Label, entries[0].Label),
        };
        var version = 1;
        foreach (var edit in edits)
        {
            var entries = (await StoredAsync(recipe.Id)).Entries.Select(e => Edited(e)).ToList();
            edit(entries);
            (await SaveAgainAsync(recipe, entries)).Version.ShouldBe(++version);
            (await StoredAsync(recipe.Id)).Entries.Select(e => e.PublicId).ShouldBe(entries.Select(e => e.PublicId));
        }

        var stored = await StoredAsync(recipe.Id);
        stored.Entries.Select(e => (e.PublicId, e.Label, e.Fault)).ShouldBe([(second, "renamed", null), (first, "second", "expired")]);

        // Saved as it is, nothing changed.
        (await SaveAgainAsync(recipe, stored.Entries.Select(e => Edited(e)))).Version.ShouldBe(version);
    }

    [Fact]
    public async Task AnEntryPutInARecipe_GetsAnIdOfItsOwn_AlsoWhenItTakesTheLabelOfOneTakenOut()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("stays", "RSA-2048"), Entry("goes", "ECDSA-P256"));
        var (stays, goes) = (recipe.Entries[0].PublicId, recipe.Entries[1].PublicId);

        await SaveAgainAsync(recipe, [Edited(recipe.Entries[0]), Entry("goes", "ECDSA-P256")]);
        var replaced = await StoredAsync(recipe.Id);
        replaced.Entries[0].PublicId.ShouldBe(stays);
        replaced.Entries[1].PublicId.ShouldNotBe(goes);
        // The entry says the same as the one taken out, and is another: the recipe did change.
        replaced.Version.ShouldBe(2);

        // One taken out does not come back under the id it had, as when a page opened earlier is saved.
        await SaveAgainAsync(recipe, [Edited(recipe.Entries[0]), Edited(recipe.Entries[1])]);
        var again = await StoredAsync(recipe.Id);
        again.Entries[0].PublicId.ShouldBe(stays);
        again.Entries[1].PublicId.ShouldNotBeOneOf(goes, replaced.Entries[1].PublicId);
    }

    [Fact]
    public async Task AnIdThatIsNotTheEntrysToHave_IsNotTaken()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("rsa", "RSA-2048"));
        var held = recipe.Entries[0].PublicId;
        var other = await Recipes().SaveAsync(new CertificateRecipe { Name = "Other set", Entries = [Entry("rsa", "RSA-2048")] });

        // The same id twice: the first is the entry edited, the second a new one.
        // Another recipe's id, one nobody gave out, and none at all: new ones.
        await SaveAgainAsync(recipe,
        [
            Edited(recipe.Entries[0]), Edited(recipe.Entries[0], e => e.Label = "copy"), Edited(other.Entries[0], e => e.Label = "from-another"),
            Edited(recipe.Entries[0], e => (e.Label, e.PublicId) = ("made-up", "rce_made-up")),
            Edited(recipe.Entries[0], e => (e.Label, e.PublicId) = ("none", null!)),
        ]);

        var ids = (await StoredAsync(recipe.Id)).Entries.Select(e => e.PublicId).ToList();
        ids[0].ShouldBe(held);
        ids.ShouldBeUnique();
        ids.Skip(1).ShouldAllBe(id => id != other.Entries[0].PublicId && id != "rce_made-up" && id.Length == 36);
        (await StoredAsync(other.Id)).Entries.Single().PublicId.ShouldBe(other.Entries[0].PublicId);

        // A new recipe made from another's entries shares none of their ids.
        var copy = await Recipes().SaveAsync(new CertificateRecipe { Name = "Copy", Entries = [Edited(recipe.Entries[0])] });
        copy.Entries.Single().PublicId.ShouldNotBe(held);
    }

    [Fact]
    public async Task SomeOfARecipe_AreMadeAlone_InItsOrder_NamedAsAFullRunNamesThem()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("good", "ECDSA-P256"), Entry("expired", "ECDSA-P256", fault: "expired"), Entry("late", "ECDSA-P256"));
        await OfferAsync(recipe);
        var ids = recipe.Entries.Select(e => e.PublicId).ToList();

        var some = Run();
        some.EntryIds = [ids[2], ids[1]];
        var result = await Runner().RunAsync(some);

        result.Success.ShouldBeTrue(result.Error);
        result.RecipeVersion.ShouldBe(1);
        result.Entries.Select(e => (e.EntryId, e.Label, e.Certificate.Success)).ShouldBe([(ids[1], "expired", true), (ids[2], "late", true)]);
        result.Entries.Select(e => e.SubjectAltNames.Single().Value)
            .ShouldBe(["https://fhir.example.test/client/1/expired", "https://fhir.example.test/client/1"]);
        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(2);
        var said = db.AuditEvents.Single(e => e.Action == AuditActions.RecipeRun).Detail!;
        said.ShouldStartWith($"Run for 2 of its 3 certificate(s) in '{TrustDomainName}' for API client client-1");
        said.ShouldContain("Made 2 of 2: expired, late.");

        // A run that names none makes them all, each with its id.
        (await Runner().RunAsync(Run())).Entries.Select(e => e.EntryId).ShouldBe(ids);
    }

    [Fact]
    public async Task ARunThatNamesEntriesWrongly_IsRefused_BeforeAnythingIsMade()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("good", "ECDSA-P256"), Entry("second", "ECDSA-P256"));
        await OfferAsync(recipe);
        var id = recipe.Entries[0].PublicId;
        async Task<RecipeRunApiResult> AskAsync(Action<RecipeRunApiRequest> change)
        {
            var run = Run();
            change(run);
            var result = await Runner().RunAsync(run);
            (result.Success, result.Entries.Count).ShouldBe((false, 0));
            return result;
        }

        // One the recipe does not have stops the ones it does. A label is not an id.
        (await AskAsync(r => r.EntryIds = [id, "rce_gone", "second"])).Error
            .ShouldBe("Recipe 'Client set' has no certificate with id 'rce_gone', 'second'.");
        foreach (var malformed in new List<string>[] { [], [id, id], [id, " "], [null!] })
            (await AskAsync(r => r.EntryIds = malformed)).Error.ShouldBe("entryIds names at least one entry, each once.");
        (await AskAsync(r => (r.EntryIds, r.OnlyEntryId) = ([id], id))).Error!.ShouldContain("not both");
        (await AskAsync(r => r.OnlyEntryId = "")).Refused.ShouldBeTrue();

        // A portal from before entry ids names a label. The CA says so; it does not make the whole recipe.
        foreach (var label in new[] { "good", "" })
            (await AskAsync(r => r.OnlyLabel = label)).Error.ShouldBe(RecipeRunService.ByLabelRefused);

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
        db.AuditEvents.Where(e => e.Action == AuditActions.RecipeRun).ShouldBeEmpty();
    }

    [Fact]
    public async Task ACertificate_IsRenewedByItsEntrysId_AfterTheEntryWasRelabelled()
    {
        await SeedAsync(softwareP12: true);
        var recipe = await SaveAsync(Entry("expired", "ECDSA-P256", fault: "expired"), Entry("good", "ECDSA-P256"));
        await OfferAsync(recipe);
        var names = (await Runner().RunAsync(Run())).Entries[0].SubjectAltNames;
        var id = recipe.Entries[0].PublicId;

        // The label moves to another entry; the id does not.
        await SaveAgainAsync(recipe,
            [Edited(recipe.Entries[0], e => e.Label = "out-of-date"), Edited(recipe.Entries[1], e => e.Label = "expired")]);
        var one = Run();
        (one.OnlyEntryId, one.RequestedSans) = (id, names);
        var made = (await Runner().RunAsync(one)).Entries.ShouldHaveSingleItem();

        (made.EntryId, made.Label, made.Fault).ShouldBe((id, "out-of-date", "expired"));
        made.SubjectAltNames.Single().Value.ShouldBe("https://fhir.example.test/client/1/expired");
    }

    /// <summary>A stored entry as the edit page sends it back: with its id, and one thing changed.</summary>
    private static CertificateRecipeEntry Edited(CertificateRecipeEntry stored, Action<CertificateRecipeEntry>? change = null)
    {
        var entry = new CertificateRecipeEntry
        {
            PublicId = stored.PublicId, Label = stored.Label, Description = stored.Description, CertificateProfileId = stored.CertificateProfileId,
            KeyAlgorithm = stored.KeyAlgorithm, ValidityDays = stored.ValidityDays, Fault = stored.Fault,
        };
        change?.Invoke(entry);
        return entry;
    }

    private Task<CertificateRecipe> SaveAgainAsync(CertificateRecipe recipe, IEnumerable<CertificateRecipeEntry> entries) =>
        Recipes().SaveAsync(new CertificateRecipe { Id = recipe.Id, Name = recipe.Name, Description = recipe.Description, Entries = [.. entries] });

    private async Task<CertificateRecipe> StoredAsync(int id) => (await Recipes().GetAllAsync()).Single(r => r.Recipe.Id == id).Recipe;

    private string? _recipeId;

    private async Task<CertificateRecipe> SaveAsync(params CertificateRecipeEntry[] entries)
    {
        var recipe = await Recipes().SaveAsync(new CertificateRecipe { Name = "Client set", Entries = [.. entries] });
        _recipeId = recipe.PublicId;
        return recipe;
    }

    private async Task OfferAsync(CertificateRecipe recipe) =>
        await Recipes().SetOfferedAsync(await TrustDomainIdAsync(), [recipe.Id]);

    private async Task<int> TrustDomainIdAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        return (await db.TrustDomains.SingleAsync()).Id;
    }

    private sealed class NoHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    private async Task SeedAsync(bool softwareP12, bool includesRoot = false)
    {
        await using var db = _dbFactory.CreateDbContext();

        var trustDomain = new TrustDomain
        {
            PublicId = TrustDomainId, Name = TrustDomainName, Enabled = true, ApiSoftwareP12 = softwareP12, ApiP12IncludesRoot = includesRoot,
        };
        db.TrustDomains.Add(trustDomain);
        db.CertificateProfiles.Add(new CertificateProfile
        {
            Name = "Client",
            CertificateType = CertificateType.EndEntityClient,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            AllowedKeys = TestKeys.AnySigning,
            ValidityDays = 365,
            KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
            IsKeyUsageCritical = true,
            ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
            HashAlgorithm = "SHA256",
            SubjectAltNameTypes = "URI",
        });
        db.CertificateProfiles.Add(new CertificateProfile
        {
            Name = "Intermediate", CertificateType = CertificateType.IntermediateCa, KeyAlgorithm = "RSA", KeySize = 2048,
        });
        await db.SaveChangesAsync();
        _clientProfileId = (await db.CertificateProfiles.SingleAsync(p => p.Name == "Client")).Id;

        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Test Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using var rootCert = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(10));

        using var intermediateKey = RSA.Create(2048);
        var intermediateRequest = new CertificateRequest("CN=Test Intermediate CA", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        using var intermediatePublic = intermediateRequest.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(5), RandomNumberGenerator.GetBytes(12));
        using var intermediateCert = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        var root = new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            Name = "Test Root CA",
            Subject = rootCert.Subject,
            X509CertificatePem = rootCert.ExportCertificatePem(),
            Thumbprint = rootCert.Thumbprint,
            SerialNumber = rootCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = rootCert.NotBefore,
            NotAfter = rootCert.NotAfter,
        };
        db.CaCertificates.Add(root);
        await db.SaveChangesAsync();

        db.CaCertificates.Add(new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            ParentId = root.Id,
            Name = "Test Intermediate CA",
            Subject = intermediateCert.Subject,
            X509CertificatePem = intermediateCert.ExportCertificatePem(),
            EncryptedPfxBytes = intermediateCert.Export(X509ContentType.Pkcs12, "test"),
            PfxPassword = "test",
            Thumbprint = intermediateCert.Thumbprint,
            SerialNumber = intermediateCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = intermediateCert.NotBefore,
            NotAfter = intermediateCert.NotAfter,
        });
        await db.SaveChangesAsync();
    }
}
