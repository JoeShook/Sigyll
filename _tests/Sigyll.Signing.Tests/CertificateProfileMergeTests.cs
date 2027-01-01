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
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Merging one certificate profile into another that makes the same certificates: everything that pointed at the
/// first points at the second, the first's id leads to the second, and two profiles that make different
/// certificates are not merged.
/// </summary>
public class CertificateProfileMergeTests
{
    private readonly TestDbContextFactory _dbFactory = new();

    private CertificateProfileMergeService Service(IOperatorContext? op = null) => new(_dbFactory, op ?? TestOperators.Full);

    [Fact]
    public async Task Merging_MovesEverythingThatUsedTheProfile_AndItsIdLeadsToTheOneThatStays()
    {
        int fromId, intoId, bothId, onlyFromId, recipeEntryId;
        string recipeEntryPublicId;
        string fromPublicId, intoPublicId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            // The one that goes is a preset with a key of its own, and was itself merged into once.
            var from = Profile("Client (ECDSA P-256)", "ECDSA", 0, "nistP256");
            from.IsPreset = true;
            from.FormerNames.Add(new CertificateProfileFormerName { Name = "Client (old EC)", PublicId = "prof_old-ec" });
            var into = Profile("Client", "RSA", 2048, null);
            into.AllowedKeys = "RSA-3072";
            var shared = new SanList { Name = "Shared", Items = "uri:https://a.example.test" };
            var extra = new SanList { Name = "Only on the one that goes", Items = "uri:https://b.example.test" };
            from.SanLists.Add(shared);
            from.SanLists.Add(extra);
            into.SanLists.Add(shared);
            db.AddRange(from, into);

            var both = new TrustDomain { Name = "Offers both" };
            var onlyFrom = new TrustDomain { Name = "Offers the one that goes" };
            var neither = new TrustDomain { Name = "Offers neither" };
            db.AddRange(both, onlyFrom, neither);
            await db.SaveChangesAsync();
            await TrustDomainProfiles.SetAsync(db, onlyFrom.Id, [from.Id]);
            await TrustDomainProfiles.SetAsync(db, neither.Id, []);

            var ca = new CaCertificate
            {
                TrustDomain = both, Name = "CA", Subject = "CN=CA", Thumbprint = "AA", SerialNumber = "01",
                NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1),
            };
            db.AddRange(Issued(ca, "one", from), Issued(ca, "two", from), Issued(ca, "three", into), Issued(ca, "four", null));
            var entry = new CertificateRecipeEntry { Label = "good", CertificateProfile = from, KeyAlgorithm = "ECDSA-P256" };
            db.Add(new CertificateRecipe { Name = "Test set", Entries = [entry] });
            await db.SaveChangesAsync();
            (fromId, intoId, bothId, onlyFromId, recipeEntryId) = (from.Id, into.Id, both.Id, onlyFrom.Id, entry.Id);
            (fromPublicId, intoPublicId) = (from.PublicId, into.PublicId);
            recipeEntryPublicId = entry.PublicId;
        }

        var preview = (await Service().PreviewAsync(fromId, intoId)).ShouldNotBeNull();
        preview.Differences.ShouldBeEmpty();
        (preview.IssuedCertificates, preview.RecipeEntries, preview.TrustDomainOffers, preview.TrustDomainsGaining, preview.SanListsGained)
            .ShouldBe((2, 1, 2, 1, 1));
        preview.KeysToAdd.ShouldBe(["ECDSA-P256"]);
        preview.FormerNames.ShouldBe(["Client (ECDSA P-256)", "Client (old EC)"]);
        // The recipe asks for a key only the one that goes allows: its keys must come along.
        preview.Refusal(addKeys: false, acceptValidity: false).ShouldNotBeNull().ShouldContain("Test set: good (ECDSA-P256)");
        (await Service().MergeAsync(fromId, intoId, addKeys: false, acceptValidity: false)).Merged.ShouldBeFalse();

        var result = await Service().MergeAsync(fromId, intoId, addKeys: true, acceptValidity: false);
        result.Merged.ShouldBeTrue(result.Error);

        await using var after = _dbFactory.CreateDbContext();
        (await after.CertificateProfiles.AnyAsync(p => p.Id == fromId)).ShouldBeFalse("a preset goes too when it is merged");
        // What refers to the one that went by its id is led to the one that stayed, which keeps its own id.
        foreach (var id in new[] { fromPublicId, "prof_old-ec", intoPublicId })
            (await CertificateProfileNames.FindAsync(after, id)).ShouldNotBeNull(id).Id.ShouldBe(intoId);
        (await after.CertificateProfiles.SingleAsync(p => p.Id == intoId)).PublicId.ShouldBe(intoPublicId);
        var stayed = await after.CertificateProfiles.Include(p => p.SanLists).Include(p => p.FormerNames).SingleAsync(p => p.Id == intoId);
        ProfileKeys.AllowedBy(stayed).ShouldBe(["RSA-2048", "RSA-3072", "ECDSA-P256"]);
        stayed.SanLists.Select(s => s.Name).OrderBy(n => n).ShouldBe(["Only on the one that goes", "Shared"]);
        stayed.FormerNames.Select(f => f.Name).OrderBy(n => n).ShouldBe(["Client (ECDSA P-256)", "Client (old EC)"]);
        stayed.FormerNames.Single(f => f.Name == "Client (ECDSA P-256)").MergedBy.ShouldBe("test");

        (await after.IssuedCertificates.OrderBy(c => c.Name).Select(c => new { c.Name, c.ProfileId }).ToListAsync())
            .Select(c => (c.Name, c.ProfileId)).ShouldBe([("four", null), ("one", intoId), ("three", intoId), ("two", intoId)]);
        (await after.IssuedCertificates.SingleAsync(c => c.Name == "one")).Subject.ShouldBe("CN=one", "only the profile of a certificate is touched");
        var moved = await after.CertificateRecipeEntries.SingleAsync(e => e.Id == recipeEntryId);
        (moved.CertificateProfileId, moved.PublicId).ShouldBe((intoId, recipeEntryPublicId));
        (await after.TrustDomainCertificateProfiles.Where(o => o.CertificateProfileId == intoId).Select(o => o.TrustDomainId).ToListAsync())
            .OrderBy(id => id).ShouldBe(new[] { bothId, onlyFromId }.OrderBy(id => id));
        (await after.TrustDomainCertificateProfiles.AnyAsync(o => o.CertificateProfileId == fromId)).ShouldBeFalse();

        // A name is not a reference: neither one the profile has nor one it stands in for finds it.
        foreach (var notAnId in new[] { "Client (ECDSA P-256)", "Client (old EC)", "Client", "prof_nobody", " ", null })
            (await CertificateProfileNames.FindAsync(after, notAnId)).ShouldBeNull(notAnId);

        var recorded = await after.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificateProfileMerged);
        (recorded.EntityType, recorded.EntityId, recorded.EntityName, recorded.Actor).ShouldBe(("CertificateProfile", intoId, "Client", "test"));
        recorded.Detail.ShouldBe(
            "Certificate Profile 'Client (ECDSA P-256)' merged into 'Client' and removed. Moved: 2 issued certificate(s), 1 recipe entry(ies), "
            + "2 trust domain offer(s) (1 trust domain(s) now offer 'Client' that did not), 1 SAN list(s). "
            + "'Client' stands in for: Client (ECDSA P-256), Client (old EC). Keys added to those it allows: ECDSA-P256.");
    }

    [Fact]
    public async Task AMergedPreset_IsNotMadeAgainAtStartUp_AndItsNameCanBeGivenToANewProfile()
    {
        int fromId, intoId;
        string fromPublicId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var from = Profile("Client (ML-DSA-87)", "ML-DSA-87", 87, null);
            from.IsPreset = true;
            var into = Profile("Client", "RSA", 2048, null);
            db.AddRange(from, into);
            await db.SaveChangesAsync();
            (fromId, intoId, fromPublicId) = (from.Id, into.Id, from.PublicId);
        }

        (await Service().MergeAsync(fromId, intoId, addKeys: true, acceptValidity: false)).Merged.ShouldBeTrue();

        await using var after = _dbFactory.CreateDbContext();
        var presets = new[] { Profile("Client (ML-DSA-87)", "ML-DSA-87", 87, null), Profile("Client", "RSA", 2048, null), Profile("Server", "RSA", 2048, null) };
        after.SeededProfilePresets.Add(new SeededProfilePreset { Name = "Client" });
        await after.SaveChangesAsync();
        (await CertificateProfileNames.SeedPresetsAsync(after, presets)).Select(p => p.Name).ShouldBe(["Server"]);

        var profiles = new CertificateProfileService(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);
        var another = await profiles.SaveAsync(Profile("Client (ML-DSA-87)", "RSA", 2048, null));
        (await profiles.GetAllAsync()).Single(p => p.Name == "Client").FormerNames.Single().Name.ShouldBe("Client (ML-DSA-87)");
        // The name is the new profile's; the merged one's id still means the profile that stayed.
        another.PublicId.ShouldNotBe(fromPublicId);
        await using var both = _dbFactory.CreateDbContext();
        (await CertificateProfileNames.FindAsync(both, another.PublicId)).ShouldNotBeNull().Id.ShouldBe(another.Id);
        (await CertificateProfileNames.FindAsync(both, fromPublicId)).ShouldNotBeNull().Id.ShouldBe(intoId);

        // That one can be merged as well: two profiles of one name have gone, each leading on by its own id.
        (await Service().MergeAsync(another.Id, intoId, addKeys: true, acceptValidity: false)).Merged.ShouldBeTrue();
        await using var again = _dbFactory.CreateDbContext();
        foreach (var id in new[] { fromPublicId, another.PublicId })
            (await CertificateProfileNames.FindAsync(again, id)).ShouldNotBeNull(id).Id.ShouldBe(intoId);
        (await CertificateProfileNames.SeedPresetsAsync(again, presets)).ShouldBeEmpty();
    }

    [Fact]
    public async Task ProfilesThatMakeDifferentCertificates_AreNotMerged_AndTheRefusalNamesWhatDiffers()
    {
        int clientId, otherUsageId, serverId, kemId, longerId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var client = Profile("Client", "RSA", 2048, null);
            var otherUsage = Profile("Client that encrypts", "RSA", 2048, null);
            otherUsage.KeyUsageFlags = (int)(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment);
            otherUsage.ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2; 1.3.6.1.5.5.7.3.4";
            otherUsage.CertificatePolicyOids = "2.23.140.1.2.1";
            otherUsage.SubjectAltNameTypes = "URI;DNS";
            otherUsage.SubjectTemplate = "CN={name}";
            otherUsage.RequiresRaApproval = true;
            var server = Profile("Server", "RSA", 2048, null, CertificateType.EndEntityServer);
            var kem = Profile("Client (ML-KEM-768)", "ML-KEM-768", 768, null);
            // The same in everything but how long it is valid, and written with its lists in another order.
            var longer = Profile("Client for two years", "ECDSA", 0, "nistP384");
            longer.ValidityDays = 730;
            client.SubjectAltNameTypes = "URI;DNS";
            longer.SubjectAltNameTypes = "dns; uri";
            db.AddRange(client, otherUsage, server, kem, longer);
            await db.SaveChangesAsync();
            (clientId, otherUsageId, serverId, kemId, longerId) = (client.Id, otherUsage.Id, server.Id, kem.Id, longer.Id);
        }

        var refused = await Service().MergeAsync(otherUsageId, clientId, addKeys: true, acceptValidity: true);
        refused.Merged.ShouldBeFalse();
        refused.Error!.ShouldStartWith("'Client that encrypts' and 'Client' make different certificates, so they can't be merged. ");
        refused.Error.ShouldContain("Key usage: 'Client that encrypts' has KeyEncipherment, DigitalSignature, 'Client' has DigitalSignature.");
        refused.Error.ShouldContain("Extended key usage: 'Client that encrypts' has 1.3.6.1.5.5.7.3.2, 1.3.6.1.5.5.7.3.4, 'Client' has 1.3.6.1.5.5.7.3.2.");
        refused.Error.ShouldContain("Certificate policies: 'Client that encrypts' has 2.23.140.1.2.1, 'Client' has none.");
        refused.Error.ShouldContain("Subject template: 'Client that encrypts' has CN={name}, 'Client' has none.");
        refused.Error.ShouldContain("Needs RA approval: 'Client that encrypts' has yes, 'Client' has no.");
        refused.Error.ShouldNotContain("SAN types");

        (await Service().MergeAsync(serverId, clientId, true, true)).Error!.ShouldContain("Certificate type: 'Server' has EndEntityServer, 'Client' has EndEntityClient.");
        (await Service().MergeAsync(kemId, clientId, true, true)).Error!.ShouldContain("Keys: 'Client (ML-KEM-768)' is for keys that only encrypt and 'Client' for keys that sign.");
        (await Service().MergeAsync(clientId, clientId, true, true)).Error.ShouldBe("Choose two different Certificate Profiles that both still exist.");
        (await Service().MergeAsync(9999, clientId, true, true)).Merged.ShouldBeFalse();
        await Should.ThrowAsync<Exception>(() =>
            Service(TestOperators.With(Permission.View, Permission.Operate)).MergeAsync(longerId, clientId, true, true));

        // A different validity is the one difference an operator may accept, and has to.
        var preview = (await Service(TestOperators.With(Permission.View)).PreviewAsync(longerId, clientId)).ShouldNotBeNull();
        (preview.Differences.Count, preview.ValidityDiffers).ShouldBe((0, true));
        (await Service().MergeAsync(longerId, clientId, addKeys: true, acceptValidity: false)).Error
            .ShouldBe("'Client for two years' is valid for 730 days and 'Client' for 365. Merge only if 365 days is right for both.");

        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.CountAsync()).ShouldBe(5, "nothing was merged");
            (await db.AuditEvents.AnyAsync(e => e.Action == AuditActions.CertificateProfileMerged)).ShouldBeFalse();
        }

        (await Service().MergeAsync(longerId, clientId, addKeys: true, acceptValidity: true)).Merged.ShouldBeTrue();
        await using var after = _dbFactory.CreateDbContext();
        var stayed = await after.CertificateProfiles.SingleAsync(p => p.Id == clientId);
        (stayed.ValidityDays, stayed.AllowedKeys).ShouldBe((365, "ECDSA-P384"));
        (await after.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificateProfileMerged)).Detail!
            .ShouldEndWith("'Client for two years' was valid for 730 days; 'Client' stays at 365.");
    }

    /// <summary>
    /// Every setting that changes the certificate, or how a request for it is handled, stops a merge on its own and
    /// is named in the refusal. The settings that decide nothing any more (hash, address layouts) do not.
    /// </summary>
    [Theory]
    [InlineData(nameof(CertificateProfile.IsKeyUsageCritical), false, "Key usage critical: 'Other' has no, 'Client' has yes.")]
    [InlineData(nameof(CertificateProfile.IsExtendedKeyUsageCritical), true, "Extended key usage critical: 'Other' has yes, 'Client' has no.")]
    [InlineData(nameof(CertificateProfile.IsBasicConstraintsCa), true, "CA (basic constraints): 'Other' has yes, 'Client' has no.")]
    [InlineData(nameof(CertificateProfile.IsBasicConstraintsCritical), false, "Basic constraints critical: 'Other' has no, 'Client' has yes.")]
    [InlineData(nameof(CertificateProfile.PathLengthConstraint), 1, "Path length: 'Other' has 1, 'Client' has none.")]
    [InlineData(nameof(CertificateProfile.SubjectAltNameTypes), "DNS", "SAN types: 'Other' has DNS, 'Client' has none.")]
    [InlineData(nameof(CertificateProfile.IncludeCdp), true, "CRL address included: 'Other' has yes, 'Client' has no.")]
    [InlineData(nameof(CertificateProfile.IncludeAia), true, "Issuer address included: 'Other' has yes, 'Client' has no.")]
    [InlineData(nameof(CertificateProfile.AllowAutoIssue), true, "Issued without review: 'Other' has yes, 'Client' has no.")]
    [InlineData(nameof(CertificateProfile.HashAlgorithm), "SHA512", null)]
    [InlineData(nameof(CertificateProfile.CdpUrlTemplate), "http://old.example.test/{CAName}.crl", null)]
    [InlineData(nameof(CertificateProfile.AiaUrlTemplate), "http://old.example.test/{CAName}.cer", null)]
    [InlineData(nameof(CertificateProfile.Description), "Something else", null)]
    public async Task OneDifferentSetting_StopsAMerge_WhenItChangesTheCertificate(string setting, object value, string? reason)
    {
        int fromId, intoId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var from = Profile("Other", "RSA", 2048, null);
            typeof(CertificateProfile).GetProperty(setting)!.SetValue(from, value);
            var into = Profile("Client", "RSA", 2048, null);
            db.AddRange(from, into);
            await db.SaveChangesAsync();
            (fromId, intoId) = (from.Id, into.Id);
        }

        var result = await Service().MergeAsync(fromId, intoId, addKeys: true, acceptValidity: true);

        result.Merged.ShouldBe(reason == null, result.Error);
        if (reason != null)
            result.Error.ShouldBe($"'Other' and 'Client' make different certificates, so they can't be merged. {reason}");
        await using var after = _dbFactory.CreateDbContext();
        (await after.CertificateProfiles.CountAsync()).ShouldBe(reason == null ? 1 : 2);
    }

    /// <summary>
    /// A setting added to a profile later has to be placed: compared by a merge, or listed here as one that does not
    /// change the certificate. Without this a new setting would be dropped by a merge and nobody told.
    /// </summary>
    [Fact]
    public void EverySettingOfAProfile_IsEitherComparedByAMerge_OrKnownNotToChangeTheCertificate()
    {
        string[] compared =
        [
            nameof(CertificateProfile.CertificateType), nameof(CertificateProfile.KeyUsageFlags), nameof(CertificateProfile.IsKeyUsageCritical),
            nameof(CertificateProfile.ExtendedKeyUsageOids), nameof(CertificateProfile.IsExtendedKeyUsageCritical),
            nameof(CertificateProfile.CertificatePolicyOids), nameof(CertificateProfile.IsBasicConstraintsCa),
            nameof(CertificateProfile.IsBasicConstraintsCritical), nameof(CertificateProfile.PathLengthConstraint),
            nameof(CertificateProfile.SubjectAltNameTypes), nameof(CertificateProfile.SubjectTemplate), nameof(CertificateProfile.IncludeCdp),
            nameof(CertificateProfile.IncludeAia), nameof(CertificateProfile.AllowAutoIssue), nameof(CertificateProfile.RequiresRaApproval),
        ];
        string[] askedAbout =   // the operator is asked: the keys that come along, and the validity
        [
            nameof(CertificateProfile.KeyAlgorithm), nameof(CertificateProfile.KeySize), nameof(CertificateProfile.EcdsaCurve),
            nameof(CertificateProfile.AllowedKeys), nameof(CertificateProfile.ValidityDays),
        ];
        string[] notInTheCertificate =
        [
            nameof(CertificateProfile.Id), nameof(CertificateProfile.PublicId), nameof(CertificateProfile.Name),
            nameof(CertificateProfile.Description), nameof(CertificateProfile.IsPreset),
            nameof(CertificateProfile.CreatedAt), nameof(CertificateProfile.HashAlgorithm), nameof(CertificateProfile.CdpUrlTemplate),
            nameof(CertificateProfile.AiaUrlTemplate), nameof(CertificateProfile.IssuedCertificates), nameof(CertificateProfile.SanLists),
            nameof(CertificateProfile.FormerNames),
        ];

        typeof(CertificateProfile).GetProperties().Select(p => p.Name)
            .ShouldBe([.. compared, .. askedAbout, .. notInTheCertificate], ignoreOrder: true);
    }

    [Fact]
    public async Task MergingTwiceInARow_LeavesEveryOldIdLeadingToTheLastProfile()
    {
        int firstId, secondId, lastId;
        string[] publicIds;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var first = Profile("First", "RSA", 2048, null);
            var second = Profile("Second", "ECDSA", 0, "nistP256");
            var last = Profile("Last", "ECDSA", 0, "nistP384");
            db.AddRange(first, second, last);
            await db.SaveChangesAsync();
            (firstId, secondId, lastId) = (first.Id, second.Id, last.Id);
            publicIds = [first.PublicId, second.PublicId, last.PublicId];
        }

        (await Service().MergeAsync(firstId, secondId, addKeys: true, acceptValidity: false)).Merged.ShouldBeTrue();
        // The other way round is the same profile again, which is gone.
        (await Service().MergeAsync(firstId, lastId, true, false)).Error.ShouldBe("Choose two different Certificate Profiles that both still exist.");
        (await Service().MergeAsync(secondId, lastId, addKeys: true, acceptValidity: false)).Merged.ShouldBeTrue();

        await using var after = _dbFactory.CreateDbContext();
        foreach (var id in publicIds)
            (await CertificateProfileNames.FindAsync(after, id)).ShouldNotBeNull(id).Id.ShouldBe(lastId);
        ProfileKeys.AllowedBy(await after.CertificateProfiles.SingleAsync()).ShouldBe(["ECDSA-P384", "RSA-2048", "ECDSA-P256"]);
    }

    [Fact]
    public async Task KeysTheOneThatStaysCannotUse_AreNotAdded_AndWithoutThemTheMergeGoesAhead()
    {
        int fromId, intoId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            // Asks for key encipherment, which ML-DSA cannot do: such a profile could be stored before lists were checked.
            var from = Profile("Client (ML-DSA-65)", "ML-DSA-65", 65, null);
            var into = Profile("Client", "RSA", 2048, null);
            from.KeyUsageFlags = into.KeyUsageFlags = (int)(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment);
            db.AddRange(from, into);
            await db.SaveChangesAsync();
            (fromId, intoId) = (from.Id, into.Id);
        }

        (await Service().MergeAsync(fromId, intoId, addKeys: true, acceptValidity: false)).Error.ShouldNotBeNull()
            .ShouldStartWith("The keys 'Client (ML-DSA-65)' allows can't be added to 'Client'. ML-DSA-65: ML-DSA only signs");
        (await Service().MergeAsync(fromId, intoId, addKeys: false, acceptValidity: false)).Merged.ShouldBeTrue();

        await using var after = _dbFactory.CreateDbContext();
        ProfileKeys.AllowedBy(await after.CertificateProfiles.SingleAsync()).ShouldBe(["RSA-2048"]);
        (await after.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificateProfileMerged)).Detail!
            .ShouldEndWith("Keys 'Client (ML-DSA-65)' allowed that it does not: ML-DSA-65.");
    }

    // ---- delete ----

    private CertificateProfileService Profiles() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);

    [Fact]
    public async Task AProfileNothingWasMadeFrom_IsDeleted_APresetIncluded_AndTheTrustDomainsThatOfferedItAreNamed()
    {
        int id;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var preset = Profile("Client (ML-DSA-87)", "ML-DSA-87", 87, null);
            preset.IsPreset = true;
            db.Add(preset);
            await db.SaveChangesAsync();
            db.Add(new TrustDomain { Name = "Lab" });
            await db.SaveChangesAsync();
            id = preset.Id;
        }

        var uses = await Profiles().GetUsesAsync(id);
        uses.InUse.ShouldBeFalse();
        uses.TrustDomains.ShouldBe(["Lab"]);

        await Profiles().DeleteAsync(id);

        await using var after = _dbFactory.CreateDbContext();
        (await after.CertificateProfiles.AnyAsync()).ShouldBeFalse();
        (await after.TrustDomainCertificateProfiles.AnyAsync()).ShouldBeFalse();
        var recorded = await after.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificateProfileDeleted);
        (recorded.EntityType, recorded.EntityId, recorded.EntityName, recorded.Actor).ShouldBe(("CertificateProfile", id, "Client (ML-DSA-87)", "test"));
        recorded.Detail.ShouldBe("Certificate Profile 'Client (ML-DSA-87)' (a preset) deleted. No longer offered in: Lab.");
    }

    [Fact]
    public async Task AProfileACertificateWasMadeFrom_IsNotDeleted_UntilTheCertificatesAreMovedToAnother()
    {
        int fromId, intoId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var from = Profile("Client (old)", "RSA", 2048, null);
            var into = Profile("Client", "RSA", 2048, null);
            var domain = new TrustDomain { Name = "Lab" };
            db.AddRange(from, into, domain);
            await db.SaveChangesAsync();
            var ca = new CaCertificate
            {
                TrustDomain = domain, Name = "CA", Subject = "CN=CA", Thumbprint = "AA", SerialNumber = "01",
                NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1),
            };
            db.AddRange(Issued(ca, "one", from), Issued(ca, "two", from));
            await db.SaveChangesAsync();
            (fromId, intoId) = (from.Id, into.Id);
        }

        var uses = await Profiles().GetUsesAsync(fromId);
        uses.InUse.ShouldBeTrue();
        uses.IssuedCertificates.ShouldBe(2);

        var refused = await Should.ThrowAsync<InvalidOperationException>(() => Profiles().DeleteAsync(fromId));
        refused.Message.ShouldBe("2 issued certificates were made from certificate profile 'Client (old)'. Move them to another profile first.");
        await using (var still = _dbFactory.CreateDbContext())
        {
            (await still.CertificateProfiles.CountAsync()).ShouldBe(2);
            (await still.IssuedCertificates.CountAsync(c => c.ProfileId == fromId)).ShouldBe(2);
            (await still.AuditEvents.AnyAsync(e => e.Action == AuditActions.CertificateProfileDeleted)).ShouldBeFalse();
        }

        // Moving them is the merge; after it the profile is gone and the other has the certificates.
        (await Service().MergeAsync(fromId, intoId, addKeys: false, acceptValidity: false)).Merged.ShouldBeTrue();
        await using var after = _dbFactory.CreateDbContext();
        (await after.CertificateProfiles.Select(p => p.Name).ToListAsync()).ShouldBe(["Client"]);
        (await after.IssuedCertificates.CountAsync(c => c.ProfileId == intoId)).ShouldBe(2);
    }

    [Fact]
    public async Task ACaCertificateMadeFromAProfile_CountsAsAUseOfIt_AndMovesWithTheMerge()
    {
        int fromId, intoId, caId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var from = Profile("Intermediate (old)", "RSA", 4096, null, CertificateType.IntermediateCa);
            var into = Profile("Intermediate", "RSA", 4096, null, CertificateType.IntermediateCa);
            var ca = new CaCertificate
            {
                TrustDomain = new TrustDomain { Name = "Lab" }, Profile = from, Name = "CA", Subject = "CN=CA", Thumbprint = "AA",
                SerialNumber = "01", NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1),
            };
            db.AddRange(from, into, ca);
            await db.SaveChangesAsync();
            (fromId, intoId, caId) = (from.Id, into.Id, ca.Id);
        }

        (await Profiles().GetUsesAsync(fromId)).IssuedCertificates.ShouldBe(1);
        await Should.ThrowAsync<InvalidOperationException>(() => Profiles().DeleteAsync(fromId));

        (await Service().MergeAsync(fromId, intoId, addKeys: false, acceptValidity: false)).Merged.ShouldBeTrue();
        await using var after = _dbFactory.CreateDbContext();
        (await after.CertificateProfiles.Select(p => p.Name).ToListAsync()).ShouldBe(["Intermediate"]);
        (await after.CaCertificates.SingleAsync(c => c.Id == caId)).ProfileId.ShouldBe(intoId);
    }

    // ---- presets at start-up ----

    private static CertificateProfile[] Catalogue(params string[] names) =>
        [.. names.Select(n => { var p = Profile(n, "RSA", 2048, null); p.IsPreset = true; return p; })];

    [Fact]
    public async Task ANewInstall_IsGivenEveryPreset_Once()
    {
        await using (var db = _dbFactory.CreateDbContext())
            (await CertificateProfileNames.SeedPresetsAsync(db, Catalogue("Client", "Server"))).Select(p => p.Name).ShouldBe(["Client", "Server"]);

        await using var again = _dbFactory.CreateDbContext();
        (await CertificateProfileNames.SeedPresetsAsync(again, Catalogue("Client", "Server"))).ShouldBeEmpty();
        (await again.CertificateProfiles.CountAsync()).ShouldBe(2);
        (await again.SeededProfilePresets.Select(s => s.Name).OrderBy(n => n).ToListAsync()).ShouldBe(["Client", "Server"]);
    }

    [Fact]
    public async Task APresetThatWasRenamedOrDeleted_IsNotMadeAgainAtTheNextStart()
    {
        await using (var db = _dbFactory.CreateDbContext())
            await CertificateProfileNames.SeedPresetsAsync(db, Catalogue("Client", "Client (ML-DSA-87)", "Server"));

        var profiles = Profiles();
        var all = await profiles.GetAllAsync();
        var renamed = all.Single(p => p.Name == "Client (ML-DSA-87)").Copy();
        renamed.Id = all.Single(p => p.Name == "Client (ML-DSA-87)").Id;
        renamed.Name = "Client PQC";
        await profiles.SaveAsync(renamed);
        await profiles.DeleteAsync(all.Single(p => p.Name == "Server").Id);

        await using var restart = _dbFactory.CreateDbContext();
        (await CertificateProfileNames.SeedPresetsAsync(restart, Catalogue("Client", "Client (ML-DSA-87)", "Server"))).ShouldBeEmpty();
        (await restart.CertificateProfiles.Select(p => p.Name).OrderBy(n => n).ToListAsync()).ShouldBe(["Client", "Client PQC"]);
    }

    [Fact]
    public async Task AnInstallFromBeforePresetsWereKeptTrackOf_GetsNothingBack_AndAPresetAddedLaterIsStillGiven()
    {
        // As an earlier version left it: profiles, one of them renamed, and no record of what was given.
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.AddRange(Catalogue("Client", "Client PQC"));
            await db.SaveChangesAsync();
        }

        await using (var upgrade = _dbFactory.CreateDbContext())
        {
            (await CertificateProfileNames.SeedPresetsAsync(upgrade, Catalogue("Client", "Client (ML-DSA-87)"))).ShouldBeEmpty();
            (await upgrade.CertificateProfiles.Select(p => p.Name).OrderBy(n => n).ToListAsync()).ShouldBe(["Client", "Client PQC"]);
        }

        await using var later = _dbFactory.CreateDbContext();
        (await CertificateProfileNames.SeedPresetsAsync(later, Catalogue("Client", "Client (ML-DSA-87)", "Server"))).Select(p => p.Name).ShouldBe(["Server"]);
    }

    // ---- seed ----

    private static CertificateProfile Profile(
        string name, string algorithm, int keySize, string? curve, CertificateType type = CertificateType.EndEntityClient) => new()
    {
        Name = name, CertificateType = type, KeyAlgorithm = algorithm, KeySize = keySize, EcdsaCurve = curve, ValidityDays = 365,
        KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature, IsKeyUsageCritical = true,
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
    };

    private static IssuedCertificate Issued(CaCertificate ca, string name, CertificateProfile? profile) => new()
    {
        IssuingCaCertificate = ca, Profile = profile, Name = name, Subject = $"CN={name}",
        Thumbprint = Convert.ToHexString(RandomNumberGenerator.GetBytes(20)), SerialNumber = "01",
        NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(30),
    };
}
