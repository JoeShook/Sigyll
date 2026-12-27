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
/// first points at the second, the second answers to the first's name, and two profiles that make different
/// certificates are not merged.
/// </summary>
public class CertificateProfileMergeTests
{
    private readonly TestDbContextFactory _dbFactory = new();

    private CertificateProfileMergeService Service(IOperatorContext? op = null) => new(_dbFactory, op ?? TestOperators.Full);

    [Fact]
    public async Task Merging_MovesEverythingThatUsedTheProfile_AndTheOneThatStaysAnswersToItsName()
    {
        int fromId, intoId, bothId, onlyFromId, recipeEntryId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            // The one that goes is a preset with a key of its own, and was itself merged into once.
            var from = Profile("Client (ECDSA P-256)", "ECDSA", 0, "nistP256");
            from.IsPreset = true;
            from.FormerNames.Add(new CertificateProfileFormerName { Name = "Client (old EC)" });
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
        var stayed = await after.CertificateProfiles.Include(p => p.SanLists).Include(p => p.FormerNames).SingleAsync(p => p.Id == intoId);
        ProfileKeys.AllowedBy(stayed).ShouldBe(["RSA-2048", "RSA-3072", "ECDSA-P256"]);
        stayed.SanLists.Select(s => s.Name).OrderBy(n => n).ShouldBe(["Only on the one that goes", "Shared"]);
        stayed.FormerNames.Select(f => f.Name).OrderBy(n => n).ShouldBe(["Client (ECDSA P-256)", "Client (old EC)"]);
        stayed.FormerNames.Single(f => f.Name == "Client (ECDSA P-256)").MergedBy.ShouldBe("test");

        (await after.IssuedCertificates.OrderBy(c => c.Name).Select(c => new { c.Name, c.ProfileId }).ToListAsync())
            .Select(c => (c.Name, c.ProfileId)).ShouldBe([("four", null), ("one", intoId), ("three", intoId), ("two", intoId)]);
        (await after.IssuedCertificates.SingleAsync(c => c.Name == "one")).Subject.ShouldBe("CN=one", "only the profile of a certificate is touched");
        (await after.CertificateRecipeEntries.SingleAsync(e => e.Id == recipeEntryId)).CertificateProfileId.ShouldBe(intoId);
        (await after.TrustDomainCertificateProfiles.Where(o => o.CertificateProfileId == intoId).Select(o => o.TrustDomainId).ToListAsync())
            .OrderBy(id => id).ShouldBe(new[] { bothId, onlyFromId }.OrderBy(id => id));
        (await after.TrustDomainCertificateProfiles.AnyAsync(o => o.CertificateProfileId == fromId)).ShouldBeFalse();

        // Whoever knows the profile by a name it had gets the one that stayed.
        (await CertificateProfileNames.FindAsync(after, "Client (ECDSA P-256)")).ShouldNotBeNull().Id.ShouldBe(intoId);
        (await CertificateProfileNames.FindAsync(after, "Client (old EC)")).ShouldNotBeNull().Id.ShouldBe(intoId);
        (await CertificateProfileNames.FindAsync(after, "Client")).ShouldNotBeNull().Id.ShouldBe(intoId);
        (await CertificateProfileNames.FindAsync(after, "Nobody")).ShouldBeNull();
        (await CertificateProfileNames.FindAllAsync(after, ["Client (old EC)", "Nobody"])).Keys.ShouldBe(["Client (old EC)"]);

        var recorded = await after.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificateProfileMerged);
        (recorded.EntityType, recorded.EntityId, recorded.EntityName, recorded.Actor).ShouldBe(("CertificateProfile", intoId, "Client", "test"));
        recorded.Detail.ShouldBe(
            "Certificate Profile 'Client (ECDSA P-256)' merged into 'Client' and removed. Moved: 2 issued certificate(s), 1 recipe entry(ies), "
            + "2 trust domain offer(s) (1 trust domain(s) now offer 'Client' that did not), 1 SAN list(s). "
            + "'Client' answers to: Client (ECDSA P-256), Client (old EC). Keys added to those it allows: ECDSA-P256.");
    }

    [Fact]
    public async Task AMergedPreset_IsNotMadeAgainAtStartUp_AndItsNameCannotBeTakenByAnotherProfile()
    {
        int fromId, intoId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var from = Profile("Client (ML-DSA-87)", "ML-DSA-87", 87, null);
            from.IsPreset = true;
            var into = Profile("Client", "RSA", 2048, null);
            db.AddRange(from, into);
            await db.SaveChangesAsync();
            (fromId, intoId) = (from.Id, into.Id);
        }

        (await Service().MergeAsync(fromId, intoId, addKeys: true, acceptValidity: false)).Merged.ShouldBeTrue();

        await using var after = _dbFactory.CreateDbContext();
        var presets = new[] { Profile("Client (ML-DSA-87)", "ML-DSA-87", 87, null), Profile("Client", "RSA", 2048, null), Profile("Server", "RSA", 2048, null) };
        (await CertificateProfileNames.NotYetHereAsync(after, presets)).Select(p => p.Name).ShouldBe(["Server"]);

        var profiles = new CertificateProfileService(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);
        var taken = await Should.ThrowAsync<ArgumentException>(() => profiles.SaveAsync(Profile("Client (ML-DSA-87)", "RSA", 2048, null)));
        taken.Message.ShouldStartWith("'Client (ML-DSA-87)' was the name of a Certificate Profile merged into 'Client', and requests that name it go to 'Client'. Choose another name.");
        (await profiles.GetAllAsync()).Single().FormerNames.Single().Name.ShouldBe("Client (ML-DSA-87)");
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
