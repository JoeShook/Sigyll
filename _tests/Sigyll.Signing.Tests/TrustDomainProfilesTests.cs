#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.ViewModels;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Each trust domain has its own list of certificate profiles: it starts with all of them, an administrator takes
/// some away, and a certificate is issued in it only from one that is left.
/// </summary>
public class TrustDomainProfilesTests
{
    private const string Password = "issuance-test-pw";
    private readonly TestDbContextFactory _dbFactory = new();

    private TrustDomainService TrustDomains(IOperatorContext? op = null) =>
        new(_dbFactory, op ?? TestOperators.Full, NullLogger<TrustDomainService>.Instance);

    private CertificateProfileService Profiles() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);

    private CertificateIssuanceService Issuance() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance);

    [Fact]
    public async Task ANewTrustDomain_OffersEveryProfile_AndANewProfile_IsOfferedEverywhere()
    {
        var root = await Profiles().SaveAsync(Profile("Root", CertificateType.RootCa));
        var first = await TrustDomains().CreateAsync("First", null, []);

        (await OfferedAsync(first.Id)).ShouldBe(["Root"]);

        var second = await TrustDomains().CreateAsync("Second", null, []);
        await Profiles().SaveAsync(Profile("Client", CertificateType.EndEntityClient));

        (await OfferedAsync(first.Id)).ShouldBe(["Client", "Root"]);
        (await OfferedAsync(second.Id)).ShouldBe(["Client", "Root"]);

        // Saving a profile again changes no list.
        await TrustDomains().SetOfferedProfilesAsync(second.Id, []);
        root.Description = "Edited";
        await Profiles().SaveAsync(root);
        (await OfferedAsync(second.Id)).ShouldBeEmpty();
        (await OfferedAsync(first.Id)).ShouldBe(["Client", "Root"]);
    }

    [Fact]
    public async Task ATrustDomainAndProfileSavedTogether_AreLinkedOnce()
    {
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.TrustDomains.Add(new TrustDomain { Name = "Together" });
            db.CertificateProfiles.Add(Profile("Root", CertificateType.RootCa));
            await db.SaveChangesAsync();
        }

        await using var after = _dbFactory.CreateDbContext();
        (await after.TrustDomainCertificateProfiles.CountAsync()).ShouldBe(1);
    }

    [Fact]
    public async Task TheList_IsSetByAnAdministrator_AndWrittenToTheAuditTrail()
    {
        var root = await Profiles().SaveAsync(Profile("Root", CertificateType.RootCa));
        var client = await Profiles().SaveAsync(Profile("Client", CertificateType.EndEntityClient));
        var server = await Profiles().SaveAsync(Profile("Server", CertificateType.EndEntityServer));
        var trustDomain = await TrustDomains().CreateAsync("Lab", null, []);

        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            TrustDomains(TestOperators.With(Permission.View, Permission.Operate)).SetOfferedProfilesAsync(trustDomain.Id, [root.Id]));
        (await OfferedAsync(trustDomain.Id)).Count.ShouldBe(3);

        await TrustDomains().SetOfferedProfilesAsync(trustDomain.Id, [root.Id, server.Id, 987_654]);

        (await OfferedAsync(trustDomain.Id)).ShouldBe(["Root", "Server"]);
        var listed = await TrustDomains().GetOfferedProfilesAsync(trustDomain.Id);
        listed.Select(p => (p.Name, p.Offered)).ShouldBe([("Root", true), ("Client", false), ("Server", true)]);
        listed.Select(p => p.CertificateType).ShouldBe(
            [CertificateType.RootCa, CertificateType.EndEntityClient, CertificateType.EndEntityServer]);

        await TrustDomains().SetOfferedProfilesAsync(trustDomain.Id, [root.Id, client.Id]);
        // The same list again is not a change.
        await TrustDomains().SetOfferedProfilesAsync(trustDomain.Id, [client.Id, root.Id]);

        await using var db = _dbFactory.CreateDbContext();
        var events = await db.AuditEvents.Where(e => e.Action == AuditActions.TrustDomainProfilesChanged)
            .OrderBy(e => e.Id).ToListAsync();
        events.Count.ShouldBe(2);
        events[0].Detail!.ShouldContain("No longer offered: Client.");
        events[1].Detail!.ShouldContain("Now offered: Client.");
        events[1].Detail!.ShouldContain("No longer offered: Server.");
        events.ShouldAllBe(e => e.TrustDomainId == trustDomain.Id);
    }

    [Fact]
    public async Task AnOperator_IssuesFromAProfileTheTrustDomainOffers_AndIsRefusedOneItDoesNot()
    {
        var lab = await SeedAsync();

        // A root, an intermediate under it and a certificate under that, all from offered profiles.
        var leaf = await Issuance().IssueCertificateAsync(Request(lab, lab.ClientId, lab.IntermediateCaId, "CN=offered"));
        leaf.Success.ShouldBeTrue(leaf.Error);

        await TrustDomains().SetOfferedProfilesAsync(lab.TrustDomainId, [lab.ServerId]);

        var refusedLeaf = await Issuance().IssueCertificateAsync(Request(lab, lab.ClientId, lab.IntermediateCaId, "CN=refused"));
        refusedLeaf.Success.ShouldBeFalse();
        refusedLeaf.Error.ShouldBe(NotOffered("Client"));

        var refusedIntermediate = await Issuance().IssueCertificateAsync(Request(lab, lab.IntermediateId, lab.RootCaId, "CN=Another intermediate"));
        refusedIntermediate.Error.ShouldBe(NotOffered("Intermediate"));

        var refusedRoot = await Issuance().IssueCertificateAsync(Request(lab, lab.RootId, null, "CN=Another root"));
        refusedRoot.Error.ShouldBe(NotOffered("Root"));

        // The profile that is still offered issues as before.
        var server = await Issuance().IssueCertificateAsync(Request(lab, lab.ServerId, lab.IntermediateCaId, "CN=still offered"));
        server.Success.ShouldBeTrue(server.Error);

        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.CountAsync()).ShouldBe(2);
        (await db.AuditEvents.CountAsync(e => e.Action == AuditActions.CertificateIssued && !e.Succeeded
            && e.Detail!.Contains("is not offered in Trust Domain 'Lab'"))).ShouldBe(3);
    }

    [Fact]
    public async Task ACsr_IsSignedFromAProfileTheTrustDomainOffers_AndRefusedFromOneItDoesNot()
    {
        var lab = await SeedAsync();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=csr.example.test", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        CsrIssuanceRequest FromCsr() => new()
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=csr.example.test"),
            IssuingCaCertificateId = lab.IntermediateCaId, ProfileId = lab.ClientId, TrustDomainId = lab.TrustDomainId, CsrPem = csr,
        };

        var issued = await Issuance().IssueCertificateFromCsrAsync(FromCsr());
        issued.Success.ShouldBeTrue(issued.Error);

        await TrustDomains().SetOfferedProfilesAsync(lab.TrustDomainId, [lab.RootId, lab.IntermediateId, lab.ServerId]);

        var refused = await Issuance().IssueCertificateFromCsrAsync(FromCsr());
        refused.Success.ShouldBeFalse();
        refused.Error.ShouldBe(NotOffered("Client"));
        refused.CertificatePem.ShouldBeNull();
    }

    [Fact]
    public async Task TheIssuingCasTrustDomain_MustOfferTheProfileToo()
    {
        var lab = await SeedAsync();
        var other = await TrustDomains().CreateAsync("Other", null, []);
        await TrustDomains().SetOfferedProfilesAsync(lab.TrustDomainId, [lab.RootId, lab.IntermediateId]);

        // Asked for in a trust domain that offers the profile, under a CA of one that does not.
        var result = await Issuance().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = lab.IntermediateCaId, ProfileId = lab.ClientId, TrustDomainId = other.Id,
            SubjectDn = "CN=across", PfxPassword = Password,
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldBe(NotOffered("Client"));
    }

    private static string NotOffered(string profile) =>
        $"Certificate Profile '{profile}' is not offered in Trust Domain 'Lab'. Add it in the trust domain's settings.";

    private async Task<List<string>> OfferedAsync(int trustDomainId)
    {
        await using var db = _dbFactory.CreateDbContext();
        return await TrustDomainProfiles.OfferedIn(db, trustDomainId).OrderBy(p => p.Name).Select(p => p.Name).ToListAsync();
    }

    private static CertificateProfile Profile(string name, CertificateType type) => new()
    {
        Name = name,
        CertificateType = type,
        KeyAlgorithm = "ECDSA",
        KeySize = 256,
        EcdsaCurve = "nistP256",
        ValidityDays = 365,
        IsBasicConstraintsCa = type is CertificateType.RootCa or CertificateType.IntermediateCa,
        KeyUsageFlags = (int)(type is CertificateType.RootCa or CertificateType.IntermediateCa
            ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign
            : X509KeyUsageFlags.DigitalSignature),
    };

    private CertificateIssuanceRequest Request(Lab lab, int profileId, int? issuingCaId, string subject) => new()
    {
        IssuingCaCertificateId = issuingCaId, ProfileId = profileId, TrustDomainId = lab.TrustDomainId,
        SubjectDn = subject, PfxPassword = Password,
    };

    private sealed record Lab(
        int TrustDomainId, int RootId, int IntermediateId, int ClientId, int ServerId, int RootCaId, int IntermediateCaId);

    /// <summary>Trust domain "Lab" with four profiles, all offered, and a root and an intermediate issued from them.</summary>
    private async Task<Lab> SeedAsync()
    {
        var root = await Profiles().SaveAsync(Profile("Root", CertificateType.RootCa));
        var intermediate = await Profiles().SaveAsync(Profile("Intermediate", CertificateType.IntermediateCa));
        var client = await Profiles().SaveAsync(Profile("Client", CertificateType.EndEntityClient));
        var server = await Profiles().SaveAsync(Profile("Server", CertificateType.EndEntityServer));
        var trustDomain = await TrustDomains().CreateAsync("Lab", null, []);
        var lab = new Lab(trustDomain.Id, root.Id, intermediate.Id, client.Id, server.Id, 0, 0);

        var rootCa = await Issuance().IssueCertificateAsync(Request(lab, root.Id, null, "CN=Lab Root"));
        rootCa.Success.ShouldBeTrue(rootCa.Error);
        var intermediateCa = await Issuance().IssueCertificateAsync(Request(lab, intermediate.Id, rootCa.EntityId, "CN=Lab Intermediate"));
        intermediateCa.Success.ShouldBeTrue(intermediateCa.Error);
        return lab with { RootCaId = rootCa.EntityId!.Value, IntermediateCaId = intermediateCa.EntityId!.Value };
    }
}
