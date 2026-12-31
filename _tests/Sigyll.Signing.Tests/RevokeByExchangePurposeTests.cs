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
using Microsoft.Extensions.Options;
using NSubstitute;
using Sigyll.Contracts;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using Xunit;

namespace Sigyll.Signing.Tests;

public class RevokeByExchangePurposeTests
{
    private const string Org = "org_clinic";

    private readonly IDbContextFactory<SigyllDbContext> _dbFactory = new TestDbContextFactory();

    private CertificateManagementService CreateService(IOperatorContext operatorContext)
    {
        var httpFactory = Substitute.For<IHttpClientFactory>();
        httpFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient());
        var chain = new ChainValidationService(_dbFactory, operatorContext, httpFactory,
            NullLogger<ChainValidationService>.Instance);
        var crl = new CrlGenerationService(_dbFactory, operatorContext,
            NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider());
        return new CertificateManagementService(_dbFactory, operatorContext,
            NullLogger<CertificateManagementService>.Instance, chain, crl);
    }

    [Fact]
    public async Task RevokesOnlyCertificatesCarryingTheExchangePurpose_AndPublishesACrl()
    {
        var caId = await SeedCaAsync(queryParameter: "purpose-param");
        var treatment = await SeedIssuedAsync(caId, "urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#T-TRTMNT");
        var queryForm = await SeedIssuedAsync(caId, "https://fhir.example.org/r4?purpose-param=T-TRTMNT");
        var payment = await SeedIssuedAsync(caId, "urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#T-PYMNT");
        var ambiguous = await SeedIssuedAsync(caId, "https://fhir.example.org/T-PYMNT#T-TRTMNT");

        var ra = TestOperators.As(OperatorIdentity.System("ra-client", Permission.IssueFromRa, Permission.RevokeFromRa));
        var result = await CreateService(ra).RevokeByExchangePurposeAsync(
            [treatment.ToLowerInvariant(), queryForm, payment, ambiguous, "DEADBEEF"], "T-TRTMNT", Org, "Example Clinic (organization 7)", "ra@example.test");

        result.Success.ShouldBeTrue();
        result.Revoked.Order().ShouldBe(new[] { treatment, queryForm }.Order());
        result.Skipped.Keys.Order().ShouldBe(new[] { payment, ambiguous, "DEADBEEF" }.Order());
        result.Skipped[ambiguous].ShouldContain("ambiguous");
        result.CrlErrors.ShouldBeEmpty();

        await using var db = _dbFactory.CreateDbContext();
        var certs = await db.IssuedCertificates.ToListAsync();
        certs.Single(c => c.SerialNumber == ambiguous).IsRevoked.ShouldBeFalse();
        foreach (var c in certs.Where(c => c.SerialNumber != payment && c.SerialNumber != ambiguous))
        {
            c.IsRevoked.ShouldBeTrue();
            c.RevocationReason.ShouldBe((int)X509RevocationReason.PrivilegeWithdrawn);
        }
        certs.Single(c => c.SerialNumber == payment).IsRevoked.ShouldBeFalse();

        (await db.Crls.CountAsync(c => c.CaCertificateId == caId)).ShouldBe(1);

        var events = await db.AuditEvents.ToListAsync();
        events.Count(e => e.Action == AuditActions.CertificateRevoked).ShouldBe(2);
        var summary = events.Single(e => e.Action == AuditActions.CertificatesRevokedByExchangePurpose);
        summary.Actor.ShouldBe("ra-client");
        summary.Detail!.ShouldContain("T-TRTMNT");
        summary.Detail.ShouldContain("Example Clinic");
        summary.Detail.ShouldContain("ra@example.test");
        events.ShouldContain(e => e.Action == AuditActions.CrlGenerated);
    }

    [Fact]
    public async Task ACertificateIsReadByItsOwnTrustDomainsSettings_AndNotAtAllWhereTefcaIsNotAdopted()
    {
        var named = await SeedCaAsync(queryParameter: "purpose-param", name: "Named");
        var unnamed = await SeedCaAsync(name: "Unnamed");
        var plain = await SeedCaAsync(tefca: false, name: "Plain");
        const string queryForm = "https://fhir.example.org/r4?purpose-param=T-TRTMNT";
        var inNamed = await SeedIssuedAsync(named, queryForm);
        var inUnnamed = await SeedIssuedAsync(unnamed, queryForm);
        var inPlainQuery = await SeedIssuedAsync(plain, queryForm);
        var inPlainFragment = await SeedIssuedAsync(plain, "urn:oid:1.2.3#T-TRTMNT");

        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync(
            [inNamed, inUnnamed, inPlainQuery, inPlainFragment], "T-TRTMNT", Org, "org", "ra");

        result.Revoked.ShouldBe([inNamed]);
        result.Skipped[inUnnamed].ShouldBe("No SAN carries T-TRTMNT.");
        const string notAdopted = "Its trust domain has not adopted the TEFCA framework, so its names carry no exchange purpose.";
        result.Skipped[inPlainQuery].ShouldBe(notAdopted);
        result.Skipped[inPlainFragment].ShouldBe(notAdopted);

        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.Where(c => c.IsRevoked).Select(c => c.SerialNumber).ToListAsync()).ShouldBe([inNamed]);
        (await db.Crls.Select(c => c.CaCertificateId).ToListAsync()).ShouldBe([named]);
    }

    [Fact]
    public async Task WhereTheTefcaSettingsCannotBeRead_TheCertificateIsSkipped_AndTheReasonSaysSo()
    {
        var caId = await SeedCaAsync(name: "Broken");
        var serial = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT");
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.TrustDomainFrameworks.SingleAsync()).Settings = """{"aSettingFromANewerSigyll":true}""";
            await db.SaveChangesAsync();
        }

        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync([serial], "T-TRTMNT", Org, "org", "ra");

        result.Revoked.ShouldBeEmpty();
        // Not "has not adopted TEFCA": the certificate may well carry the purpose, and someone has to act.
        result.Skipped[serial].ShouldStartWith("Its names could not be read for an exchange purpose, so it is not revoked. The settings of the TEFCA framework cannot be read.");
    }

    [Fact]
    public async Task AlreadyRevokedCertificatesAreSkipped()
    {
        var caId = await SeedCaAsync();
        var serial = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT", revoked: true);

        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync(
            [serial], "T-TRTMNT", Org, "org", "ra");

        result.Revoked.ShouldBeEmpty();
        result.Skipped[serial].ShouldBe("Already revoked.");
        await using var db = _dbFactory.CreateDbContext();
        (await db.Crls.CountAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task ACertificateThePortalDidNotAskFor_IsLeftToAnOperator()
    {
        var caId = await SeedCaAsync();
        var serial = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT", throughRa: false);

        var ra = TestOperators.As(OperatorIdentity.System("ra-client", Permission.IssueFromRa, Permission.RevokeFromRa));
        var result = await CreateService(ra).RevokeByExchangePurposeAsync([serial], "T-TRTMNT", Org, "org", "ra");

        result.Revoked.ShouldBeEmpty();
        result.Skipped[serial].ShouldBe("It was not issued through the portal; an operator can revoke it.");
    }

    [Fact]
    public async Task ACertificateOfAnotherOrganization_IsLeftAlone_WhoeverSaysItIsThisOnes()
    {
        var caId = await SeedCaAsync();
        var own = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT");
        var others = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT", organization: "org_other");

        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync([own, others], "T-TRTMNT", Org, "org", "ra");

        result.Revoked.ShouldBe([own]);
        result.RevokedWithoutOrganization.ShouldBeEmpty();
        result.Skipped.ShouldHaveSingleItem().ShouldBe(new(others, "It was issued for another organization."));
        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.Where(c => c.IsRevoked).Select(c => c.SerialNumber).ToListAsync()).ShouldBe([own]);
        (await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificatesRevokedByExchangePurpose))
            .Detail!.ShouldContain(Org);
    }

    [Fact]
    public async Task ACertificateFromBeforeTheOrganizationWasKept_IsRevokedOnThePortalsWord_AndSaidToBe()
    {
        var caId = await SeedCaAsync();
        var own = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT");
        var older = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT", organization: null);

        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync([own, older], "T-TRTMNT", Org, "org", "ra");

        result.Revoked.Order().ShouldBe(new[] { own, older }.Order());
        result.RevokedWithoutOrganization.ShouldBe([older]);
        await using var db = _dbFactory.CreateDbContext();
        (await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.CertificatesRevokedByExchangePurpose))
            .Detail!.ShouldContain($"1 of them with no organization on record, so on the portal's word that they are its: {older}.");
    }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    public async Task ARevocationThatDoesNotSayWhichOrganization_IsRefused(string? organization)
    {
        var caId = await SeedCaAsync();
        var serial = await SeedIssuedAsync(caId, "urn:oid:1.2.3#T-TRTMNT", organization: null);

        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync([serial], "T-TRTMNT", organization, "org", "ra");

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("organizationId");
        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.SingleAsync()).IsRevoked.ShouldBeFalse();
    }

    [Fact]
    public async Task RejectsSomethingThatIsNotAnExchangePurpose()
    {
        var result = await CreateService(TestOperators.Full).RevokeByExchangePurposeAsync(
            ["01"], "treatment", Org, "org", "ra");

        result.Success.ShouldBeFalse();
    }

    [Fact]
    public async Task TheRaClientMayNotUseOrdinaryRevocation()
    {
        var caId = await SeedCaAsync();
        var ra = TestOperators.As(OperatorIdentity.System("ra-client", Permission.IssueFromRa, Permission.RevokeFromRa));

        await Should.ThrowAsync<OperatorAccessDeniedException>(
            () => CreateService(ra).RevokeAsync(caId, "CaCertificate", 1));
    }

    /// <summary>A CA in a trust domain of its own, which adopted TEFCA unless told otherwise.</summary>
    private async Task<int> SeedCaAsync(bool tefca = true, string? queryParameter = null, string name = "XP")
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=XP Test CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        await using var db = _dbFactory.CreateDbContext();
        var trustDomain = new TrustDomain { Name = name, Enabled = true };
        if (tefca)
            trustDomain.Frameworks.Add(new TrustDomainFramework
            {
                FrameworkId = TefcaFramework.FrameworkId, AdoptedBy = "test",
                Settings = TefcaFramework.Write(new TefcaFrameworkSettings { ExchangePurposeQueryParameter = queryParameter }),
            });
        db.TrustDomains.Add(trustDomain);
        await db.SaveChangesAsync();

        var ca = new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            Name = "XP Test CA",
            Subject = cert.Subject,
            X509CertificatePem = cert.ExportCertificatePem(),
            EncryptedPfxBytes = cert.Export(X509ContentType.Pkcs12, "test"),
            PfxPassword = "test",
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
        };
        db.CaCertificates.Add(ca);
        await db.SaveChangesAsync();
        return ca.Id;
    }

    private async Task<string> SeedIssuedAsync(int caId, string sanUri, bool revoked = false, bool throughRa = true, string? organization = Org)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(sanUri));
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Add(new IssuedCertificate
        {
            IssuingCaCertificateId = caId,
            Name = $"client-{cert.SerialNumber}",
            Subject = cert.Subject,
            SubjectAltNames = $"Uri:{sanUri}",
            X509CertificatePem = cert.ExportCertificatePem(),
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            IsRevoked = revoked,
            RevokedAt = revoked ? DateTime.UtcNow : null,
            RevocationReason = revoked ? 1 : 0,
            IssuedThroughRa = throughRa,
            RaOrganizationId = organization,
        });
        await db.SaveChangesAsync();
        return cert.SerialNumber;
    }
}
