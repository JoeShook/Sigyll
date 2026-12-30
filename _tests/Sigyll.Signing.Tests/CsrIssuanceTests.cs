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
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.ViewModels;
using Xunit;

namespace Sigyll.Signing.Tests;

public class CsrIssuanceTests
{
    private readonly TestDbContextFactory _dbFactory = new();

    private CertificateIssuanceService CreateService() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance);

    [Fact]
    public async Task IssueFromCsr_UsesCsrPublicKey_AndStoresNoPrivateKey()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        using var subjectKey = RSA.Create(2048);
        var csrPem = BuildCsrPem(subjectKey, "CN=api.example.com");

        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.Validated("api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = csrPem,
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
        });

        result.Success.ShouldBeTrue(result.Error);
        result.CertificatePem.ShouldNotBeNullOrEmpty();
        result.ChainPem.ShouldNotBeNullOrEmpty();

        using var issued = X509Certificate2.CreateFromPem(result.CertificatePem);
        using var issuedKey = issued.GetRSAPublicKey()!;
        // The issued cert must carry the public key from the CSR (the requester holds the private key).
        Convert.ToBase64String(issuedKey.ExportSubjectPublicKeyInfo())
            .ShouldBe(Convert.ToBase64String(subjectKey.ExportSubjectPublicKeyInfo()));

        // No private key is persisted for portal-issued certs.
        await using var db = _dbFactory.CreateDbContext();
        var entity = await db.IssuedCertificates.FindAsync(result.EntityId);
        entity!.EncryptedPfxBytes.ShouldBeNull();
    }

    [Fact]
    public async Task IssueFromCsr_AppliesProfileEku()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        using var subjectKey = RSA.Create(2048);
        var csrPem = BuildCsrPem(subjectKey, "CN=eku.example.com");

        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.Validated("eku.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = csrPem,
            SubjectAltNames = [new SanEntry(SanType.Dns, "eku.example.com")],
        });

        result.Success.ShouldBeTrue(result.Error);
        using var issued = X509Certificate2.CreateFromPem(result.CertificatePem!);
        var eku = issued.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();
        eku.ShouldNotBeNull();
        eku!.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value)
            .ShouldContain("1.3.6.1.5.5.7.3.1"); // serverAuth
    }

    [Fact]
    public async Task IssueFromCsr_RejectsCaProfile()
    {
        var (caId, _, trustDomainId) = await SeedAsync();
        await using var db = _dbFactory.CreateDbContext();
        var caProfile = new CertificateProfile
        {
            Name = "Root CA", CertificateType = CertificateType.RootCa, KeyAlgorithm = "RSA", KeySize = 4096,
        };
        db.CertificateProfiles.Add(caProfile);
        await db.SaveChangesAsync();

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=nope"),
            IssuingCaCertificateId = caId,
            ProfileId = caProfile.Id,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=nope"),
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("end-entity");
    }

    [Fact]
    public async Task IssueFromCsr_ProfileRequiresDnsSan_MissingSan_Fails()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        await SetProfileSanTypesAsync(profileId, "DNS");

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames = [],
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("requires a Subject Alternative Name");
        result.Error.ShouldContain("DNS");
    }

    [Fact]
    public async Task IssueFromCsr_ProfileRequiresDnsSan_SanProvided_Succeeds()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        await SetProfileSanTypesAsync(profileId, "DNS");

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.Validated("api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
        });

        result.Success.ShouldBeTrue(result.Error);
    }

    [Fact]
    public async Task Issue_ProfileRequiresDnsSan_MissingSan_Fails()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        await SetProfileSanTypesAsync(profileId, "DNS");

        var result = await CreateService().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            SubjectDn = "CN=api.example.com",
            CertificateName = "api",
            PfxPassword = "test-password",
            SubjectAltNames = [new SanEntry(SanType.Uri, "https://api.example.com")],
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("requires a Subject Alternative Name");
        result.Error.ShouldContain("DNS");
    }

    [Fact]
    public async Task IssueFromCsr_DnsSanWithPort_Fails()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com:8443")],
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("port");
    }

    [Fact]
    public async Task IssueFromCsr_NpiSan_IsEncodedAsOtherNameAndStored()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames =
            [
                new SanEntry(SanType.Dns, "api.example.com"),
                new SanEntry(SanType.Npi, "1234567893"),
            ],
        });

        result.Success.ShouldBeTrue(result.Error);
        using var issued = X509Certificate2.CreateFromPem(result.CertificatePem!);
        CsrGenerationService.ExtractSubjectAltNames(issued).ShouldBe(
        [
            new SanEntry(SanType.Dns, "api.example.com"),
            new SanEntry(SanType.Npi, "1234567893"),
        ]);

        await using var db = _dbFactory.CreateDbContext();
        var entity = await db.IssuedCertificates.FindAsync(result.EntityId);
        entity!.SubjectAltNames.ShouldBe("Dns:api.example.com;Npi:1234567893");
    }

    [Fact]
    public async Task IssueFromCsr_NpiWithBadCheckDigit_IsRejected()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames =
            [
                new SanEntry(SanType.Dns, "api.example.com"),
                new SanEntry(SanType.Npi, "1234567890"),
            ],
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("check digit");
    }

    [Fact]
    public async Task IssueFromCsr_FirstIssuance_IsVersion1WithNoLineage()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.Validated("api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
        });

        result.Success.ShouldBeTrue(result.Error);

        await using var db = _dbFactory.CreateDbContext();
        var entity = await db.IssuedCertificates.FindAsync(result.EntityId);
        entity!.Version.ShouldBe(1);
        entity.RenewalOfId.ShouldBeNull();
    }

    [Fact]
    public async Task IssueFromCsr_Renewal_IncrementsVersionAndLinksPredecessor()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        var service = CreateService();

        using var firstKey = RSA.Create(2048);
        var first = await service.IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(firstKey, "CN=api.example.com"),
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
        });
        first.Success.ShouldBeTrue(first.Error);

        using var secondKey = RSA.Create(2048);
        var second = await service.IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.StaffApprovedFor("CN=api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(secondKey, "CN=api.example.com"),
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
            RenewalOfCertificateId = first.EntityId,
        });
        second.Success.ShouldBeTrue(second.Error);

        await using var db = _dbFactory.CreateDbContext();
        var entity = await db.IssuedCertificates.FindAsync(second.EntityId);
        entity!.Version.ShouldBe(2);
        entity.RenewalOfId.ShouldBe(first.EntityId);
    }

    [Fact]
    public async Task IssueFromCsr_RenewalOfNonexistentCert_Fails()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();

        using var subjectKey = RSA.Create(2048);
        var result = await CreateService().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            Evidence = TestEvidence.Validated("api.example.com"),
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            CsrPem = BuildCsrPem(subjectKey, "CN=api.example.com"),
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
            RenewalOfCertificateId = 99999,
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("predecessor");
    }

    [Fact]
    public async Task Issue_Renewal_IncrementsVersionAndLinksPredecessor()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();
        var service = CreateService();

        var first = await service.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            SubjectDn = "CN=api.example.com",
            CertificateName = "api",
            PfxPassword = "test-password",
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
        });
        first.Success.ShouldBeTrue(first.Error);

        var second = await service.IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            SubjectDn = "CN=api.example.com",
            CertificateName = "api (2)",
            PfxPassword = "test-password",
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
            RenewalOfCertificateId = first.EntityId,
        });
        second.Success.ShouldBeTrue(second.Error);

        await using var db = _dbFactory.CreateDbContext();
        var entity = await db.IssuedCertificates.FindAsync(second.EntityId);
        entity!.Version.ShouldBe(2);
        entity.RenewalOfId.ShouldBe(first.EntityId);

        var firstEntity = await db.IssuedCertificates.FindAsync(first.EntityId);
        firstEntity!.Version.ShouldBe(1);
        firstEntity.RenewalOfId.ShouldBeNull();
    }

    [Fact]
    public async Task Issue_AcceptsOpenSslEmailAddressInSubject()
    {
        var (caId, profileId, trustDomainId) = await SeedAsync();

        var result = await CreateService().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = caId,
            ProfileId = profileId,
            TrustDomainId = trustDomainId,
            SubjectDn = "C=US, O=pharmacysystem, CN=api.example.com, emailAddress=api@example.com",
            CertificateName = "api",
            PfxPassword = "test-password",
            SubjectAltNames = [new SanEntry(SanType.Dns, "api.example.com")],
        });
        result.Success.ShouldBeTrue(result.Error);

        await using var db = _dbFactory.CreateDbContext();
        var entity = await db.IssuedCertificates.FindAsync(result.EntityId);
        using var cert = X509Certificate2.CreateFromPem(entity!.X509CertificatePem);
        cert.SubjectName.EnumerateRelativeDistinguishedNames()
            .Single(r => r.GetSingleElementType().Value == "1.2.840.113549.1.9.1")
            .GetSingleElementValue().ShouldBe("api@example.com");
    }

    private async Task SetProfileSanTypesAsync(int profileId, string sanTypes)
    {
        await using var db = _dbFactory.CreateDbContext();
        var profile = await db.CertificateProfiles.FindAsync(profileId);
        profile!.SubjectAltNameTypes = sanTypes;
        await db.SaveChangesAsync();
    }

    private static string BuildCsrPem(RSA key, string subjectDn)
    {
        var req = new CertificateRequest(subjectDn, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.CreateSigningRequestPem();
    }

    private async Task<(int caId, int profileId, int trustDomainId)> SeedAsync()
    {
        await using var db = _dbFactory.CreateDbContext();

        var trustDomain = new TrustDomain { Name = "Test TD", Enabled = true };
        db.TrustDomains.Add(trustDomain);

        var profile = new CertificateProfile
        {
            Name = "SSL Server",
            CertificateType = CertificateType.EndEntityServer,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            ValidityDays = 365,
            KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
            IsKeyUsageCritical = true,
            ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.1",
            HashAlgorithm = "SHA256",
            AllowAutoIssue = true,
        };
        db.CertificateProfiles.Add(profile);

        // Self-signed issuing CA with a local private key (PFX).
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test Issuing CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var caCert = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        var ca = new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            Name = "Test Issuing CA",
            Subject = "CN=Test Issuing CA",
            X509CertificatePem = caCert.ExportCertificatePem(),
            EncryptedPfxBytes = caCert.Export(X509ContentType.Pkcs12, "test"),
            PfxPassword = "test",
            Thumbprint = caCert.Thumbprint,
            SerialNumber = caCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = caCert.NotBefore,
            NotAfter = caCert.NotAfter,
        };
        db.CaCertificates.Add(ca);

        await db.SaveChangesAsync();
        return (ca.Id, profile.Id, trustDomain.Id);
    }
}
