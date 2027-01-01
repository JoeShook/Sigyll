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
using Shouldly;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.ViewModels;

namespace Sigyll.Signing.Tests;

public class CertificateManagementServiceTests
{
    private readonly IDbContextFactory<SigyllDbContext> _dbFactory = new TestDbContextFactory();
    private readonly ChainValidationService _chainValidator;
    private readonly CrlGenerationService _crlGenService;

    public CertificateManagementServiceTests()
    {
        var httpFactory = Substitute.For<IHttpClientFactory>();
        httpFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient());

        _chainValidator = new ChainValidationService(
            _dbFactory, TestOperators.Full,
            httpFactory,
            NullLogger<ChainValidationService>.Instance);

        _crlGenService = new CrlGenerationService(
            _dbFactory, TestOperators.Full,
            NullLogger<CrlGenerationService>.Instance,
            new LocalSigningProvider());
    }

    private CertificateManagementService CreateService() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateManagementService>.Instance,
            _chainValidator, _crlGenService);

    [Fact]
    public async Task RenameAsync_CaCertificate_UpdatesName()
    {
        var caId = await SeedCaCertificateAsync("Original Name");
        var service = CreateService();

        var result = await service.RenameAsync(caId, "CaCertificate", "New Name");

        result.Success.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);
        ca!.Name.ShouldBe("New Name");
    }

    [Fact]
    public async Task RenameAsync_IssuedCertificate_UpdatesName()
    {
        var (_, issuedId) = await SeedCaAndIssuedAsync();
        var service = CreateService();

        var result = await service.RenameAsync(issuedId, "IssuedCertificate", "Renamed Cert");

        result.Success.ShouldBeTrue();
    }

    [Fact]
    public async Task RenameAsync_EmptyName_ReturnsFail()
    {
        var caId = await SeedCaCertificateAsync("Some CA");
        var service = CreateService();

        var result = await service.RenameAsync(caId, "CaCertificate", "  ");

        result.Success.ShouldBeFalse();
    }

    [Fact]
    public async Task RenameAsync_NonexistentId_ReturnsFail()
    {
        var service = CreateService();

        var result = await service.RenameAsync(99999, "CaCertificate", "Name");

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("not found");
    }

    [Fact]
    public async Task SetAutoRenewAsync_TogglesFlag()
    {
        var caId = await SeedCaCertificateAsync("Auto CA");
        var service = CreateService();

        await service.SetAutoRenewAsync(caId, "CaCertificate", false);

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);
        ca!.AutoRenew.ShouldBeFalse();
    }

    [Fact]
    public async Task ArchiveAsync_CaCertificate_SetsFlags()
    {
        var caId = await SeedCaCertificateAsync("Archive Me");
        var service = CreateService();

        var result = await service.ArchiveAsync(caId, "CaCertificate");

        result.Success.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);
        ca!.IsArchived.ShouldBeTrue();
        ca.ArchivedAt.ShouldNotBeNull();
    }

    [Fact]
    public async Task ArchiveAsync_NonexistentId_ReturnsFail()
    {
        var service = CreateService();

        var result = await service.ArchiveAsync(99999, "CaCertificate");

        result.Success.ShouldBeFalse();
    }

    [Fact]
    public async Task DeleteAsync_CaWithChildren_Blocked()
    {
        var (caId, _) = await SeedCaAndIssuedAsync();
        var service = CreateService();

        var result = await service.DeleteAsync(caId, "CaCertificate");

        result.Success.ShouldBeFalse();
        result.Error.ShouldContain("issued cert");
    }

    [Fact]
    public async Task DeleteAsync_CaWithoutChildren_Succeeds()
    {
        var caId = await SeedCaCertificateAsync("Lone CA");
        var service = CreateService();

        var result = await service.DeleteAsync(caId, "CaCertificate");

        result.Success.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);
        ca.ShouldBeNull();
    }

    [Fact]
    public async Task DeleteAsync_ARevokedCaCertificate_StaysUntilItsIssuersCrlListsIt()
    {
        var rootId = await SeedCaCertificateAsync("Issuer", hasPrivateKey: true);
        var subId = await SeedCaCertificateAsync("Revoked Sub");
        string serial;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var sub = (await db.CaCertificates.FindAsync(subId))!;
            (sub.ParentId, sub.IsRevoked, sub.RevokedAt) = (rootId, true, DateTime.UtcNow);
            serial = sub.SerialNumber;
            await db.SaveChangesAsync();
        }
        var service = CreateService();

        var refused = await service.DeleteAsync(subId, "CaCertificate");
        refused.Success.ShouldBeFalse();
        refused.Error.ShouldContain("issuer's current CRL does not list it");

        await using (var db = _dbFactory.CreateDbContext())
        {
            db.Crls.Add(new Crl
            {
                CaCertificateId = rootId, CrlNumber = 1, SignatureValid = true, RawBytes = [1],
                ThisUpdate = DateTime.UtcNow, NextUpdate = DateTime.UtcNow.AddDays(7),
                Revocations = [new CertificateRevocation { RevokedCertSerialNumber = serial.ToLowerInvariant(), RevocationDate = DateTime.UtcNow }],
            });
            await db.SaveChangesAsync();
        }

        (await service.DeleteAsync(subId, "CaCertificate")).Success.ShouldBeTrue();
    }

    [Fact]
    public async Task DeleteAsync_ARevokedCaCertificate_WhoseIssuersCrlsAreNotMadeHere_Goes()
    {
        var rootId = await SeedCaCertificateAsync("Issuer Elsewhere");
        var subId = await SeedCaCertificateAsync("Revoked Elsewhere");
        await using (var db = _dbFactory.CreateDbContext())
        {
            var sub = (await db.CaCertificates.FindAsync(subId))!;
            (sub.ParentId, sub.IsRevoked, sub.RevokedAt) = (rootId, true, DateTime.UtcNow);
            await db.SaveChangesAsync();
        }

        (await CreateService().DeleteAsync(subId, "CaCertificate")).Success.ShouldBeTrue();
    }

    [Fact]
    public async Task DeleteAsync_ARemoteKeyAnotherCertificateUses_IsKeptUntilTheLastOneGoes()
    {
        var firstId = await SeedCaCertificateAsync("First");
        var secondId = await SeedCaCertificateAsync("Second");
        await using (var db = _dbFactory.CreateDbContext())
        {
            foreach (var ca in db.CaCertificates) ca.StoreProviderHint = "vault-transit:shared";
            await db.SaveChangesAsync();
        }
        var keys = Substitute.For<IRemoteKeyStore>();
        var service = new CertificateManagementService(_dbFactory, TestOperators.Full,
            NullLogger<CertificateManagementService>.Instance, _chainValidator, _crlGenService, remoteKeys: keys);

        (await service.DeleteAsync(firstId, "CaCertificate")).Success.ShouldBeTrue();
        await keys.DidNotReceiveWithAnyArgs().DestroyKeyAsync(default);

        (await service.DeleteAsync(secondId, "CaCertificate")).Success.ShouldBeTrue();
        await keys.Received(1).DestroyKeyAsync("vault-transit:shared", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DeleteAsync_IssuedCertificate_Succeeds()
    {
        var (_, issuedId) = await SeedCaAndIssuedAsync();
        var service = CreateService();
        await service.RevokeAsync(issuedId, "IssuedCertificate", 0);

        var result = await service.DeleteAsync(issuedId, "IssuedCertificate");

        result.Success.ShouldBeTrue();
    }

    [Fact]
    public async Task MoveAsync_CaCertificate_ChangesTrustDomain()
    {
        var caId = await SeedCaCertificateAsync("Mobile CA");
        int targetTrustDomainId;

        await using (var db = _dbFactory.CreateDbContext())
        {
            var target = new TrustDomain { Name = "Target", Enabled = true };
            db.TrustDomains.Add(target);
            await db.SaveChangesAsync();
            targetTrustDomainId = target.Id;
        }

        var service = CreateService();

        var result = await service.MoveAsync(caId, "CaCertificate", targetTrustDomainId);

        result.Success.ShouldBeTrue();

        await using var db2 = _dbFactory.CreateDbContext();
        var ca = await db2.CaCertificates.FindAsync(caId);
        ca!.TrustDomainId.ShouldBe(targetTrustDomainId);
        ca.ParentId.ShouldBeNull();
    }

    [Fact]
    public async Task MoveAsync_CaCertificate_TakesFulfilledRequestsForItsCertificatesAlong()
    {
        var (caId, issuedId) = await SeedCaAndIssuedAsync();
        int targetTrustDomainId, sourceTrustDomainId;

        await using (var db = _dbFactory.CreateDbContext())
        {
            sourceTrustDomainId = (await db.CaCertificates.FindAsync(caId))!.TrustDomainId;
            var target = new TrustDomain { Name = "Target", Enabled = true };
            db.TrustDomains.Add(target);
            await db.SaveChangesAsync();
            targetTrustDomainId = target.Id;
        }
        var issuedRequestId = await SeedRequestAsync(sourceTrustDomainId, ExternalRequestStatus.Fulfilled, "IssuedCertificate", issuedId);
        var caRequestId = await SeedRequestAsync(sourceTrustDomainId, ExternalRequestStatus.Fulfilled, "CaCertificate", caId);
        var pendingRequestId = await SeedRequestAsync(sourceTrustDomainId, ExternalRequestStatus.Pending, null, null);

        (await CreateService().MoveAsync(caId, "CaCertificate", targetTrustDomainId)).Success.ShouldBeTrue();

        await using var db2 = _dbFactory.CreateDbContext();
        (await db2.ExternalCertificateRequests.FindAsync(issuedRequestId))!.TrustDomainId.ShouldBe(targetTrustDomainId);
        (await db2.ExternalCertificateRequests.FindAsync(caRequestId))!.TrustDomainId.ShouldBe(targetTrustDomainId);
        (await db2.ExternalCertificateRequests.FindAsync(pendingRequestId))!.TrustDomainId.ShouldBe(sourceTrustDomainId);
    }

    [Fact]
    public async Task MoveAsync_IssuedCertificate_GoesOnlyToItsIssuer_AndTakesItsFulfilledRequestAlong()
    {
        var (caId, issuedId) = await SeedCaAndIssuedAsync();
        int targetTrustDomainId, sourceTrustDomainId;

        await using (var db = _dbFactory.CreateDbContext())
        {
            sourceTrustDomainId = (await db.CaCertificates.FindAsync(caId))!.TrustDomainId;
            var target = new TrustDomain { Name = "Target", Enabled = true };
            db.TrustDomains.Add(target);
            await db.SaveChangesAsync();
            targetTrustDomainId = target.Id;
        }
        await SeedCaCertificateInAsync("Target CA", targetTrustDomainId);
        var requestId = await SeedRequestAsync(sourceTrustDomainId, ExternalRequestStatus.Fulfilled, "IssuedCertificate", issuedId);

        // The only CA there did not issue it: another name and another key.
        var refused = await CreateService().MoveAsync(issuedId, "IssuedCertificate", targetTrustDomainId);
        refused.Success.ShouldBeFalse();
        refused.Error.ShouldBe("The target trust domain has no CA that issued this certificate. Move its issuing CA instead.");
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.IssuedCertificates.FindAsync(issuedId))!.IssuingCaCertificateId.ShouldBe(caId);
            (await db.ExternalCertificateRequests.FindAsync(requestId))!.TrustDomainId.ShouldBe(sourceTrustDomainId);
        }

        // Its issuer, as another CA certificate with the same name and key, is.
        int issuerThereId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var here = SelfSignedCa("CN=Issuer", issuerKey);
            using var there = SelfSignedCa("CN=Issuer", issuerKey);
            using var leaf = new CertificateRequest("CN=Leaf", issuerKey, HashAlgorithmName.SHA256)
                .Create(here, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1), [1, 2, 3]);
            (await db.IssuedCertificates.FindAsync(issuedId))!.X509CertificatePem = leaf.ExportCertificatePem();
            var issuerThere = new CaCertificate
            {
                TrustDomainId = targetTrustDomainId, Name = "Issuer", Subject = there.Subject, Thumbprint = there.Thumbprint, SerialNumber = there.SerialNumber,
                X509CertificatePem = there.ExportCertificatePem(), KeyAlgorithm = "ECDSA", KeySize = 256, NotBefore = there.NotBefore, NotAfter = there.NotAfter,
            };
            db.CaCertificates.Add(issuerThere);
            await db.SaveChangesAsync();
            issuerThereId = issuerThere.Id;
        }
        (await CreateService().MoveAsync(issuedId, "IssuedCertificate", targetTrustDomainId)).Success.ShouldBeTrue();

        await using var db2 = _dbFactory.CreateDbContext();
        (await db2.IssuedCertificates.FindAsync(issuedId))!.IssuingCaCertificateId.ShouldBe(issuerThereId);
        (await db2.ExternalCertificateRequests.FindAsync(requestId))!.TrustDomainId.ShouldBe(targetTrustDomainId);
    }

    private static X509Certificate2 SelfSignedCa(string subject, ECDsa key)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private async Task<int> SeedRequestAsync(int trustDomainId, ExternalRequestStatus status, string? entityType, int? certificateId)
    {
        await using var db = _dbFactory.CreateDbContext();
        var request = new ExternalCertificateRequest
        {
            TrustDomainId = trustDomainId,
            Name = "Request",
            SubjectDn = "CN=Request",
            Status = status,
            FulfilledEntityType = entityType,
            FulfilledCertificateId = certificateId
        };
        db.ExternalCertificateRequests.Add(request);
        await db.SaveChangesAsync();
        return request.Id;
    }

    private async Task SeedCaCertificateInAsync(string name, int trustDomainId)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

        await using var db = _dbFactory.CreateDbContext();
        db.CaCertificates.Add(new CaCertificate
        {
            TrustDomainId = trustDomainId,
            Name = name,
            Subject = $"CN={name}",
            X509CertificatePem = cert.ExportCertificatePem(),
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = cert.NotBefore,
            NotAfter = cert.NotAfter
        });
        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task RevokeAsync_CaCertificate_SetsRevokedFlags()
    {
        var caId = await SeedCaCertificateAsync("Revoke Me");
        var service = CreateService();

        var result = await service.RevokeAsync(caId, "CaCertificate", 1);

        result.Success.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);
        ca!.IsRevoked.ShouldBeTrue();
        ca.RevokedAt.ShouldNotBeNull();
        ca.RevocationReason.ShouldBe(1);
    }

    [Fact]
    public async Task GetNodeDetailsAsync_CaCertificate_ReturnsDetails()
    {
        var caId = await SeedCaCertificateAsync("Detail CA", hasPrivateKey: true);
        var service = CreateService();

        var details = await service.GetNodeDetailsAsync(caId, "CaCertificate");

        details.Pem.ShouldNotBeNullOrEmpty();
        details.HasPrivateKey.ShouldBeTrue();
        details.AutoRenew.ShouldBeTrue();
    }

    [Fact]
    public async Task GetTrustDomainTreeAsync_BuildsTree()
    {
        var (caId, _) = await SeedCaAndIssuedAsync();
        var service = CreateService();

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);

        var treeData = await service.GetTrustDomainTreeAsync(ca!.TrustDomainId);

        treeData.TrustDomainName.ShouldBe("Test TrustDomain");
        treeData.TreeNodes.ShouldHaveSingleItem();
        treeData.TreeNodes[0].EntityType.ShouldBe("CaCertificate");
        treeData.TreeNodes[0].Children.Where(c => c.EntityType == "IssuedCertificate").ShouldHaveSingleItem();
    }

    [Fact]
    public async Task The_tree_and_the_details_name_the_profile_each_certificate_was_made_with()
    {
        var (caId, issuedId) = await SeedCaAndIssuedAsync();
        int trustDomainId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var ca = (await db.CaCertificates.FindAsync(caId))!;
            var issued = (await db.IssuedCertificates.FindAsync(issuedId))!;
            trustDomainId = ca.TrustDomainId;
            ca.Profile = new CertificateProfile { Name = "Root CA (lab)", CertificateType = CertificateType.RootCa };
            issued.Profile = new CertificateProfile { Name = "Lab client", CertificateType = CertificateType.EndEntityClient };
            await db.SaveChangesAsync();
        }
        var service = CreateService();

        var caNode = (await service.GetTrustDomainTreeAsync(trustDomainId)).TreeNodes.ShouldHaveSingleItem();
        caNode.ProfileName.ShouldBe("Root CA (lab)");
        caNode.Children.Single(c => c.EntityType == "IssuedCertificate").ProfileName.ShouldBe("Lab client");
        (await service.GetNodeDetailsAsync(caId, "CaCertificate")).ProfileName.ShouldBe("Root CA (lab)");
        (await service.GetNodeDetailsAsync(issuedId, "IssuedCertificate")).ProfileName.ShouldBe("Lab client");

        // The name is the one the profile has now, and a certificate whose profile is gone has none on record.
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Name == "Lab client")).Name = "Lab client, renamed";
            (await db.CaCertificates.FindAsync(caId))!.ProfileId = null;
            await db.SaveChangesAsync();
        }
        caNode = (await service.GetTrustDomainTreeAsync(trustDomainId)).TreeNodes.ShouldHaveSingleItem();
        caNode.ProfileName.ShouldBeNull();
        caNode.Children.Single(c => c.EntityType == "IssuedCertificate").ProfileName.ShouldBe("Lab client, renamed");
        (await service.GetNodeDetailsAsync(caId, "CaCertificate")).ProfileName.ShouldBeNull();
        (await service.GetNodeDetailsAsync(issuedId, "IssuedCertificate")).ProfileName.ShouldBe("Lab client, renamed");
    }

    [Fact]
    public async Task The_tree_says_which_certificates_are_left_to_expire()
    {
        var (caId, issuedId) = await SeedCaAndIssuedAsync();
        var service = CreateService();
        await service.SetAutoRenewAsync(issuedId, "IssuedCertificate", false);

        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.FindAsync(caId);
        var treeData = await service.GetTrustDomainTreeAsync(ca!.TrustDomainId);

        var caNode = treeData.TreeNodes.ShouldHaveSingleItem();
        caNode.LeftToExpire.ShouldBeFalse();
        caNode.Children.Single(c => c.EntityType == "IssuedCertificate").LeftToExpire.ShouldBeTrue();
    }

    [Fact]
    public void DeriveStatus_Expired_ReturnsExpired()
    {
        var status = CertificateManagementService.DeriveStatus(
            "AABB", DateTime.UtcNow.AddDays(-1), false, new());

        status.ShouldBe(CertificateStatus.Expired);
    }

    [Fact]
    public void DeriveStatus_Revoked_ReturnsRevoked()
    {
        var status = CertificateManagementService.DeriveStatus(
            "AABB", DateTime.UtcNow.AddYears(1), true, new());

        status.ShouldBe(CertificateStatus.Revoked);
    }

    [Fact]
    public void DeriveStatus_ExpiringSoon_ReturnsExpiring()
    {
        var status = CertificateManagementService.DeriveStatus(
            "AABB", DateTime.UtcNow.AddDays(15), false, new());

        status.ShouldBe(CertificateStatus.Expiring);
    }

    [Fact]
    public void DeriveStatus_Valid_ReturnsValid()
    {
        var status = CertificateManagementService.DeriveStatus(
            "AABB", DateTime.UtcNow.AddYears(1), false, new());

        status.ShouldBe(CertificateStatus.Valid);
    }

    #region Helpers

    private async Task<int> SeedCaCertificateAsync(string name, bool hasPrivateKey = false)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

        await using var db = _dbFactory.CreateDbContext();

        var trustDomain = await db.TrustDomains.FirstOrDefaultAsync();
        if (trustDomain == null)
        {
            trustDomain = new TrustDomain { Name = "Test TrustDomain", Enabled = true };
            db.TrustDomains.Add(trustDomain);
            await db.SaveChangesAsync();
        }

        var ca = new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            Name = name,
            Subject = $"CN={name}",
            X509CertificatePem = cert.ExportCertificatePem(),
            EncryptedPfxBytes = hasPrivateKey ? cert.Export(X509ContentType.Pkcs12, "test") : null,
            PfxPassword = hasPrivateKey ? "test" : null,
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = cert.NotBefore,
            NotAfter = cert.NotAfter
        };

        db.CaCertificates.Add(ca);
        await db.SaveChangesAsync();
        return ca.Id;
    }

    private async Task<(int CaId, int IssuedId)> SeedCaAndIssuedAsync()
    {
        using var rsa = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var caCert = caReq.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

        using var issuedRsa = RSA.Create(2048);
        var issuedReq = new CertificateRequest("CN=Issued Cert", issuedRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var issuedCert = issuedReq.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));

        await using var db = _dbFactory.CreateDbContext();

        var trustDomain = new TrustDomain { Name = "Test TrustDomain", Enabled = true };
        db.TrustDomains.Add(trustDomain);
        await db.SaveChangesAsync();

        var ca = new CaCertificate
        {
            TrustDomainId = trustDomain.Id,
            Name = "Test CA",
            Subject = "CN=Test CA",
            X509CertificatePem = caCert.ExportCertificatePem(),
            Thumbprint = caCert.Thumbprint,
            SerialNumber = caCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = caCert.NotBefore,
            NotAfter = caCert.NotAfter
        };
        db.CaCertificates.Add(ca);
        await db.SaveChangesAsync();

        var issued = new IssuedCertificate
        {
            IssuingCaCertificateId = ca.Id,
            Name = "Issued Cert",
            Subject = "CN=Issued Cert",
            X509CertificatePem = issuedCert.ExportCertificatePem(),
            Thumbprint = issuedCert.Thumbprint,
            SerialNumber = issuedCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = issuedCert.NotBefore,
            NotAfter = issuedCert.NotAfter
        };
        db.IssuedCertificates.Add(issued);
        await db.SaveChangesAsync();

        return (ca.Id, issued.Id);
    }

    #endregion
}
