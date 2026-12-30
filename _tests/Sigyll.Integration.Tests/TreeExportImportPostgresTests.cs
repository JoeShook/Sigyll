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
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Transfer;

namespace Sigyll.Integration.Tests;

/// <summary>
/// An export is written to and read back from PostgreSQL: the whole tree in one save, with its dates, its
/// encrypted key passwords and the links between its rows.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class TreeExportImportPostgresTests(SigyllApp app)
{
    private const string ExportPassword = "a long export password";
    private const string StoredPassword = "the stored p12 password";

    [Fact]
    public async Task ATrustDomain_ExportedThenRemoved_IsImportedAsItWas()
    {
        var name = $"Export {Guid.NewGuid():N}";
        var profileName = $"Export profile {Guid.NewGuid():N}";

        await app.WithServicesAsync(async services =>
        {
            var dbFactory = services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
            var operatorContext = new OperatorContext();
            operatorContext.RunAs(OperatorIdentity.System("test", Enum.GetValues<Permission>()));

            int trustDomainId;
            string leafSerial;
            await using (var db = await dbFactory.CreateDbContextAsync())
            {
                using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var rootRequest = new CertificateRequest("CN=Export Root", rootKey, HashAlgorithmName.SHA256);
                rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                using var rootCert = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

                using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                using var leafPublic = new CertificateRequest("CN=Export Leaf", leafKey, HashAlgorithmName.SHA256).Create(
                    rootCert.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), DateTimeOffset.UtcNow.AddDays(-1),
                    DateTimeOffset.UtcNow.AddDays(90), RandomNumberGenerator.GetBytes(12));
                using var leafCert = leafPublic.CopyWithPrivateKey(leafKey);
                leafSerial = leafCert.SerialNumber;

                var trustDomain = new TrustDomain
                {
                    Name = name,
                    BaseUrls = [new TrustDomainBaseUrl { Url = "http://crl.example.test", SortOrder = 0 }]
                };
                var root = new CaCertificate
                {
                    TrustDomain = trustDomain,
                    Name = "Export Root",
                    Subject = rootCert.Subject,
                    X509CertificatePem = rootCert.ExportCertificatePem(),
                    EncryptedPfxBytes = Pkcs12Writer.Write(rootCert, StoredPassword),
                    PfxPassword = StoredPassword,
                    Thumbprint = rootCert.Thumbprint,
                    SerialNumber = rootCert.SerialNumber,
                    KeyAlgorithm = "ECDSA",
                    KeySize = 256,
                    SignatureHash = "SHA384",
                    NotBefore = rootCert.NotBefore.ToUniversalTime(),
                    NotAfter = rootCert.NotAfter.ToUniversalTime()
                };
                db.IssuedCertificates.Add(new IssuedCertificate
                {
                    IssuingCaCertificate = root,
                    Profile = new CertificateProfile { Name = profileName, CertificateType = CertificateType.EndEntityClient, AllowedKeys = "ECDSA-P256;ML-DSA-65" },
                    Name = "Export Leaf",
                    Subject = leafCert.Subject,
                    X509CertificatePem = leafCert.ExportCertificatePem(),
                    EncryptedPfxBytes = Pkcs12Writer.Write(leafCert, StoredPassword),
                    PfxPassword = StoredPassword,
                    Thumbprint = leafCert.Thumbprint,
                    SerialNumber = leafCert.SerialNumber,
                    KeyAlgorithm = "ECDSA",
                    KeySize = 256,
                    NotBefore = leafCert.NotBefore.ToUniversalTime(),
                    NotAfter = leafCert.NotAfter.ToUniversalTime(),
                    IsRevoked = true,
                    RevokedAt = DateTime.UtcNow.AddHours(-2),
                    RevocationReason = 4
                });
                db.SupersededCaCertificates.Add(new SupersededCaCertificate
                {
                    CaCertificate = root,
                    SerialNumber = root.SerialNumber,
                    Thumbprint = root.Thumbprint,
                    X509CertificatePem = root.X509CertificatePem,
                    NotBefore = root.NotBefore,
                    NotAfter = root.NotAfter,
                    SupersededAt = DateTime.UtcNow
                });
                db.Crls.Add(new Crl
                {
                    CaCertificate = root,
                    CrlNumber = 17,
                    ThisUpdate = DateTime.UtcNow.AddHours(-1),
                    NextUpdate = DateTime.UtcNow.AddDays(7),
                    SignatureAlgorithm = "SHA256withECDSA",
                    RawBytes = [4, 5, 6],
                    SignatureValid = true,
                    Revocations = [new CertificateRevocation { RevokedCertSerialNumber = leafSerial, RevocationDate = DateTime.UtcNow.AddHours(-2), RevocationReason = 4 }]
                });
                await db.SaveChangesAsync();
                trustDomainId = trustDomain.Id;
            }

            var file = await new TreeExportService(dbFactory, operatorContext, NullLogger<TreeExportService>.Instance)
                .ExportAsync(new TreeExportScope(trustDomainId), includeKeys: true, ExportPassword);

            // Take the tree away, profile included, as if this were another instance.
            await using (var db = await dbFactory.CreateDbContextAsync())
            {
                db.Crls.RemoveRange(await db.Crls.Where(c => c.CaCertificate.TrustDomainId == trustDomainId).ToListAsync());
                db.IssuedCertificates.RemoveRange(await db.IssuedCertificates.Where(c => c.IssuingCaCertificate.TrustDomainId == trustDomainId).ToListAsync());
                await db.SaveChangesAsync();
                db.CaCertificates.RemoveRange(await db.CaCertificates.Where(c => c.TrustDomainId == trustDomainId).ToListAsync());
                db.CertificateProfiles.RemoveRange(await db.CertificateProfiles.Where(p => p.Name == profileName).ToListAsync());
                db.TrustDomains.Remove(await db.TrustDomains.SingleAsync(t => t.Id == trustDomainId));
                await db.SaveChangesAsync();
            }

            var importer = new TreeImportService(dbFactory, operatorContext, NullLogger<TreeImportService>.Instance);
            (await importer.InspectAsync(file.Bytes, null)).Problems.ShouldBeEmpty();
            var result = await importer.ImportAsync(file.Bytes, ExportPassword, null);
            (result.CaCount, result.CertificateCount, result.CrlCount, result.KeyCount, result.ProfilesCreated).ShouldBe((1, 1, 1, 2, 1));

            await using (var db = await dbFactory.CreateDbContextAsync())
            {
                var imported = await db.TrustDomains.Include(t => t.BaseUrls).SingleAsync(t => t.Name == name);
                imported.Id.ShouldNotBe(trustDomainId);
                imported.BaseUrls.Single().Url.ShouldBe("http://crl.example.test");

                var root = await db.CaCertificates.SingleAsync(c => c.TrustDomainId == imported.Id);
                root.PfxPassword.ShouldBe(StoredPassword);
                (root.SignatureHash, root.SignatureHashPending).ShouldBe(("SHA384", false), "the hash a CA signs with travels with it");
                using (var opened = X509CertificateLoader.LoadPkcs12(root.EncryptedPfxBytes!, StoredPassword, Pkcs12KeyStorage.InMemory))
                    opened.HasPrivateKey.ShouldBeTrue();

                (await db.SupersededCaCertificates.SingleAsync(s => s.CaCertificateId == root.Id)).SerialNumber
                    .ShouldBe(root.SerialNumber, "what a CA had before it was signed again travels with it");

                var leaf = await db.IssuedCertificates.Include(c => c.Profile).SingleAsync(c => c.IssuingCaCertificateId == root.Id);
                leaf.IsRevoked.ShouldBeTrue();
                leaf.RevocationReason.ShouldBe(4);
                leaf.RevokedAt.ShouldNotBeNull().ShouldBe(DateTime.UtcNow.AddHours(-2), TimeSpan.FromMinutes(5));
                leaf.Profile!.Name.ShouldBe(profileName);
                leaf.Profile.AllowedKeys.ShouldBe("ECDSA-P256;ML-DSA-65", "the keys a profile allows travel with it");

                var crl = await db.Crls.Include(c => c.Revocations).SingleAsync(c => c.CaCertificateId == root.Id);
                crl.CrlNumber.ShouldBe(17);
                crl.RawBytes.ShouldBe(new byte[] { 4, 5, 6 });
                crl.Revocations.Single().RevokedCertSerialNumber.ShouldBe(leafSerial);
            }

            // Importing the same file again is refused: its trust domain and certificates are here now.
            (await importer.InspectAsync(file.Bytes, null)).CanImport.ShouldBeFalse();
            return 0;
        });
    }
}
