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
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

namespace Sigyll.Signing.Tests;

/// <summary>A CRL is taken in only for the CA whose key signed it, since that CA's next CRL continues from it.</summary>
public sealed class CrlImportTests : IDisposable
{
    private const string Password = "crl-import-pw";
    private static readonly BigInteger Revoked = new("ABCDEF0123", 16);

    private readonly TestDbContextFactory _dbFactory = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _key.Dispose();
        _otherKey.Dispose();
    }

    private CrlImportService Importer() => new(_dbFactory, TestOperators.Full, NullLogger<CrlImportService>.Instance);

    private Task<CrlGenerationResult> GenerateAsync(int caId) =>
        new CrlGenerationService(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider())
            .GenerateCrlAsync(caId);

    [Fact]
    public async Task ACrlTheCaSigned_IsImported_AndTheNextOneContinuesFromIt()
    {
        var ca = await CaAsync(_key);

        var result = await Importer().ImportCrlAsync(Crl(_key, BigInteger.ValueOf(41)), "ca.crl", ca.TrustDomainId);

        (result.IsSuccess, result.SignatureValid, result.CrlNumber).ShouldBe((true, true, 41));
        var next = await GenerateAsync(ca.Id);
        (next.CrlNumber, next.RevokedCount).ShouldBe((42, 1));
    }

    [Fact]
    public async Task ACrlThatOnlyNamesTheCa_IsRefused_AndDoesNotMoveItsNumber()
    {
        var ca = await CaAsync(_key);

        var result = await Importer().ImportCrlAsync(Crl(_otherKey, BigInteger.ValueOf(5000)), "forged.crl", ca.TrustDomainId);

        result.IsSuccess.ShouldBeFalse();
        result.Error.ShouldBe("The CRL names CN=CRL CA as its issuer, but no CA of that name in this trust domain signed it.");
        var next = await GenerateAsync(ca.Id);
        (next.CrlNumber, next.RevokedCount).ShouldBe((1, 0));
    }

    [Fact]
    public async Task OfTwoCasWithOneName_TheOneThatSignedTheCrlGetsIt()
    {
        var first = await CaAsync(_key);
        var second = await CaAsync(_otherKey);

        (await Importer().ImportCrlAsync(Crl(_otherKey, BigInteger.ValueOf(7)), "ca.crl", first.TrustDomainId)).IsSuccess.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        (await db.Crls.SingleAsync()).CaCertificateId.ShouldBe(second.Id);
    }

    [Fact]
    public async Task ANumberTooLargeToContinueFrom_IsRefused()
    {
        var ca = await CaAsync(_key);

        foreach (var number in new[] { BigInteger.ValueOf(long.MaxValue), BigInteger.One.ShiftLeft(150) })
            (await Importer().ImportCrlAsync(Crl(_key, number), "ca.crl", ca.TrustDomainId))
                .Error.ShouldBe("The CRL's number is too large for Sigyll to continue from.");

        await using var db = _dbFactory.CreateDbContext();
        (await db.Crls.CountAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task AStoredCrlTheCaDidNotSign_IsPassedOver_AndAnArchivedOneItSignedIsNot()
    {
        var ca = await CaAsync(_key);
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.Crls.Add(new Crl
            {
                CaCertificateId = ca.Id, CrlNumber = 900, RawBytes = [1], NextUpdate = DateTime.UtcNow.AddYears(1), SignatureValid = false,
                Revocations = [new CertificateRevocation { RevokedCertSerialNumber = "01", RevocationDate = DateTime.UtcNow }],
            });
            db.Crls.Add(new Crl { CaCertificateId = ca.Id, CrlNumber = 12, RawBytes = [2], SignatureValid = true, IsArchived = true });
            await db.SaveChangesAsync();
        }

        var next = await GenerateAsync(ca.Id);

        (next.CrlNumber, next.RevokedCount).ShouldBe((13, 0));
    }

    [Fact]
    public async Task ImportingAFolder_LeavesOutACrlItsCaDidNotSign()
    {
        var folder = Directory.CreateTempSubdirectory("sigyll-crl-import-");
        try
        {
            using var certificate = Certificate(_key);
            File.WriteAllBytes(Path.Combine(folder.FullName, "ca.pfx"), certificate.Export(X509ContentType.Pkcs12, Password));
            var crls = folder.CreateSubdirectory("crl").FullName;
            File.WriteAllBytes(Path.Combine(crls, "forged.crl"), Crl(_otherKey, BigInteger.ValueOf(5000)));
            File.WriteAllBytes(Path.Combine(crls, "ours.crl"), Crl(_key, BigInteger.ValueOf(3)));

            var (_, errors) = await new CertificateImportService(_dbFactory, TestOperators.Full, NullLogger<CertificateImportService>.Instance,
                    importFolder: new ImportFolder(folder.FullName))
                .ImportTrustDomainAsync(folder.FullName, Password);

            errors.ShouldBe(["Error importing CRL forged.crl: No CA named CN=CRL CA here signed it."]);
            await using var db = _dbFactory.CreateDbContext();
            (await db.Crls.SingleAsync()).CrlNumber.ShouldBe(3);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    private static X509Certificate2 Certificate(ECDsa key)
    {
        var request = new CertificateRequest("CN=CRL CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private async Task<CaCertificate> CaAsync(ECDsa key)
    {
        using var certificate = Certificate(key);
        await using var db = _dbFactory.CreateDbContext();
        var ca = new CaCertificate
        {
            TrustDomain = await db.TrustDomains.FirstOrDefaultAsync() ?? new TrustDomain { Name = "CRLs" }, Name = "CRL CA", Subject = certificate.Subject,
            X509CertificatePem = certificate.ExportCertificatePem(), EncryptedPfxBytes = certificate.Export(X509ContentType.Pkcs12, Password),
            PfxPassword = Password, Thumbprint = certificate.Thumbprint, SerialNumber = certificate.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
        };
        db.CaCertificates.Add(ca);
        await db.SaveChangesAsync();
        return ca;
    }

    /// <summary>A CRL that names the CA as its issuer, signed with <paramref name="key"/>, with one revocation.</summary>
    private static byte[] Crl(ECDsa key, BigInteger number)
    {
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(new X509Name("CN=CRL CA"));
        generator.SetThisUpdate(DateTime.UtcNow.AddDays(-1));
        generator.SetNextUpdate(DateTime.UtcNow.AddDays(6));
        generator.AddCrlEntry(Revoked, DateTime.UtcNow.AddDays(-3), CrlReason.KeyCompromise);
        generator.AddExtension(X509Extensions.CrlNumber, false, new CrlNumber(number));
        return generator.Generate(new Asn1SignatureFactory("SHA256WITHECDSA", DotNetUtilities.GetKeyPair(key).Private)).GetEncoded();
    }
}
