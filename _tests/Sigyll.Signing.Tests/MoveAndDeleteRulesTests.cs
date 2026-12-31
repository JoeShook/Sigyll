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
using NSubstitute;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Shouldly;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Who may move a CA and where it may go, what may be deleted, and that no revocation is lost from the CRL on the
/// way: on a root, an intermediate under it, a CA under that, and a certificate the intermediate issued.
/// </summary>
public class MoveAndDeleteRulesTests
{
    private const string Ca = "CaCertificate";
    private const string Issued = "IssuedCertificate";

    private readonly TestDbContextFactory _dbFactory = new();
    private int _here, _there, _root, _intermediate, _lower, _leaf;
    private string _leafSerial = "";

    // ---- moving ----

    [Fact]
    public async Task OnlyAnAdmin_MovesACertificateBetweenTrustDomains()
    {
        await SeedAsync();
        var caOperator = Management(TestOperators.With(Permission.View, Permission.Operate));

        await Should.ThrowAsync<OperatorAccessDeniedException>(() => caOperator.MoveAsync(_root, Ca, _there));
        await Should.ThrowAsync<OperatorAccessDeniedException>(() => caOperator.MoveAsync(_leaf, Issued, _there));
        (await WhereAsync(_root)).ShouldBe((_here, null));

        var admin = Management(TestOperators.With(Permission.View, Permission.Operate, Permission.Administer));
        (await admin.MoveAsync(_root, Ca, _there)).ShouldBe(new MoveResult(true));
        (await WhereAsync(_root)).ShouldBe((_there, null));
    }

    [Fact]
    public async Task ARoot_TakesEverythingUnderItAlong()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.ExternalCertificateRequests.Add(new ExternalCertificateRequest
            {
                TrustDomainId = _here, Name = "Leaf request", SubjectDn = "CN=Leaf", Status = ExternalRequestStatus.Fulfilled,
                FulfilledEntityType = Issued, FulfilledCertificateId = _leaf,
            });
            await db.SaveChangesAsync();
        }

        (await Management().MoveAsync(_root, Ca, _there)).ShouldBe(new MoveResult(true));

        (await WhereAsync(_root)).ShouldBe((_there, null));
        (await WhereAsync(_intermediate)).ShouldBe((_there, _root));
        (await WhereAsync(_lower)).ShouldBe((_there, _intermediate));
        await using var after = _dbFactory.CreateDbContext();
        (await after.ExternalCertificateRequests.SingleAsync()).TrustDomainId.ShouldBe(_there);
    }

    [Fact]
    public async Task ASubordinate_DoesNotLeaveItsIssuerBehind()
    {
        await SeedAsync();

        (await Management().MoveAsync(_intermediate, Ca, _there)).ShouldBe(new MoveResult(false,
            "'Intermediate' was issued by 'Root', and the target trust domain has no CA that issued it. " +
            "Move 'Root' instead: everything under a CA moves with it."));

        (await WhereAsync(_intermediate)).ShouldBe((_here, _root));
        // Still under its issuer, so revoking it is still put on its issuer's CRL.
        (await Management().RevokeAsync(_intermediate, Ca, 4)).CrlNumber.ShouldBe(1);
    }

    [Fact]
    public async Task ASubordinateLeftBehindByAnEarlierMove_GoesToTheTrustDomainItsIssuerIsIn_AndUnderIt()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            // As moving a CA used to leave things: the root gone alone, or the intermediate cut from it.
            (await db.CaCertificates.SingleAsync(c => c.Id == _root)).TrustDomainId = _there;
            (await db.CaCertificates.SingleAsync(c => c.Id == _intermediate)).ParentId = null;
            await db.SaveChangesAsync();
        }

        (await Management().MoveAsync(_intermediate, Ca, _there)).ShouldBe(new MoveResult(true));

        (await WhereAsync(_intermediate)).ShouldBe((_there, _root));
        (await WhereAsync(_lower)).ShouldBe((_there, _intermediate));
    }

    [Fact]
    public async Task ACaAlreadyInTheTrustDomain_StaysAsItIs()
    {
        await SeedAsync();

        (await Management().MoveAsync(_intermediate, Ca, _here)).ShouldBe(new MoveResult(false, "It is already in that trust domain."));
        (await WhereAsync(_intermediate)).ShouldBe((_here, _root));
    }

    // ---- deleting ----

    [Fact]
    public async Task ACertificateThatIsStillGood_IsNotDeletedUntilItIsRevoked()
    {
        await SeedAsync();

        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(false,
            "This certificate is still valid. Revoke it first: a deleted certificate can no longer be revoked, and it is trusted until it expires."));
        await using (var db = _dbFactory.CreateDbContext())
            (await db.IssuedCertificates.AnyAsync(c => c.Id == _leaf)).ShouldBeTrue();

        (await Management().RevokeAsync(_leaf, Issued, 1)).CrlNumber.ShouldBe(1);
        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(true));

        // Gone from here, and on every CRL still.
        (await Crls().GenerateCrlAsync(_intermediate)).RevokedCount.ShouldBe(1);
        (await LatestCrlAsync()).GetRevokedCertificate(new BigInteger(_leafSerial, 16)).ShouldNotBeNull();
    }

    [Fact]
    public async Task ACertificateThatHasExpired_IsDeleted()
    {
        await SeedAsync();
        await ChangeLeafAsync(c => c.NotAfter = DateTime.UtcNow.AddMinutes(-1));

        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(true));
    }

    [Fact]
    public async Task ARevokedCertificateNoCrlListsYet_IsNotDeleted_WhileItsCaCanMakeOne()
    {
        await SeedAsync();
        // Revoked, and the CRL could not be made at the time.
        await ChangeLeafAsync(c => (c.IsRevoked, c.RevokedAt) = (true, DateTime.UtcNow));

        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(false,
            "This certificate is revoked, and its CA's current CRL does not list it yet. Generate a new CRL first, or the revocation would be lost."));

        (await Crls().GenerateCrlAsync(_intermediate)).IsSuccess.ShouldBeTrue();
        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(true));
    }

    [Fact]
    public async Task ARevokedCertificateOfACaWithNoKeyHere_IsDeleted()
    {
        await SeedAsync();
        await ChangeLeafAsync(c => (c.IsRevoked, c.RevokedAt) = (true, DateTime.UtcNow));
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CaCertificates.SingleAsync(c => c.Id == _intermediate)).EncryptedPfxBytes = null;
            await db.SaveChangesAsync();
        }

        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(true));
    }

    // ---- what the CRL lists ----

    [Fact]
    public async Task AnArchivedCertificate_WhenRevoked_IsOnTheCrlMadeThen()
    {
        await SeedAsync();
        (await Management().ArchiveAsync(_leaf, Issued)).Success.ShouldBeTrue();

        (await Management().RevokeAsync(_leaf, Issued, 1)).ShouldBe(new RevokeResult(true, CrlNumber: 1, RevokedCount: 1));

        (await LatestCrlAsync()).GetRevokedCertificate(new BigInteger(_leafSerial, 16)).ShouldNotBeNull();
    }

    [Fact]
    public async Task TheCrlThatAloneKnowsARevocation_IsNotDeletedBeforeTheNextOneIsMade()
    {
        await SeedAsync();
        (await Crls().GenerateCrlAsync(_intermediate)).CrlNumber.ShouldBe(1);
        await Management().RevokeAsync(_leaf, Issued, 1);
        var older = await CrlIdAsync(1);
        var latest = await CrlIdAsync(2);
        // With the certificate gone, the latest CRL is the only record that it was revoked.
        (await Management().DeleteAsync(_leaf, Issued)).ShouldBe(new DeleteResult(true));

        (await Management().DeleteAsync(latest, "Crl")).ShouldBe(new DeleteResult(false,
            "This CRL is the only record here of 1 revocation(s) that the CA's next CRL must list. Generate a new CRL first, then delete this one."));
        (await Management().DeleteAsync(older, "Crl")).ShouldBe(new DeleteResult(true));

        (await Crls().GenerateCrlAsync(_intermediate)).RevokedCount.ShouldBe(1);
        (await Management().DeleteAsync(latest, "Crl")).ShouldBe(new DeleteResult(true));
        (await Crls().GenerateCrlAsync(_intermediate)).RevokedCount.ShouldBe(1);
    }

    // ---- helpers ----

    private CertificateManagementService Management(IOperatorContext? op = null) =>
        new(_dbFactory, op ?? TestOperators.Full, NullLogger<CertificateManagementService>.Instance,
            new ChainValidationService(_dbFactory, TestOperators.Full, Substitute.For<IHttpClientFactory>(), NullLogger<ChainValidationService>.Instance),
            Crls());

    private CrlGenerationService Crls() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider());

    private async Task<(int TrustDomainId, int? ParentId)> WhereAsync(int caId)
    {
        await using var db = _dbFactory.CreateDbContext();
        var ca = await db.CaCertificates.AsNoTracking().SingleAsync(c => c.Id == caId);
        return (ca.TrustDomainId, ca.ParentId);
    }

    private async Task ChangeLeafAsync(Action<IssuedCertificate> change)
    {
        await using var db = _dbFactory.CreateDbContext();
        change(await db.IssuedCertificates.SingleAsync(c => c.Id == _leaf));
        await db.SaveChangesAsync();
    }

    private async Task<int> CrlIdAsync(long number)
    {
        await using var db = _dbFactory.CreateDbContext();
        return await db.Crls.Where(c => c.CaCertificateId == _intermediate && c.CrlNumber == number).Select(c => c.Id).SingleAsync();
    }

    private async Task<X509Crl> LatestCrlAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        return new X509CrlParser().ReadCrl((await db.Crls.Where(c => c.CaCertificateId == _intermediate)
            .OrderByDescending(c => c.CrlNumber).FirstAsync()).RawBytes);
    }

    private async Task SeedAsync()
    {
        using var root = Make("CN=Root", null, 1);
        using var intermediate = Make("CN=Intermediate", root, 2);
        using var lower = Make("CN=Lower", intermediate, 3);
        using var leaf = Make("CN=Leaf", intermediate, 4, ca: false);

        await using var db = _dbFactory.CreateDbContext();
        var (here, there) = (new TrustDomain { Name = "Here", Enabled = true }, new TrustDomain { Name = "There", Enabled = true });
        db.TrustDomains.AddRange(here, there);
        await db.SaveChangesAsync();
        (_here, _there) = (here.Id, there.Id);

        async Task<int> AddCaAsync(string name, X509Certificate2 certificate, int? parentId)
        {
            var ca = new CaCertificate
            {
                TrustDomainId = here.Id, ParentId = parentId, Name = name, Subject = certificate.Subject, Thumbprint = certificate.Thumbprint,
                SerialNumber = certificate.SerialNumber, X509CertificatePem = certificate.ExportCertificatePem(),
                EncryptedPfxBytes = certificate.Export(X509ContentType.Pkcs12, "test"), PfxPassword = "test", Enabled = true,
                KeyAlgorithm = "ECDSA", KeySize = 256, NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
            };
            db.CaCertificates.Add(ca);
            await db.SaveChangesAsync();
            return ca.Id;
        }
        _root = await AddCaAsync("Root", root, null);
        _intermediate = await AddCaAsync("Intermediate", intermediate, _root);
        _lower = await AddCaAsync("Lower", lower, _intermediate);

        var issued = new IssuedCertificate
        {
            IssuingCaCertificateId = _intermediate, Name = "Leaf", Subject = leaf.Subject, Thumbprint = leaf.Thumbprint, SerialNumber = leaf.SerialNumber,
            X509CertificatePem = leaf.ExportCertificatePem(), KeyAlgorithm = "ECDSA", KeySize = 256,
            NotBefore = leaf.NotBefore.ToUniversalTime(), NotAfter = leaf.NotAfter.ToUniversalTime(),
        };
        db.IssuedCertificates.Add(issued);
        await db.SaveChangesAsync();
        (_leaf, _leafSerial) = (issued.Id, issued.SerialNumber);
    }

    private static X509Certificate2 Make(string subject, X509Certificate2? issuer, byte serial, bool ca = true)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
        var (from, to) = (DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(100 - serial));
        using var certificate = issuer is null ? request.CreateSelfSigned(from, to) : request.Create(issuer, from, to, [serial]);
        using var withKey = certificate.HasPrivateKey ? null : certificate.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12((withKey ?? certificate).Export(X509ContentType.Pkcs12, "test"), "test", X509KeyStorageFlags.Exportable);
    }
}
