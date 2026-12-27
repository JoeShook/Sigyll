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
using Sigyll.Common.Services.Signing;
using Sigyll.Common.ViewModels;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The hash a CA signs with belongs to the CA: what goes with which key, how a CA from before gets the hash its
/// certificate profiles used, that every certificate and CRL the CA signs uses it whatever the profile says, and
/// who may change it.
/// </summary>
public class CaSignatureHashTests
{
    private const string StoredPassword = "the stored p12 password";
    private const string EcdsaSha256 = "1.2.840.10045.4.3.2";
    private const string EcdsaSha384 = "1.2.840.10045.4.3.3";
    private const string EcdsaSha512 = "1.2.840.10045.4.3.4";

    private readonly TestDbContextFactory _dbFactory = new();

    private CaSignatureHashService Service(IOperatorContext? op = null) =>
        new(_dbFactory, op ?? TestOperators.Full, new AuditTrail(_dbFactory, op ?? TestOperators.Full));

    private CertificateIssuanceService Core() =>
        new(_dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance);

    [Theory]
    [InlineData("RSA", 2048, "SHA256")]
    [InlineData("RSA", 4096, "SHA256")]
    [InlineData("ECDSA", 256, "SHA256")]
    [InlineData("ECDSA", 384, "SHA384")]
    [InlineData("ECDSA", 521, "SHA512")]
    [InlineData("ML-DSA-65", 65, null)]
    [InlineData("MLDSA87-ECDSA-P384-SHA512", 0, null)]
    public void AKey_HasAHashThatGoesWithIt_AndAPostQuantumKeyHasNone(string algorithm, int keySize, string? expected)
    {
        CaSignatureHash.DefaultFor(algorithm, keySize).ShouldBe(expected);
        var ca = new CaCertificate { KeyAlgorithm = algorithm, KeySize = keySize };
        CaSignatureHash.NameOf(ca).ShouldBe(expected);

        // A hash chosen for the CA wins over the key's, except where no hash applies.
        ca.SignatureHash = "SHA512";
        CaSignatureHash.NameOf(ca).ShouldBe(expected == null ? null : "SHA512");
    }

    [Fact]
    public async Task ACaFromBefore_KeepsTheHashItsProfilesUsed_AndGetsItsKeysWhereTheyDisagreed()
    {
        int agreedId, disagreedId, noneId, postQuantumId, newId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var sha256 = Profile("Client 256", "SHA256");
            var alsoSha256 = Profile("Server 256", "SHA256");
            var sha384 = Profile("Client 384", "SHA384");
            // A root signs itself, and a post-quantum profile names no hash: neither says how a CA signed.
            var root = Profile("Root 512", "SHA512", CertificateType.RootCa);
            var pure = Profile("Pure", "Pure");
            db.AddRange(sha256, alsoSha256, sha384, root, pure);

            var agreed = new TrustDomain { Name = "Agreed" };
            var disagreed = new TrustDomain { Name = "Disagreed" };
            var none = new TrustDomain { Name = "None" };
            db.AddRange(agreed, disagreed, none);
            await db.SaveChangesAsync();
            await TrustDomainProfiles.SetAsync(db, agreed.Id, [sha256.Id, alsoSha256.Id, root.Id, pure.Id]);
            await TrustDomainProfiles.SetAsync(db, disagreed.Id, [sha256.Id, sha384.Id]);
            await TrustDomainProfiles.SetAsync(db, none.Id, [root.Id, pure.Id]);

            var a = Row(agreed, "Agreed CA", "ECDSA", 384, pending: true);
            var d = Row(disagreed, "Disagreed CA", "ECDSA", 384, pending: true);
            var n = Row(none, "None CA", "RSA", 4096, pending: true);
            var q = Row(agreed, "Post-quantum CA", "ML-DSA-65", 65, pending: true);
            var made = Row(disagreed, "Made since", "ECDSA", 384, pending: false);
            db.AddRange(a, d, n, q, made);
            await db.SaveChangesAsync();
            (agreedId, disagreedId, noneId, postQuantumId, newId) = (a.Id, d.Id, n.Id, q.Id, made.Id);

            (await CaSignatureHash.FillAllAsync(db)).ShouldBe(3);
        }

        await using var after = _dbFactory.CreateDbContext();
        var cas = await after.CaCertificates.ToDictionaryAsync(c => c.Id);
        cas.Values.ShouldAllBe(c => !c.SignatureHashPending);

        // Its profiles all said SHA-256, so it goes on signing with SHA-256 though its key would go with SHA-384.
        cas[agreedId].SignatureHash.ShouldBe("SHA256");
        CaSignatureHash.Of(cas[agreedId]).ShouldBe(HashAlgorithmName.SHA256);
        cas[disagreedId].SignatureHash.ShouldBeNull();
        CaSignatureHash.Of(cas[disagreedId]).ShouldBe(HashAlgorithmName.SHA384);
        cas[noneId].SignatureHash.ShouldBeNull();
        CaSignatureHash.Of(cas[noneId]).ShouldBe(HashAlgorithmName.SHA256);
        cas[postQuantumId].SignatureHash.ShouldBeNull();
        cas[newId].SignatureHash.ShouldBeNull();

        var recorded = await after.AuditEvents.Where(e => e.Action == AuditActions.CaSignatureHashSet).ToListAsync();
        recorded.Select(e => e.EntityId).OrderBy(id => id).ShouldBe(new int?[] { agreedId, disagreedId, noneId }.OrderBy(id => id));
        recorded.ShouldAllBe(e => e.ActorIsSystem && e.Actor == "signature-hash-fill");
        recorded.Single(e => e.EntityId == agreedId).Detail.ShouldBe(
            "Signature hash set to SHA-256, the hash every certificate profile its trust domain offers used.");
        var said = recorded.Single(e => e.EntityId == disagreedId).Detail!;
        said.ShouldStartWith("Signature hash set to SHA-384, the one that goes with its key: the certificate profiles its trust domain offers named different ones (");
        said.ShouldContain("SHA-256: Client 256");
        said.ShouldContain("SHA-384: Client 384");
        recorded.Single(e => e.EntityId == noneId).Detail!.ShouldStartWith("Signature hash set to SHA-256, the one that goes with its key");

        // A CA is handled once.
        (await CaSignatureHash.FillAllAsync(after)).ShouldBe(0);
        (await after.AuditEvents.CountAsync(e => e.Action == AuditActions.CaSignatureHashSet)).ShouldBe(3);
    }

    [Fact]
    public async Task ACa_SignsEveryCertificateAndItsCrl_WithItsOwnHash_WhateverTheProfileSays()
    {
        var (trustDomainId, caId) = await SeedCaAsync();
        // The profile still carries a hash from before; it no longer decides anything.
        var profileId = await AddAsync(Profile("Client", "SHA512"));

        (await IssuedSignatureAsync(trustDomainId, caId, profileId, "CN=by default")).ShouldBe(EcdsaSha256);
        (await CsrSignatureAsync(trustDomainId, caId, profileId, "CN=csr by default")).ShouldBe(EcdsaSha256);
        (await CrlSignatureAsync(caId)).ShouldBe(EcdsaSha256);

        var view = (await Service().GetAsync(caId)).ShouldNotBeNull();
        (view.Applies, view.Hash, view.Chosen, view.KeyDefault, view.Key).ShouldBe((true, "SHA256", false, "SHA256", "ECDSA-P256"));

        (await Service().SetAsync(caId, "sha-384")).ShouldBeNull();

        (await IssuedSignatureAsync(trustDomainId, caId, profileId, "CN=after the change")).ShouldBe(EcdsaSha384);
        (await CsrSignatureAsync(trustDomainId, caId, profileId, "CN=csr after the change")).ShouldBe(EcdsaSha384);
        (await CrlSignatureAsync(caId)).ShouldBe(EcdsaSha384);
        view = (await Service().GetAsync(caId)).ShouldNotBeNull();
        (view.Hash, view.Chosen).ShouldBe(("SHA384", true));

        await using (var db = _dbFactory.CreateDbContext())
        {
            var recorded = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.CaSignatureHashChanged);
            recorded.EntityId.ShouldBe(caId);
            recorded.Detail!.ShouldStartWith("Signature hash changed. Now: SHA-384 (chosen). Before: SHA-256 (the one that goes with its key).");
        }

        // No choice goes back to the key's hash; saving what it already has records nothing.
        (await Service().SetAsync(caId, null)).ShouldBeNull();
        (await Service().SetAsync(caId, null)).ShouldBeNull();
        (await IssuedSignatureAsync(trustDomainId, caId, profileId, "CN=back again")).ShouldBe(EcdsaSha256);
        await using var after = _dbFactory.CreateDbContext();
        (await after.AuditEvents.CountAsync(e => e.Action == AuditActions.CaSignatureHashChanged)).ShouldBe(2);
    }

    [Fact]
    public async Task ANewRoot_SignsItselfWithTheHashThatGoesWithItsKey_AndFollowsItsKeyFromThenOn()
    {
        int trustDomainId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = new TrustDomain { Name = "Lab", Enabled = true };
            db.Add(trustDomain);
            await db.SaveChangesAsync();
            trustDomainId = trustDomain.Id;
        }

        var profileId = await AddAsync(new CertificateProfile
        {
            Name = "Root P-521", CertificateType = CertificateType.RootCa, KeyAlgorithm = "ECDSA", EcdsaCurve = "nistP521",
            ValidityDays = 3650, KeyUsageFlags = (int)(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign),
            IsKeyUsageCritical = true, IsBasicConstraintsCa = true, HashAlgorithm = "SHA256",
        });

        var issued = await Core().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            ProfileId = profileId, TrustDomainId = trustDomainId, SubjectDn = "CN=New Root",
            PfxPassword = "a p12 password", SigningProviderOverride = "local",
        });
        issued.Success.ShouldBeTrue(issued.Error);

        await using var after = _dbFactory.CreateDbContext();
        var root = await after.CaCertificates.SingleAsync();
        using var certificate = X509Certificate2.CreateFromPem(root.X509CertificatePem);
        certificate.SignatureAlgorithm.Value.ShouldBe(EcdsaSha512);
        (root.SignatureHash, root.SignatureHashPending).ShouldBe((null, false));
        CaSignatureHash.NameOf(root).ShouldBe("SHA512");
        (await after.AuditEvents.AnyAsync(e => e.Action == AuditActions.CaSignatureHashSet)).ShouldBeFalse();
    }

    [Fact]
    public async Task OnlyAnAdministrator_ChangesHowACaSigns_AndOnlyToAHashItCanUse()
    {
        var (_, caId) = await SeedCaAsync();
        int postQuantumId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var q = Row(await db.TrustDomains.SingleAsync(), "Post-quantum CA", "ML-DSA-65", 65, pending: false);
            db.Add(q);
            await db.SaveChangesAsync();
            postQuantumId = q.Id;
        }

        await Should.ThrowAsync<Exception>(() =>
            Service(TestOperators.With(Permission.View, Permission.Operate)).SetAsync(caId, "SHA384"));
        (await Service().SetAsync(caId, "MD5")).ShouldBe("'MD5' is not a hash a CA can sign with. Choose one of SHA-256, SHA-384, SHA-512.");
        (await Service().SetAsync(postQuantumId, "SHA384")).ShouldBe("A ML-DSA-65 CA signs with no hash that can be chosen.");
        (await Service().SetAsync(9999, "SHA384")).ShouldBe("The CA was not found.");

        var view = (await Service(TestOperators.With(Permission.View)).GetAsync(postQuantumId)).ShouldNotBeNull();
        (view.Applies, view.Hash, view.KeyDefault).ShouldBe((false, null, null));

        await using var after = _dbFactory.CreateDbContext();
        (await after.CaCertificates.SingleAsync(c => c.Id == caId)).SignatureHash.ShouldBeNull();
        (await after.AuditEvents.AnyAsync(e => e.Action == AuditActions.CaSignatureHashChanged)).ShouldBeFalse();
    }

    // ---- seed ----

    private static CertificateProfile Profile(string name, string hash, CertificateType type = CertificateType.EndEntityClient) => new()
    {
        Name = name, CertificateType = type, KeyAlgorithm = "RSA", KeySize = 2048, ValidityDays = 365,
        KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature, IsKeyUsageCritical = true, HashAlgorithm = hash,
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
    };

    private static CaCertificate Row(TrustDomain trustDomain, string name, string algorithm, int keySize, bool pending) => new()
    {
        TrustDomain = trustDomain, Name = name, Subject = $"CN={name}", Thumbprint = Convert.ToHexString(RandomNumberGenerator.GetBytes(20)),
        SerialNumber = "01", KeyAlgorithm = algorithm, KeySize = keySize, SignatureHashPending = pending,
        NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(5),
    };

    private async Task<int> AddAsync(CertificateProfile profile)
    {
        await using var db = _dbFactory.CreateDbContext();
        db.CertificateProfiles.Add(profile);
        await db.SaveChangesAsync();
        return profile.Id;
    }

    /// <summary>A P-256 root with its key, in a trust domain of its own.</summary>
    private async Task<(int TrustDomainId, int CaId)> SeedCaAsync()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Root", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(5));

        await using var db = _dbFactory.CreateDbContext();
        var trustDomain = new TrustDomain { Name = "Lab", Enabled = true };
        var root = new CaCertificate
        {
            TrustDomain = trustDomain, Name = "Root", Subject = cert.Subject, X509CertificatePem = cert.ExportCertificatePem(),
            EncryptedPfxBytes = Pkcs12Writer.Write(cert, StoredPassword), PfxPassword = StoredPassword,
            Thumbprint = cert.Thumbprint, SerialNumber = cert.SerialNumber, KeyAlgorithm = "ECDSA", KeySize = 256,
            NotBefore = cert.NotBefore.ToUniversalTime(), NotAfter = cert.NotAfter.ToUniversalTime(),
        };
        db.Add(root);
        await db.SaveChangesAsync();
        return (trustDomain.Id, root.Id);
    }

    private async Task<string?> IssuedSignatureAsync(int trustDomainId, int caId, int profileId, string subject)
    {
        var issued = await Core().IssueCertificateAsync(new CertificateIssuanceRequest
        {
            IssuingCaCertificateId = caId, ProfileId = profileId, TrustDomainId = trustDomainId,
            SubjectDn = subject, PfxPassword = "a p12 password", SigningProviderOverride = "local",
        });
        issued.Success.ShouldBeTrue(issued.Error);

        await using var db = _dbFactory.CreateDbContext();
        using var certificate = X509Certificate2.CreateFromPem(
            (await db.IssuedCertificates.SingleAsync(c => c.Id == issued.EntityId)).X509CertificatePem);
        return certificate.SignatureAlgorithm.Value;
    }

    private async Task<string?> CsrSignatureAsync(int trustDomainId, int caId, int profileId, string subject)
    {
        using var key = RSA.Create(2048);
        var csr = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
        var issued = await Core().IssueCertificateFromCsrAsync(new CsrIssuanceRequest
        {
            IssuingCaCertificateId = caId, ProfileId = profileId, TrustDomainId = trustDomainId, CsrPem = csr,
        });
        issued.Success.ShouldBeTrue(issued.Error);
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
        return certificate.SignatureAlgorithm.Value;
    }

    private async Task<string> CrlSignatureAsync(int caId)
    {
        var crls = new CrlGenerationService(_dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance,
            new LocalSigningProvider());
        (await crls.GenerateCrlAsync(caId)).IsSuccess.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        var crl = await db.Crls.Where(c => c.CaCertificateId == caId).OrderByDescending(c => c.CrlNumber).FirstAsync();
        return new Org.BouncyCastle.X509.X509CrlParser().ReadCrl(crl.RawBytes).SigAlgOid;
    }
}
