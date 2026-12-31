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
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Publishing;
using Sigyll.Common.Services.Recipes;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// The rules the issuance core decides for every caller: the CRL and issuer addresses, which CA may sign, how long a
/// requester's certificate may live, and the last check that a certificate carries what its profile calls for.
/// </summary>
public class IssuanceRulesTests
{
    private const string Password = "rules-test-pw";
    private const string TrustDomainName = "Rules TD";
    private const string TrustDomainPublicId = "td_rules";
    private const string ProfilePublicId = "prof_client";
    private const string SanUri = "https://fhir.example.test/client/1";
    private const string CrlAddress = "http://pki.example.test/crls/Rules%20Intermediate%20CA.crl";
    private const string IssuerAddress = "http://pki.example.test/certs/Rules%20Intermediate%20CA.cer";

    // Every extension the profile decides. The key identifiers and the names differ from one certificate to the next.
    private static readonly string[] ProfileExtensions =
        ["2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.32", "2.5.29.31", "1.3.6.1.5.5.7.1.1"];

    private readonly TestDbContextFactory _dbFactory = new();
    private int _trustDomainId, _profileId, _caId;

    private CertificateIssuanceService Core(IOperatorContext? operatorContext = null) =>
        new(_dbFactory, operatorContext ?? TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance);

    private ClientIssuanceService Orders() => new(_dbFactory, TestOperators.Full, Core());

    [Fact]
    public async Task EveryWayIn_WritesTheSameExtensions_FromTheSameProfile()
    {
        await SeedAsync();
        var made = new Dictionary<string, X509Certificate2>();
        try
        {
            // An operator on the admin page, who leaves the addresses alone.
            var byOperator = await Core().IssueCertificateAsync(OperatorRequest());
            byOperator.Success.ShouldBeTrue(byOperator.Error);
            made["operator"] = await StoredAsync(byOperator.EntityId!.Value);

            // A CSR, as the RA API passes one on.
            var fromCsr = await Core().IssueCertificateFromCsrAsync(CsrRequest());
            fromCsr.Success.ShouldBeTrue(fromCsr.Error);
            made["csr"] = X509Certificate2.CreateFromPem(fromCsr.CertificatePem!);

            // An API client's order, with its own CSR and with a key made here.
            var orderWithCsr = Order();
            orderWithCsr.CsrPem = NewCsr();
            var ordered = await Orders().IssueAsync(orderWithCsr);
            ordered.Success.ShouldBeTrue(ordered.Error);
            made["order with a csr"] = X509Certificate2.CreateFromPem(ordered.CertificatePem!);

            var orderWithKey = Order();
            orderWithKey.KeyAlgorithm = "ECDSA-P256";
            orderWithKey.P12Password = Password;
            var orderedWithKey = await Orders().IssueAsync(orderWithKey);
            orderedWithKey.Success.ShouldBeTrue(orderedWithKey.Error);
            made["order with a made key"] = X509Certificate2.CreateFromPem(orderedWithKey.CertificatePem!);

            // A recipe.
            var recipe = await RunRecipeAsync();
            recipe.Success.ShouldBeTrue(recipe.Error);
            recipe.Entries.Single().Certificate.Success.ShouldBeTrue(recipe.Entries.Single().Certificate.Error);
            made["recipe"] = X509Certificate2.CreateFromPem(recipe.Entries.Single().Certificate.CertificatePem!);

            var expected = Shape(made["operator"]);
            foreach (var (how, certificate) in made)
                Shape(certificate).ShouldBe(expected, $"issued by: {how}");

            Ascii(made["operator"], "2.5.29.31").ShouldContain(CrlAddress);
            Ascii(made["operator"], "1.3.6.1.5.5.7.1.1").ShouldContain(IssuerAddress);
            ProfileExtensions.ShouldAllBe(oid => made["operator"].Extensions[oid] != null);
        }
        finally
        {
            foreach (var certificate in made.Values)
                certificate.Dispose();
        }
    }

    [Fact]
    public async Task AnUntrustedEntry_IsWhatItsProfileCallsFor_SignedByACaMadeForItAndThrownAway()
    {
        await SeedAsync();
        var good = await Core().IssueCertificateFromCsrAsync(CsrRequest());
        good.Success.ShouldBeTrue(good.Error);
        using var asProfile = X509Certificate2.CreateFromPem(good.CertificatePem!);

        var run = await RunRecipeAsync(fault: "untrusted");

        run.Success.ShouldBeTrue(run.Error);
        var entry = run.Entries.Single();
        entry.Certificate.Success.ShouldBeTrue(entry.Certificate.Error);
        entry.Fault.ShouldBe("untrusted");
        entry.RevokedAt.ShouldBeNull();
        using var certificate = X509Certificate2.CreateFromPem(entry.Certificate.CertificatePem!);
        using var issuer = X509Certificate2.CreateFromPem(entry.Certificate.ChainPem!);

        // The chain is the one CA that signed it: a root no one has, whose name says what it is.
        entry.Certificate.ChainPem!.Split("BEGIN CERTIFICATE").Length.ShouldBe(2);
        issuer.Subject.ShouldBe(issuer.Issuer);
        issuer.Subject.ShouldContain("CN=Untrusted test CA ");
        issuer.Subject.ShouldContain("O=Not a certificate authority");
        certificate.Issuer.ShouldBe(issuer.Subject);
        certificate.Issuer.ShouldNotContain("Rules");
        // A key of the same kind as the certificate's own.
        issuer.GetECDsaPublicKey().ShouldNotBeNull().KeySize.ShouldBe(256);
        using (var chain = new X509Chain())
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(issuer);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.Build(certificate).ShouldBeTrue();
        }

        // Everything the profile decides is as on a good certificate, except where the CRL and the issuer are said to be.
        string[] sameAsAGoodOne = ["2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.32"];
        foreach (var oid in sameAsAGoodOne)
            Convert.ToHexString(certificate.Extensions[oid].ShouldNotBeNull().RawData)
                .ShouldBe(Convert.ToHexString(asProfile.Extensions[oid].ShouldNotBeNull().RawData), oid);
        Ascii(certificate, "2.5.29.31").ShouldContain("http://untrusted-test-ca.invalid/crls/untrusted-test-ca.crl");
        Ascii(certificate, "1.3.6.1.5.5.7.1.1").ShouldContain("http://untrusted-test-ca.invalid/certs/untrusted-test-ca.cer");
        Ascii(certificate, "2.5.29.31").ShouldNotContain("pki.example.test");
        // Named for its entry, like every certificate that is wrong on purpose.
        entry.SubjectAltNames.Single().Value.ShouldBe(SanUri + "/client");

        // The P12 holds the certificate, its key and the throwaway root, whatever the trust domain says about roots.
        var inP12 = X509CertificateLoader.LoadPkcs12Collection(Convert.FromBase64String(entry.Certificate.Pkcs12Base64!), Password);
        try
        {
            inP12.Select(c => c.Thumbprint).OrderBy(t => t).ShouldBe(new[] { certificate.Thumbprint, issuer.Thumbprint }.OrderBy(t => t));
            inP12.Single(c => c.Thumbprint == certificate.Thumbprint).HasPrivateKey.ShouldBeTrue();
            inP12.Single(c => c.Thumbprint == issuer.Thumbprint).HasPrivateKey.ShouldBeFalse();
        }
        finally
        {
            foreach (var c in inP12) c.Dispose();
        }

        await using var db = _dbFactory.CreateDbContext();
        // Not this CA's certificate: only the good one above is stored, and no CA was added.
        (await db.IssuedCertificates.Select(c => c.Thumbprint).ToListAsync()).ShouldBe([asProfile.Thumbprint]);
        (await db.CaCertificates.CountAsync()).ShouldBe(2);
        var audited = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.UntrustedCertificateMade);
        audited.Succeeded.ShouldBeTrue();
        audited.Detail.ShouldNotBeNull().ShouldContain(issuer.Subject);
        audited.Detail.ShouldContain(certificate.SerialNumber);
    }

    [Fact]
    public async Task TheThrowawayCa_HasAKeyOfTheSameKindAsTheCertificateItSigns()
    {
        await SeedAsync();
        var rsa = (await RunRecipeAsync(fault: "untrusted", keyAlgorithm: "RSA-3072")).Entries.Single().Certificate;
        rsa.Success.ShouldBeTrue(rsa.Error);
        using var rsaIssuer = X509Certificate2.CreateFromPem(rsa.ChainPem!);
        rsaIssuer.GetRSAPublicKey().ShouldNotBeNull().KeySize.ShouldBe(3072);
    }

    [Fact]
    public async Task AnUntrustedPostQuantumEntry_IsSignedByAPostQuantumThrowawayCa()
    {
        if (!MLDsa.IsSupported) return;
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            var profile = await db.CertificateProfiles.SingleAsync();
            profile.KeyAlgorithm = "ML-DSA-65";
            profile.KeySize = 0;
            await db.SaveChangesAsync();
        }

        var made = (await RunRecipeAsync(fault: "untrusted", keyAlgorithm: "ML-DSA-65")).Entries.Single().Certificate;

        made.Success.ShouldBeTrue(made.Error);
        using var certificate = X509Certificate2.CreateFromPem(made.CertificatePem!);
        using var issuer = X509Certificate2.CreateFromPem(made.ChainPem!);
        issuer.PublicKey.Oid.Value.ShouldBe(certificate.PublicKey.Oid.Value);
        certificate.SignatureAlgorithm.Value.ShouldBe(issuer.PublicKey.Oid.Value);
        certificate.Issuer.ShouldBe(issuer.Subject);
    }

    [Fact]
    public async Task TheIssuersCertificateAndCrl_AreWhereANewCertificateSaysTheyAre_WhoeverOrdersIt()
    {
        await SeedAsync();
        var store = await PublishToABucketAsync();
        var files = new PublishedFiles(new PublishingPathPolicy(["gs://ca-files"], requireAllowedRoot: true), store);
        var core = new CertificateIssuanceService(
            _dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance, publishedFiles: files);
        const string certificateObject = "gs://ca-files/certs/Rules Intermediate CA.cer";
        const string crlObject = "gs://ca-files/crls/Rules Intermediate CA.crl";

        // An API client's order: no operator and no admin page are involved.
        var order = Order();
        order.CsrPem = NewCsr();
        var ordered = await new ClientIssuanceService(_dbFactory, TestOperators.Full, core).IssueAsync(order);
        ordered.Success.ShouldBeTrue(ordered.Error);

        byte[] caDer;
        await using (var db = _dbFactory.CreateDbContext())
        {
            using var ca = X509Certificate2.CreateFromPem((await db.CaCertificates.SingleAsync(c => c.Id == _caId)).X509CertificatePem);
            caDer = ca.RawData;
        }
        store.Objects[certificateObject].Bytes.ShouldBe(caDer);
        // The CA has no CRL yet; the CRL job signs its first.
        store.Objects.Keys.ShouldNotContain(crlObject);

        // Once it has one, the next certificate finds the CRL missing and puts it there.
        var crls = new CrlGenerationService(
            _dbFactory, TestOperators.Full, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider(), publishedFiles: files);
        (await crls.GenerateCrlAsync(_caId)).IsSuccess.ShouldBeTrue();
        store.Objects.Clear();

        var fromCsr = await core.IssueCertificateFromCsrAsync(CsrRequest());
        fromCsr.Success.ShouldBeTrue(fromCsr.Error);
        store.Objects.Keys.OrderBy(k => k).ShouldBe([certificateObject, crlObject]);

        // Both are there now, so an operator's certificate writes nothing more.
        var writes = store.Writes;
        (await core.IssueCertificateAsync(OperatorRequest())).Success.ShouldBeTrue();
        store.Writes.ShouldBe(writes);

        // The certificate is lost from the bucket: the hourly run puts it back.
        store.Objects.Remove(certificateObject);
        await new CrlAutoRenewalJob(_dbFactory, TestOperators.Full, crls, NullLogger<CrlAutoRenewalJob>.Instance, files)
            .ExecuteAsync(CancellationToken.None);
        store.Objects[certificateObject].Bytes.ShouldBe(caDer);
    }

    [Fact]
    public async Task WhenTheIssuersCertificateCannotBePublished_NothingIsIssued()
    {
        await SeedAsync();
        var store = await PublishToABucketAsync();
        store.RefuseWrites = new InvalidOperationException("the bucket refused the write");
        var core = new CertificateIssuanceService(
            _dbFactory, TestOperators.Full, NullLogger<CertificateIssuanceService>.Instance,
            publishedFiles: new PublishedFiles(new PublishingPathPolicy(["gs://ca-files"], requireAllowedRoot: true), store));
        const string refusal = "The certificate of CA 'Rules Intermediate CA' could not be published at " +
            "certs/Rules Intermediate CA.cer under http://pki.example.test/, where its certificates say it is";

        (await core.IssueCertificateFromCsrAsync(CsrRequest())).Error!.ShouldStartWith(refusal);
        (await core.IssueCertificateAsync(OperatorRequest())).Error!.ShouldStartWith(refusal);

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
    }

    /// <summary>Gives the trust domain's base URL a bucket to publish to.</summary>
    private async Task<FakeBucketStore> PublishToABucketAsync()
    {
        await using var db = _dbFactory.CreateDbContext();
        (await db.TrustDomainBaseUrls.SingleAsync(u => u.TrustDomainId == _trustDomainId)).PublishingBasePath = "gs://ca-files";
        await db.SaveChangesAsync();
        return new FakeBucketStore();
    }

    [Fact]
    public async Task ACaWithNoAddress_IssuesNothing_ByAnyWayIn()
    {
        await SeedAsync(baseUrl: null);
        const string refusal = "Certificate Profile 'Client' includes a CRL address, and CA 'Rules Intermediate CA' has no CRL " +
            "address to write into certificates. Set one under Published addresses on the CA's page.";

        (await Core().IssueCertificateAsync(OperatorRequest())).Error.ShouldBe(refusal);
        (await Core().IssueCertificateFromCsrAsync(CsrRequest())).Error.ShouldBe(refusal);
        var order = Order();
        order.CsrPem = NewCsr();
        (await Orders().IssueAsync(order)).Error.ShouldBe(refusal);

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
        // A CA that could be given no address is not marked as set, so it gets the default once there is a base URL.
        (await db.CaCertificates.SingleAsync(c => c.Id == _caId)).AddressesSetAt.ShouldBeNull();
    }

    [Fact]
    public async Task TheAddressesAreTheCas_WhateverTheProfileOnceSaid_AndWhoeverOrders()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            // The CA's addresses were set before the profile was given a template of its own.
            var ca = await db.CaCertificates.SingleAsync(c => c.Id == _caId);
            await CaAddresses.StoreAsync(db, ca,
            [
                new CaAddressEntry(CaAddressKind.Crl, "http://elsewhere.example.test/ca.crl", true),
                new CaAddressEntry(CaAddressKind.Crl, "http://old.example.test/CRL/ca.crl", false),
                new CaAddressEntry(CaAddressKind.Certificate, "http://elsewhere.example.test/ca.cer", true),
            ]);
            var profile = await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId);
            profile.CdpUrlTemplate = "{BaseUrl}/from-the-profile/{CAName}.crl";
            profile.AiaUrlTemplate = "{BaseUrl}/from-the-profile/{CAName}.cer";
            await db.SaveChangesAsync();
        }

        var byOperator = await Core().IssueCertificateAsync(OperatorRequest());
        var fromCsr = await Core().IssueCertificateFromCsrAsync(CsrRequest());
        var order = Order();
        order.CsrPem = NewCsr();
        var ordered = await Orders().IssueAsync(order);
        ordered.Success.ShouldBeTrue(ordered.Error);

        var certificates = new[]
        {
            await StoredAsync(byOperator.EntityId!.Value), await StoredAsync(fromCsr.EntityId!.Value),
            X509Certificate2.CreateFromPem(ordered.CertificatePem!),
        };
        foreach (var certificate in certificates)
        {
            using var _ = certificate;
            var named = PublishedLocations.Read(certificate);
            // Only the written addresses: a place the CRL is also published at is not in the certificate.
            named.Crl.ShouldBe(["http://elsewhere.example.test/ca.crl"]);
            named.Certificate.ShouldBe(["http://elsewhere.example.test/ca.cer"]);
        }
    }

    [Fact]
    public async Task AProfileWithoutAnAddress_LeavesItOut()
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId)).IncludeCdp = false;
            await db.SaveChangesAsync();
        }

        var result = await Core().IssueCertificateAsync(OperatorRequest());

        result.Success.ShouldBeTrue(result.Error);
        using var certificate = await StoredAsync(result.EntityId!.Value);
        var named = PublishedLocations.Read(certificate);
        named.Crl.ShouldBeEmpty();
        named.Certificate.ShouldBe([IssuerAddress]);
    }

    [Theory]
    [InlineData("revoked", "Issuing CA 'Rules Intermediate CA' is revoked and cannot issue.")]
    [InlineData("archived", "Issuing CA 'Rules Intermediate CA' is archived and cannot issue.")]
    [InlineData("disabled", "Issuing CA 'Rules Intermediate CA' is disabled and cannot issue.")]
    [InlineData("expired", "Issuing CA 'Rules Intermediate CA' expired on 2020-01-01 and cannot issue.")]
    public async Task ACaOutOfUse_CannotIssue_WhoeverNamesIt(string state, string refusal)
    {
        await SeedAsync();
        await using (var db = _dbFactory.CreateDbContext())
        {
            var ca = await db.CaCertificates.SingleAsync(c => c.Id == _caId);
            switch (state)
            {
                case "revoked": ca.IsRevoked = true; break;
                case "archived": ca.IsArchived = true; break;
                case "disabled": ca.Enabled = false; break;
                case "expired": ca.NotAfter = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc); break;
            }
            await db.SaveChangesAsync();
        }

        (await Core().IssueCertificateAsync(OperatorRequest())).Error.ShouldBe(refusal);
        (await Core().IssueCertificateFromCsrAsync(CsrRequest())).Error.ShouldBe(refusal);
    }

    [Fact]
    public async Task ACsr_IsNotIssuedForLongerThanTheProfile_NorWithASmallRsaKey()
    {
        await SeedAsync();
        var now = DateTimeOffset.UtcNow;

        var tooLong = CsrRequest();
        tooLong.NotBefore = now;
        tooLong.NotAfter = now.AddDays(366);
        (await Core().IssueCertificateFromCsrAsync(tooLong)).Error
            .ShouldBe("The certificate would be valid for longer than the 365 days Certificate Profile 'Client' allows.");

        var backwards = CsrRequest();
        backwards.NotBefore = now;
        backwards.NotAfter = now.AddDays(-1);
        (await Core().IssueCertificateFromCsrAsync(backwards)).Error.ShouldBe("The certificate would end before it starts.");

        // Back-dated and short is the requester's to ask for (an expired test certificate, for one).
        var expired = CsrRequest();
        expired.NotBefore = now.AddDays(-30);
        expired.NotAfter = now.AddDays(-1);
        (await Core().IssueCertificateFromCsrAsync(expired)).Success.ShouldBeTrue();

        using var small = RSA.Create(1024);
        var weak = CsrRequest();
        weak.CsrPem = new CertificateRequest(TestEvidence.CsrSubject, small, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSigningRequestPem();
        (await Core().IssueCertificateFromCsrAsync(weak)).Error
            .ShouldBe("The CSR's RSA key is 1024 bits. The smallest accepted is 2048.");
    }

    [Fact]
    public async Task TheLastCheck_NamesWhatACertificateLacks()
    {
        await SeedAsync();
        await using var db = _dbFactory.CreateDbContext();
        var profile = await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId);
        var ca = await db.CaCertificates.SingleAsync(c => c.Id == _caId);
        using var issuer = X509CertificateLoader.LoadPkcs12(ca.EncryptedPfxBytes!, ca.PfxPassword);

        var good = await Core().IssueCertificateFromCsrAsync(CsrRequest());
        using var asProfile = X509Certificate2.CreateFromPem(good.CertificatePem!);
        ProfileConformance.Check(asProfile, profile, issuer).ShouldBeEmpty();
        ProfileConformance.Describe([]).ShouldBeNull();

        // What went out before the core decided the addresses: right in every other way, with neither address.
        using var bare = BareCertificate(issuer, clientAuth: true);
        ProfileConformance.Check(bare, profile, issuer).ShouldBe([
            "lacks certificate policy 1.3.6.1.4.1.99999.1",
            "has no CRL address (CRL Distribution Point)",
            "has no issuer address (Authority Information Access)",
        ]);

        using var wrongUse = BareCertificate(issuer, clientAuth: false);
        var findings = ProfileConformance.Check(wrongUse, profile, issuer);
        findings.ShouldContain("lacks extended key usage 1.3.6.1.5.5.7.3.2");
        findings.ShouldContain("has extended key usage 1.3.6.1.5.5.7.3.1 that the profile does not list");
        ProfileConformance.Describe(findings)!.ShouldStartWith("The certificate lacks extended key usage");

        // A name of a kind the profile does not list, and one of a kind Sigyll has no word for.
        var listed = profile.SubjectAltNameTypes;
        profile.SubjectAltNameTypes = "DNS";
        ProfileConformance.Check(asProfile, profile, issuer).ShouldContain("has a Subject Alternative Name of type URI that the profile does not list");
        ProfileConformance.Check(asProfile, profile, issuer, optionalSanTypes: [SanType.Uri])
            .ShouldNotContain(f => f.Contains("does not list"));
        profile.SubjectAltNameTypes = "URI";
        using var upn = BareCertificate(issuer, clientAuth: true, names => names.AddUserPrincipalName("someone@example.test"));
        ProfileConformance.Check(upn, profile, issuer, optionalSanTypes: [SanType.Npi])
            .ShouldContain("has a Subject Alternative Name of another type that the profile does not list");
        profile.SubjectAltNameTypes = listed;

        using var other = RSA.Create(2048);
        var stranger = new CertificateRequest("CN=Someone Else", other, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        stranger.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var strangerCa = stranger.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        ProfileConformance.Check(asProfile, profile, strangerCa)
            .ShouldContain(f => f.StartsWith("names 'CN=Rules Intermediate CA' as its issuer") || f == "outlives its issuer");
    }

    [Fact]
    public async Task TheReport_FindsCertificatesAlreadyIssuedThatDifferFromTheirProfile_AndChangesNothing()
    {
        await SeedAsync();
        (await Core().IssueCertificateFromCsrAsync(CsrRequest())).Success.ShouldBeTrue();
        await using (var db = _dbFactory.CreateDbContext())
        {
            var ca = await db.CaCertificates.SingleAsync(c => c.Id == _caId);
            using var issuer = X509CertificateLoader.LoadPkcs12(ca.EncryptedPfxBytes!, ca.PfxPassword);
            using var bare = BareCertificate(issuer, clientAuth: true);
            db.IssuedCertificates.Add(Row(bare, "Issued earlier", _profileId));
            db.IssuedCertificates.Add(Row(bare, "Imported", profileId: null, serial: "IMPORTED"));
            await db.SaveChangesAsync();
        }

        var report = await new ProfileConformanceReportService(_dbFactory, TestOperators.With(Permission.View)).FindMismatchesAsync();

        report.Checked.ShouldBe(2);
        report.WithoutProfile.ShouldBe(1);
        var mismatch = report.Mismatches.ShouldHaveSingleItem();
        mismatch.Name.ShouldBe("Issued earlier");
        mismatch.TrustDomain.ShouldBe(TrustDomainName);
        mismatch.Profile.ShouldBe("Client");
        mismatch.IssuingCa.ShouldBe("Rules Intermediate CA");
        mismatch.Findings.ShouldContain("has no CRL address (CRL Distribution Point)");
        mismatch.Findings.ShouldContain("has no issuer address (Authority Information Access)");

        await Should.ThrowAsync<OperatorAccessDeniedException>(
            () => new ProfileConformanceReportService(_dbFactory, TestOperators.With(Permission.IssueFromRa)).FindMismatchesAsync());

        await using var after = _dbFactory.CreateDbContext();
        after.IssuedCertificates.Count().ShouldBe(3);
        after.AuditEvents.Count(e => e.Action == AuditActions.CertificateIssued).ShouldBe(1);

        IssuedCertificate Row(X509Certificate2 certificate, string name, int? profileId, string? serial = null) => new()
        {
            IssuingCaCertificateId = _caId, ProfileId = profileId, Name = name, Subject = certificate.Subject,
            X509CertificatePem = certificate.ExportCertificatePem(), Thumbprint = certificate.Thumbprint + (serial ?? ""),
            SerialNumber = serial ?? certificate.SerialNumber, KeyAlgorithm = "RSA", KeySize = 2048,
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
        };
    }

    // ---- the keys a profile allows ----

    private const string OnlyRsa2048 = "Certificate Profile 'Client' does not allow a ECDSA-P256 key. It allows: RSA-2048.";

    private async Task AllowKeysAsync(string? allowedKeys)
    {
        await using var db = _dbFactory.CreateDbContext();
        (await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId)).AllowedKeys = allowedKeys;
        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task AKeyTheProfileDoesNotAllow_IsRefused_ByEveryWayIn_AndNothingIsIssued()
    {
        await SeedAsync();
        await AllowKeysAsync(null);   // as every profile is after an upgrade: its default key and no other

        var byOperator = OperatorRequest();
        byOperator.KeyAlgorithm = "ECDSA-P256";
        (await Core().IssueCertificateAsync(byOperator)).Error.ShouldBe(OnlyRsa2048);

        (await Core().IssueCertificateFromCsrAsync(CsrRequest())).Error.ShouldBe(OnlyRsa2048);

        var orderWithCsr = Order();
        orderWithCsr.CsrPem = NewCsr();
        (await Orders().IssueAsync(orderWithCsr)).Error.ShouldBe(OnlyRsa2048);

        var orderWithKey = Order();
        orderWithKey.KeyAlgorithm = "ECDSA-P256";
        orderWithKey.P12Password = Password;
        (await Orders().IssueAsync(orderWithKey)).Error.ShouldBe(OnlyRsa2048);

        var recipes = new CertificateRecipeService(_dbFactory, TestOperators.Full);
        (await Should.ThrowAsync<RecipeException>(() => recipes.SaveAsync(new CertificateRecipe
        {
            Name = "Not saved",
            Entries = [new CertificateRecipeEntry { Label = "client", CertificateProfileId = _profileId, KeyAlgorithm = "ECDSA-P256" }],
        }))).Message.ShouldBe($"'client' can't have a ECDSA-P256 key. {OnlyRsa2048}");

        var unknown = OperatorRequest();
        unknown.KeyAlgorithm = "DSA-1024";
        (await Core().IssueCertificateAsync(unknown)).Error
            .ShouldBe("'DSA-1024' is not a key Sigyll knows. Certificate Profile 'Client' allows: RSA-2048.");

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(0);
    }

    [Fact]
    public async Task ARecipeSavedBeforeItsProfileWasNarrowed_IsNotRun_AndMakesNothing()
    {
        await SeedAsync();
        // Saved while the profile allowed the key, run after the profile stopped allowing it.
        var recipes = new CertificateRecipeService(_dbFactory, TestOperators.Full);
        var recipe = await recipes.SaveAsync(new CertificateRecipe
        {
            Name = "Two clients",
            Entries =
            [
                new CertificateRecipeEntry { Label = "rsa", CertificateProfileId = _profileId, KeyAlgorithm = "RSA-2048" },
                new CertificateRecipeEntry { Label = "ec", CertificateProfileId = _profileId, KeyAlgorithm = "ECDSA-P256" },
            ],
        });
        await recipes.SetOfferedAsync(_trustDomainId, [recipe.Id]);
        await AllowKeysAsync(null);

        var ra = TestOperators.With(Permission.IssueFromRa, Permission.RevokeFromRa);
        var runner = new RecipeRunService(_dbFactory, ra,
            new ClientIssuanceService(_dbFactory, ra, Core(ra)),
            new CertificateManagementService(_dbFactory, ra, NullLogger<CertificateManagementService>.Instance,
                new ChainValidationService(_dbFactory, ra, new NoHttpClientFactory(), NullLogger<ChainValidationService>.Instance),
                new CrlGenerationService(_dbFactory, ra, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider())));
        var result = await runner.RunAsync(new RecipeRunApiRequest
        {
            TrustDomainId = TrustDomainPublicId, RecipeId = recipe.PublicId,ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], P12Password = Password,
            RequestedSans = [new ApiSanEntry { Type = "uri", Value = SanUri }],
        });

        result.Success.ShouldBeFalse();
        result.Error.ShouldBe($"Recipe 'Two clients' can't be run: 'ec' asks for a key its profile no longer allows. {OnlyRsa2048}");
        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(0);
    }

    [Theory]
    [InlineData(null, "RSA-2048")]          // nothing asked for: the profile's default
    [InlineData("RSA-3072", "RSA-3072")]
    [InlineData("ecdsa-p384", "ECDSA-P384")]
    [InlineData("ECDSA-P521", "ECDSA-P521")]
    public async Task AnOperator_GetsTheKeyAskedFor_WhenTheProfileAllowsIt_AndTheDefaultOtherwise(string? asked, string made)
    {
        await SeedAsync();
        await AllowKeysAsync("RSA-3072;ECDSA-P384;ECDSA-P521");

        var request = OperatorRequest();
        request.KeyAlgorithm = asked;
        var result = await Core().IssueCertificateAsync(request);

        result.Success.ShouldBeTrue(result.Error);
        using var certificate = await StoredAsync(result.EntityId!.Value);
        ProfileKeys.NameOf(certificate.PublicKey).ShouldBe(made);

        // The stored profile is as it was: the choice was this certificate's alone.
        await using var db = _dbFactory.CreateDbContext();
        var profile = await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId);
        ProfileKeys.DefaultOf(profile).ShouldBe("RSA-2048");
        profile.AllowedKeys.ShouldBe("RSA-3072;ECDSA-P384;ECDSA-P521");
    }

    [Fact]
    public async Task TheReport_NamesACertificateWhoseKeyItsProfileDoesNotAllow()
    {
        await SeedAsync();
        (await Core().IssueCertificateFromCsrAsync(CsrRequest())).Success.ShouldBeTrue();   // an ECDSA P-256 key
        await AllowKeysAsync("RSA-4096");

        var report = await new ProfileConformanceReportService(_dbFactory, TestOperators.With(Permission.View)).FindMismatchesAsync();

        report.Mismatches.ShouldHaveSingleItem().Findings
            .ShouldBe(["has a ECDSA-P256 key, and the profile allows RSA-2048, RSA-4096"]);
    }

    [Fact]
    public void AProfilesKeys_AreItsDefaultFirst_ThenItsList_AndNoListMeansTheDefaultOnly()
    {
        var profile = new CertificateProfile { Name = "P", KeyAlgorithm = "ECDSA", KeySize = 0, EcdsaCurve = "nistP256" };
        ProfileKeys.AllowedBy(profile).ShouldBe(["ECDSA-P256"]);

        profile.AllowedKeys = "rsa-2048; ML-DSA-65 ;ECDSA-P256;not-a-key";
        ProfileKeys.AllowedBy(profile).ShouldBe(["ECDSA-P256", "RSA-2048", "ML-DSA-65"]);
        ProfileKeys.Allows(profile, "ml-dsa-65").ShouldBeTrue();
        ProfileKeys.Allows(profile, "ML-DSA-87").ShouldBeFalse();

        // An ECDSA profile from before curves were stored makes P-384; a post-quantum one is named by its parameter set.
        ProfileKeys.DefaultOf(new CertificateProfile { KeyAlgorithm = "ECDSA", KeySize = 0 }).ShouldBe("ECDSA-P384");
        ProfileKeys.DefaultOf(new CertificateProfile { KeyAlgorithm = "ML-DSA", KeySize = 87 }).ShouldBe("ML-DSA-87");
        ProfileKeys.DefaultOf(new CertificateProfile { KeyAlgorithm = "ML-KEM-1024", KeySize = 1024 }).ShouldBe("ML-KEM-1024");

        // Every name the form offers reads back as itself, and as a key Sigyll can describe.
        foreach (var name in ProfileKeys.All)
            ProfileKeys.NameOf(ProfileKeys.Parse(name).ShouldNotBeNull()).ShouldBe(name);
        ProfileKeys.Parse("RSA-1024").ShouldBeNull();
        ProfileKeys.Parse("ECDSA-P224").ShouldBeNull();

        // Stored without the default, in the order the form lists keys.
        ProfileKeys.Join(["ML-DSA-65", "ECDSA-P256", "RSA-4096", "rsa-4096"], "ECDSA-P256").ShouldBe("RSA-4096;ML-DSA-65");
        ProfileKeys.Join(["ECDSA-P256"], "ECDSA-P256").ShouldBeNull();
    }

    [Fact]
    public async Task AProfile_CannotMixKeysThatSignWithOnesThatOnlyEncrypt_NorListAKeyItsKeyUsagesCannotUse()
    {
        var profiles = new CertificateProfileService(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);
        CertificateProfile Signing(string allowed, X509KeyUsageFlags usage = X509KeyUsageFlags.DigitalSignature) => new()
        {
            Name = "Mixed " + Guid.NewGuid().ToString("N")[..6], CertificateType = CertificateType.EndEntityClient, KeyAlgorithm = "RSA", KeySize = 2048,
            AllowedKeys = allowed, KeyUsageFlags = (int)usage,
        };

        (await Should.ThrowAsync<ArgumentException>(() => profiles.SaveAsync(Signing("ML-KEM-768")))).Message
            .ShouldStartWith("The profile's keys do not fit together. ML-KEM-768 can only encrypt, and the other keys sign.");
        (await Should.ThrowAsync<ArgumentException>(() => profiles.SaveAsync(
                Signing("ML-DSA-65", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)))).Message
            .ShouldStartWith("The profile's keys do not fit together. ML-DSA-65: ML-DSA only signs");
        (await Should.ThrowAsync<ArgumentException>(() => profiles.SaveAsync(Signing("ECDSA-P384;ED-25519")))).Message
            .ShouldStartWith("'ED-25519' is not a key Sigyll knows.");

        // What is saved is written one way, without the default.
        var saved = await profiles.SaveAsync(Signing("ml-dsa-65;RSA-2048; ecdsa-p384"));
        saved.AllowedKeys.ShouldBe("ECDSA-P384;ML-DSA-65");
        ProfileKeys.AllowedBy(saved).ShouldBe(["RSA-2048", "ECDSA-P384", "ML-DSA-65"]);
    }

    [Theory]
    [InlineData(true, false, "is marked as a CA")]
    [InlineData(false, true, "has the Certificate Signing key usage")]
    [InlineData(true, true, "is marked as a CA and has the Certificate Signing key usage")]
    public async Task AClientOrServerProfile_NeverMakesACertificateThatSignsOthers(bool markedCa, bool signs, string what)
    {
        await SeedAsync();
        var refusal = $"Certificate Profile 'Client' is for a client or server certificate but {what}. " +
                      "Only a Root CA or Intermediate CA profile makes a certificate that can sign others.";

        // Not saved that way.
        var profiles = new CertificateProfileService(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);
        var usage = X509KeyUsageFlags.DigitalSignature | (signs ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.None);
        foreach (var type in new[] { CertificateType.EndEntityClient, CertificateType.EndEntityServer })
        {
            (await Should.ThrowAsync<ArgumentException>(() => profiles.SaveAsync(new CertificateProfile
            {
                Name = "Client", CertificateType = type, KeyAlgorithm = "RSA", KeySize = 2048,
                IsBasicConstraintsCa = markedCa, KeyUsageFlags = (int)usage,
            }))).Message.ShouldStartWith(refusal);
        }

        // And one stored that way before the rule issues nothing, whoever asks.
        await using (var db = _dbFactory.CreateDbContext())
        {
            var stored = await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId);
            stored.IsBasicConstraintsCa = markedCa;
            stored.KeyUsageFlags = (int)usage;
            await db.SaveChangesAsync();
        }

        (await Core().IssueCertificateAsync(OperatorRequest())).Error.ShouldBe(refusal);
        (await Core().IssueCertificateFromCsrAsync(CsrRequest())).Error.ShouldBe(refusal);

        var orderWithCsr = Order();
        orderWithCsr.CsrPem = NewCsr();
        (await Orders().IssueAsync(orderWithCsr)).Error.ShouldBe(refusal);

        var orderWithKey = Order();
        orderWithKey.KeyAlgorithm = "RSA-2048";
        orderWithKey.P12Password = Password;
        (await Orders().IssueAsync(orderWithKey)).Error.ShouldBe(refusal);

        await using var after = _dbFactory.CreateDbContext();
        after.IssuedCertificates.Count().ShouldBe(0);
    }

    [Fact]
    public void ACaProfile_MaySign()
    {
        ProfileAuthority.Problem("Root", CertificateType.RootCa, true, X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign).ShouldBeNull();
        ProfileAuthority.Problem("Intermediate", CertificateType.IntermediateCa, true, X509KeyUsageFlags.KeyCertSign).ShouldBeNull();
        ProfileAuthority.Problem("Client", CertificateType.EndEntityClient, false, X509KeyUsageFlags.DigitalSignature).ShouldBeNull();
    }

    [Fact]
    public async Task AKeyBesidesTheDefault_IsIssued_ByEveryWayIn_WhenTheProfileAllowsIt()
    {
        await SeedAsync();
        await AllowKeysAsync("ECDSA-P256");
        var made = new Dictionary<string, string>();
        void Made(string way, string? certificatePem)
        {
            using var certificate = X509Certificate2.CreateFromPem(certificatePem.ShouldNotBeNull(way));
            made[way] = ProfileKeys.NameOf(certificate.PublicKey);
        }

        var byOperator = OperatorRequest();
        byOperator.KeyAlgorithm = "ECDSA-P256";
        var issued = await Core().IssueCertificateAsync(byOperator);
        issued.Success.ShouldBeTrue(issued.Error);
        using (var stored = await StoredAsync(issued.EntityId!.Value))
            Made("operator", stored.ExportCertificatePem());

        var csr = await Core().IssueCertificateFromCsrAsync(CsrRequest());
        csr.Success.ShouldBeTrue(csr.Error);
        Made("csr", csr.CertificatePem);

        var orderWithCsr = Order();
        orderWithCsr.CsrPem = NewCsr();
        var ordered = await Orders().IssueAsync(orderWithCsr);
        ordered.Success.ShouldBeTrue(ordered.Error);
        Made("order with a csr", ordered.CertificatePem);

        var orderWithKey = Order();
        orderWithKey.KeyAlgorithm = "ECDSA-P256";
        orderWithKey.P12Password = Password;
        ordered = await Orders().IssueAsync(orderWithKey);
        ordered.Success.ShouldBeTrue(ordered.Error);
        Made("order for a key", ordered.CertificatePem);

        var recipe = await RunRecipeAsync();
        recipe.Success.ShouldBeTrue(recipe.Error);
        Made("recipe", recipe.Entries.Single().Certificate.CertificatePem);

        made.Count.ShouldBe(5);
        made.Values.ShouldAllBe(key => key == "ECDSA-P256");
    }

    [Fact]
    public async Task ACsr_IsHeldToTheSizeOfItsKey_NotOnlyItsKind()
    {
        await SeedAsync();
        await AllowKeysAsync("ECDSA-P384");
        CsrIssuanceRequest With(AsymmetricAlgorithm key)
        {
            var request = CsrRequest();
            request.CsrPem = key is RSA rsa
                ? new CertificateRequest(TestEvidence.CsrSubject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem()
                : new CertificateRequest(TestEvidence.CsrSubject, (ECDsa)key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
            return request;
        }
        using var rsa2048 = RSA.Create(2048);
        using var rsa3072 = RSA.Create(3072);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);

        (await Core().IssueCertificateFromCsrAsync(With(rsa2048))).Success.ShouldBeTrue();
        (await Core().IssueCertificateFromCsrAsync(With(p384))).Success.ShouldBeTrue();
        // A larger key than an allowed one is another key: it is not on the list.
        (await Core().IssueCertificateFromCsrAsync(With(rsa3072))).Error
            .ShouldBe("Certificate Profile 'Client' does not allow a RSA-3072 key. It allows: RSA-2048, ECDSA-P384.");
        (await Core().IssueCertificateFromCsrAsync(With(p521))).Error
            .ShouldBe("Certificate Profile 'Client' does not allow a ECDSA-P521 key. It allows: RSA-2048, ECDSA-P384.");
        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.Count().ShouldBe(2);
    }

    // ---- requests ----

    private CertificateIssuanceRequest OperatorRequest() => new()
    {
        IssuingCaCertificateId = _caId, ProfileId = _profileId, TrustDomainId = _trustDomainId,
        SubjectDn = "CN=issued by an operator", SubjectAltNames = [new SanEntry(SanType.Uri, SanUri)],
        PfxPassword = Password, SigningProviderOverride = "local",
    };

    private CsrIssuanceRequest CsrRequest() => new()
    {
        Evidence = TestEvidence.StaffApproved(),
        IssuingCaCertificateId = _caId, ProfileId = _profileId, TrustDomainId = _trustDomainId,
        CsrPem = NewCsr(), SubjectAltNames = [new SanEntry(SanType.Uri, SanUri)],
    };

    private static ClientIssuanceApiRequest Order() => new()
    {
        TrustDomainId = TrustDomainPublicId, ProfileId = ProfilePublicId, ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [],
        RequestedSans = [new ApiSanEntry { Type = "uri", Value = SanUri }],
    };

    private static string NewCsr()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest(TestEvidence.CsrSubject, key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    [Fact]
    public async Task AProfileAndARecipe_KeepTheirIds_ThroughASaveAndARename_AndARunByIdFindsTheRecipe()
    {
        await SeedAsync();
        (await RunRecipeAsync()).Success.ShouldBeTrue();

        string profileId, recipeId, trustDomainId;
        int recipeRowId;
        CertificateProfile asTheFormSendsIt;
        await using (var db = _dbFactory.CreateDbContext())
        {
            asTheFormSendsIt = await db.CertificateProfiles.AsNoTracking().SingleAsync(p => p.Id == _profileId);
            profileId = asTheFormSendsIt.PublicId;
            var recipe = await db.CertificateRecipes.SingleAsync();
            (recipeRowId, recipeId) = (recipe.Id, recipe.PublicId);
            trustDomainId = (await db.TrustDomains.SingleAsync()).PublicId;
        }
        new CertificateProfile().PublicId.ShouldMatch("^prof_[0-9a-f]{32}$");
        recipeId.ShouldMatch("^rcp_[0-9a-f]{32}$");
        new TrustDomain().PublicId.ShouldMatch("^td_[0-9a-f]{32}$");

        // The profile form builds a new object for a save; whatever id that carries, the profile keeps its own.
        asTheFormSendsIt.Name = "Client renamed";
        asTheFormSendsIt.PublicId = PublicIds.New(PublicIds.Profile);
        var profiles = new CertificateProfileService(_dbFactory, TestOperators.Full, NullLogger<CertificateProfileService>.Instance);
        (await profiles.SaveAsync(asTheFormSendsIt)).PublicId.ShouldBe(profileId);

        var recipes = new CertificateRecipeService(_dbFactory, TestOperators.Full);
        var renamed = await recipes.SaveAsync(new CertificateRecipe
        {
            Id = recipeRowId, Name = "One client, renamed",
            Entries = [new CertificateRecipeEntry { Label = "client", CertificateProfileId = _profileId, KeyAlgorithm = "ECDSA-P256" }],
        });
        renamed.PublicId.ShouldBe(recipeId);

        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.CertificateProfiles.SingleAsync(p => p.Id == _profileId)).PublicId.ShouldBe(profileId);
            (await db.CertificateRecipes.SingleAsync()).PublicId.ShouldBe(recipeId);
        }

        // The ids find the trust domain, the profile and the recipe, all renamed by now; an id nothing has finds nothing.
        await new TrustDomainService(_dbFactory, TestOperators.Full, NullLogger<TrustDomainService>.Instance)
            .UpdateAsync(_trustDomainId, "Rules TD, renamed", null, [("http://pki.example.test/", null)]);
        var order = Order();
        order.CsrPem = NewCsr();
        var ordered = await Orders().IssueAsync(order);
        ordered.Success.ShouldBeTrue(ordered.Error);
        var byId = await RecipeRunner().RunAsync(new RecipeRunApiRequest
        {
            TrustDomainId = trustDomainId, RecipeId = recipeId,
            ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], P12Password = Password, RequestedSans = [new ApiSanEntry { Type = "uri", Value = SanUri }],
        });
        byId.Success.ShouldBeTrue(byId.Error);
        byId.Entries.ShouldHaveSingleItem().ProfileName.ShouldBe("Client renamed");

        var unknown = await RecipeRunner().RunAsync(new RecipeRunApiRequest
        {
            TrustDomainId = trustDomainId, RecipeId = "rcp_00000000000000000000000000000000",
            ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], P12Password = Password, RequestedSans = [new ApiSanEntry { Type = "uri", Value = SanUri }],
        });
        unknown.Success.ShouldBeFalse();
        unknown.Refused.ShouldBeTrue();
    }

    private RecipeRunService RecipeRunner()
    {
        var ra = TestOperators.With(Permission.IssueFromRa, Permission.RevokeFromRa);
        return new RecipeRunService(_dbFactory, ra,
            new ClientIssuanceService(_dbFactory, ra, Core(ra)),
            new CertificateManagementService(_dbFactory, ra, NullLogger<CertificateManagementService>.Instance,
                new ChainValidationService(_dbFactory, ra, new NoHttpClientFactory(), NullLogger<ChainValidationService>.Instance),
                new CrlGenerationService(_dbFactory, ra, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider())));
    }

    private async Task<RecipeRunApiResult> RunRecipeAsync(string? fault = null, string keyAlgorithm = "ECDSA-P256")
    {
        var recipes = new CertificateRecipeService(_dbFactory, TestOperators.Full);
        var recipe = await recipes.SaveAsync(new CertificateRecipe
        {
            Name = "One client",
            Entries = [new CertificateRecipeEntry
            {
                Label = "client", Description = "The client certificate", CertificateProfileId = _profileId,
                KeyAlgorithm = keyAlgorithm, Fault = fault,
            }],
        });
        await recipes.SetOfferedAsync(_trustDomainId, [recipe.Id]);

        var ra = TestOperators.With(Permission.IssueFromRa, Permission.RevokeFromRa);
        var runner = new RecipeRunService(_dbFactory, ra,
            new ClientIssuanceService(_dbFactory, ra, Core(ra)),
            new CertificateManagementService(_dbFactory, ra, NullLogger<CertificateManagementService>.Instance,
                new ChainValidationService(_dbFactory, ra, new NoHttpClientFactory(), NullLogger<ChainValidationService>.Instance),
                new CrlGenerationService(_dbFactory, ra, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider())));
        return await runner.RunAsync(new RecipeRunApiRequest
        {
            TrustDomainId = TrustDomainPublicId, RecipeId = recipe.PublicId,ClientId = "client-1", ClientRef = "client-1", AuthorizedExchangePurposes = [], P12Password = Password,
            RequestedSans = [new ApiSanEntry { Type = "uri", Value = SanUri }],
        });
    }

    private sealed class NoHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    // ---- reading certificates ----

    private async Task<X509Certificate2> StoredAsync(int issuedCertificateId)
    {
        await using var db = _dbFactory.CreateDbContext();
        return X509Certificate2.CreateFromPem((await db.IssuedCertificates.SingleAsync(c => c.Id == issuedCertificateId)).X509CertificatePem);
    }

    private static string Shape(X509Certificate2 certificate) => string.Join("\n", ProfileExtensions.Select(oid =>
        certificate.Extensions[oid] is { } extension
            ? $"{oid} critical={extension.Critical} {Convert.ToHexString(extension.RawData)}"
            : $"{oid} absent"));

    private static string Ascii(X509Certificate2 certificate, string oid) =>
        Encoding.ASCII.GetString(certificate.Extensions[oid].ShouldNotBeNull().RawData);

    /// <summary>A client certificate from the CA with the profile's key usage and no addresses or policies.</summary>
    private static X509Certificate2 BareCertificate(X509Certificate2 issuer, bool clientAuth, Action<SubjectAlternativeNameBuilder>? more = null)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=issued earlier", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(clientAuth ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1")], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddUri(new Uri(SanUri));
        more?.Invoke(names);
        request.CertificateExtensions.Add(names.Build());
        return request.Create(issuer, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(12));
    }

    // ---- seed ----

    private async Task SeedAsync(string? baseUrl = "http://pki.example.test/")
    {
        await using var db = _dbFactory.CreateDbContext();

        var trustDomain = new TrustDomain { PublicId = TrustDomainPublicId, Name = TrustDomainName, Enabled = true, ApiSoftwareP12 = true };
        db.TrustDomains.Add(trustDomain);
        var profile = new CertificateProfile
        {
            PublicId = ProfilePublicId,
            Name = "Client",
            CertificateType = CertificateType.EndEntityClient,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            AllowedKeys = TestKeys.AnySigning,
            ValidityDays = 365,
            KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
            IsKeyUsageCritical = true,
            ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
            CertificatePolicyOids = "1.3.6.1.4.1.99999.1",
            HashAlgorithm = "SHA256",
            SubjectAltNameTypes = "URI",
            IncludeCdp = true,
            IncludeAia = true,
        };
        db.CertificateProfiles.Add(profile);
        await db.SaveChangesAsync();
        if (baseUrl != null)
            db.TrustDomainBaseUrls.Add(new TrustDomainBaseUrl { TrustDomainId = trustDomain.Id, Url = baseUrl });

        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Rules Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using var rootCert = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(10));

        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Rules Intermediate CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using var caPublic = caRequest.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5),
            RandomNumberGenerator.GetBytes(12));
        using var caCert = caPublic.CopyWithPrivateKey(caKey);

        var root = Ca(rootCert, "Rules Root CA", trustDomain.Id, null, withKey: false);
        db.CaCertificates.Add(root);
        await db.SaveChangesAsync();
        var ca = Ca(caCert, "Rules Intermediate CA", trustDomain.Id, root.Id, withKey: true);
        db.CaCertificates.Add(ca);
        await db.SaveChangesAsync();

        (_trustDomainId, _profileId, _caId) = (trustDomain.Id, profile.Id, ca.Id);

        static CaCertificate Ca(X509Certificate2 certificate, string name, int trustDomainId, int? parentId, bool withKey) => new()
        {
            TrustDomainId = trustDomainId, ParentId = parentId, Name = name, Subject = certificate.Subject,
            X509CertificatePem = certificate.ExportCertificatePem(),
            EncryptedPfxBytes = withKey ? certificate.Export(X509ContentType.Pkcs12, "test") : null,
            PfxPassword = withKey ? "test" : null,
            Thumbprint = certificate.Thumbprint, SerialNumber = certificate.SerialNumber, KeyAlgorithm = "RSA", KeySize = 2048,
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
        };
    }
}
