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
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using Sigyll.Contracts;
using Xunit;

namespace Sigyll.Signing.Tests;

/// <summary>
/// Issuance for an API client of the portal: from the client's CSR, or with a key made by the CA and returned once
/// as a P12 where the trust domain allows it.
/// </summary>
public class ClientIssuanceServiceTests
{
    private const string Password = "client-chosen-p12-password";
    private const string TrustDomainId = "td_test";
    private const string ClientProfileId = "prof_client";
    private const string CaProfileId = "prof_intermediate";
    private readonly TestDbContextFactory _dbFactory = new();

    private ClientIssuanceService Service(IOperatorContext? operatorContext = null)
    {
        operatorContext ??= TestOperators.Full;
        return new ClientIssuanceService(_dbFactory, operatorContext,
            new CertificateIssuanceService(_dbFactory, operatorContext, NullLogger<CertificateIssuanceService>.Instance));
    }

    private static ClientIssuanceApiRequest P12Request(string algorithm) => new()
    {
        TrustDomainId = TrustDomainId,
        ProfileId = ClientProfileId,
        ClientId = "client-1", ClientRef = "client-1",
        RequesterRef = "someone@example.test",
        KeyAlgorithm = algorithm,
        P12Password = Password,
        AuthorizedExchangePurposes = [],
        RequestedSans = [new ApiSanEntry { Type = "uri", Value = "https://fhir.example.test/r4" }],
    };

    [Theory]
    [InlineData("RSA-2048")]
    [InlineData("ECDSA-P256")]
    [InlineData("ECDSA-P384")]
    [InlineData("ECDSA-P521")]
    public async Task AKeyMadeByTheCa_ComesBackOnceAsAP12ThatLoads(string algorithm)
    {
        await SeedAsync(softwareP12: true);

        var result = await Service().IssueAsync(P12Request(algorithm));

        result.Success.ShouldBeTrue(result.Error);
        result.KeyAlgorithm.ShouldBe(algorithm);
        await ShouldBeAUsableP12Async(result, expectRoot: false);
    }

    /// <summary>The curve in the certificate and in the P12 is the one asked for, and the two halves belong together.</summary>
    [Theory]
    [InlineData("ECDSA-P256", 256)]
    [InlineData("ECDSA-P384", 384)]
    [InlineData("ECDSA-P521", 521)]
    public async Task AnEcKeyMadeByTheCa_IsOnTheCurveAskedFor_InTheCertificateAndInTheP12(string algorithm, int bits)
    {
        await SeedAsync(softwareP12: true);
        await AllowKeysAsync(algorithm);

        var result = await Service().IssueAsync(P12Request(algorithm));

        result.Success.ShouldBeTrue(result.Error);
        result.KeyAlgorithm.ShouldBe(algorithm);
        using var certificate = X509Certificate2.CreateFromPem(result.CertificatePem!);
        using var publicKey = certificate.GetECDsaPublicKey();
        publicKey.ShouldNotBeNull().KeySize.ShouldBe(bits);

        using var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(result.Pkcs12Base64!), Password);
        using var privateKey = loaded.GetECDsaPrivateKey();
        privateKey.ShouldNotBeNull().KeySize.ShouldBe(bits);
        var data = "signed with the key in the P12"u8.ToArray();
        publicKey.VerifyData(data, privateKey.SignData(data, HashAlgorithmName.SHA512), HashAlgorithmName.SHA512).ShouldBeTrue();
    }

    [Fact]
    public async Task AP521Key_IsRefused_WhenTheProfileDoesNotAllowIt()
    {
        await SeedAsync(softwareP12: true);
        await AllowKeysAsync("ECDSA-P256;ECDSA-P384");

        var refused = await Service().IssueAsync(P12Request("ECDSA-P521"));

        refused.Success.ShouldBeFalse();
        refused.Error.ShouldBe("Certificate Profile 'Client' does not allow a ECDSA-P521 key. It allows: RSA-2048, ECDSA-P256, ECDSA-P384.");
        refused.Pkcs12Base64.ShouldBeNull();
        await using var db = _dbFactory.CreateDbContext();
        (await db.IssuedCertificates.CountAsync()).ShouldBe(0);
    }

    /// <summary>Every key an app is told the CA can make has to be one the CA knows how to make.</summary>
    [Fact]
    public void EveryKeyOfferedToApiClients_IsOneTheCaCanMake_AndOneAProfileCanAllow()
    {
        foreach (var name in ClientKeyAlgorithms.All)
        {
            ClientIssuanceService.ParseKeyAlgorithm(name).ShouldNotBeNull(name);
            ProfileKeys.Normalize(name).ShouldBe(name);
        }
    }

    [Fact]
    public async Task AnOrderWithTheIdOfAProfileSinceMerged_GetsACertificateFromTheProfileItWasMergedInto()
    {
        await SeedAsync(softwareP12: true);
        int oldId, clientId;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var client = await db.CertificateProfiles.SingleAsync(p => p.Name == "Client");
            var old = client.Copy();
            (old.Id, old.PublicId, old.Name, old.AllowedKeys, old.KeyAlgorithm, old.KeySize, old.EcdsaCurve) = (0, "prof_client-p256", "Client (ECDSA P-256)", null, "ECDSA", 0, "nistP256");
            db.CertificateProfiles.Add(old);
            await db.SaveChangesAsync();
            (oldId, clientId) = (old.Id, client.Id);
        }

        var merged = await new CertificateProfileMergeService(_dbFactory, TestOperators.Full).MergeAsync(oldId, clientId, addKeys: true, acceptValidity: false);
        merged.Merged.ShouldBeTrue(merged.Error);

        var request = P12Request("ECDSA-P256");
        request.ProfileId = "prof_client-p256";
        var result = await Service().IssueAsync(request);

        result.Success.ShouldBeTrue(result.Error);
        await using var after = _dbFactory.CreateDbContext();
        (await after.IssuedCertificates.SingleAsync()).ProfileId.ShouldBe(clientId);
    }

    [Fact]
    public async Task AnMlDsa87Key_ComesBackAsAP12ThatLoads()
    {
        if (!MLDsa.IsSupported) return;   // not on this platform's crypto library
        await SeedAsync(softwareP12: true);

        var result = await Service().IssueAsync(P12Request("ML-DSA-87"));

        result.Success.ShouldBeTrue(result.Error);
        result.KeyAlgorithm.ShouldBe("ML-DSA-87");
        using var loaded = X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(result.Pkcs12Base64!), Password);
        loaded.HasPrivateKey.ShouldBeTrue();
        using var key = loaded.GetMLDsaPrivateKey();
        key.ShouldNotBeNull();
        key.Algorithm.ShouldBe(MLDsaAlgorithm.MLDsa87);
    }

    [Fact]
    public void ATrustDomain_PutsTheRootInTheP12_UnlessSwitchedOff()
    {
        new TrustDomain { Name = "New" }.ApiP12IncludesRoot.ShouldBeTrue();
        new Sigyll.Common.ViewModels.TrustDomainViewModel().ApiP12IncludesRoot.ShouldBeTrue();
    }

    [Fact]
    public async Task TheP12_HoldsTheRoot_OnlyWhereTheTrustDomainSaysSo()
    {
        await SeedAsync(softwareP12: true, includesRoot: true);

        var result = await Service().IssueAsync(P12Request("ECDSA-P256"));

        result.Success.ShouldBeTrue(result.Error);
        await ShouldBeAUsableP12Async(result, expectRoot: true);
    }

    [Fact]
    public async Task WithoutTheTrustDomainSetting_AKeyIsRefused_AndACsrStillWorks()
    {
        await SeedAsync(softwareP12: false);

        var refused = await Service().IssueAsync(P12Request("RSA-2048"));
        refused.Success.ShouldBeFalse();
        refused.Refused.ShouldBeTrue();
        refused.Error!.ShouldContain("Send a CSR");

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = P12Request("unused");
        request.KeyAlgorithm = null;
        request.P12Password = null;
        request.CsrPem = new CertificateRequest("CN=from the csr, O=Csr Org", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var issued = await Service().IssueAsync(request);

        issued.Success.ShouldBeTrue(issued.Error);
        issued.Pkcs12Base64.ShouldBeNull();
        issued.Subject.ShouldBe("CN=from the csr, O=Csr Org");
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
        using var publicKey = certificate.GetECDsaPublicKey()!;
        publicKey.ExportSubjectPublicKeyInfo().ShouldBe(key.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public async Task APassword_IsAlwaysTheClients()
    {
        await SeedAsync(softwareP12: true);
        var request = P12Request("RSA-2048");
        request.P12Password = "";

        var result = await Service().IssueAsync(request);

        result.Success.ShouldBeFalse();
        result.Error!.ShouldContain("P12 password is required");
        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
    }

    [Fact]
    public async Task TheSubject_IsTheClientsFields_OrTheFirstSan_AndSansKeepTheirOrder()
    {
        await SeedAsync(softwareP12: true);
        var request = P12Request("ECDSA-P256");
        request.RequestedSans =
        [
            new ApiSanEntry { Type = "uri", Value = "https://second.example.test/r4" },
            new ApiSanEntry { Type = "uri", Value = "https://first.example.test/r4" },
            new ApiSanEntry { Type = "dns", Value = "first.example.test" },
        ];

        var plain = await Service().IssueAsync(request);
        plain.Success.ShouldBeTrue(plain.Error);
        plain.Subject.ShouldBe("CN=https://second.example.test/r4");

        request.Subject = new ClientSubject
        {
            Organization = "Example, Inc.", OrganizationalUnit = "Testing", Locality = "Portland",
            StateOrProvince = "Oregon", Country = "us",
        };
        var named = await Service().IssueAsync(request);
        named.Success.ShouldBeTrue(named.Error);
        using var certificate = X509Certificate2.CreateFromPem(named.CertificatePem!);
        certificate.Subject
            .ShouldBe("CN=https://second.example.test/r4, OU=Testing, O=\"Example, Inc.\", L=Portland, S=Oregon, C=US");

        var san = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        // Read from the extension itself: how a platform prints it differs. 6 is a URI, 2 a DNS name.
        var names = new System.Formats.Asn1.AsnReader(san.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var written = new List<string>();
        while (names.HasData)
        {
            var tag = names.PeekTag();
            written.Add($"{tag.TagValue}:{names.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, tag)}");
        }
        written.ShouldBe(["6:https://second.example.test/r4", "6:https://first.example.test/r4", "2:first.example.test"]);

        request.Subject = new ClientSubject { Country = "USA" };
        var bad = await Service().IssueAsync(request);
        bad.Success.ShouldBeFalse();
        bad.Error!.ShouldContain("two letters");
    }

    [Fact]
    public async Task ACsr_CanBeGivenAnotherSubject_AndAnEmptyOneGetsTheFirstSan()
    {
        await SeedAsync(softwareP12: false);
        using var key = RSA.Create(2048);
        var request = P12Request("unused");
        request.KeyAlgorithm = null;
        request.P12Password = null;
        request.CsrPem = new CertificateRequest("CN=from the csr", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSigningRequestPem();
        request.Subject = new ClientSubject { CommonName = "chosen by the client", Organization = "Example" };

        var renamed = await Service().IssueAsync(request);
        renamed.Success.ShouldBeTrue(renamed.Error);
        renamed.Subject.ShouldBe("CN=chosen by the client, O=Example");

        request.Subject = null;
        request.CsrPem = new CertificateRequest(new X500DistinguishedName(""), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSigningRequestPem();
        var unnamed = await Service().IssueAsync(request);
        unnamed.Success.ShouldBeTrue(unnamed.Error);
        unnamed.Subject.ShouldBe("CN=https://fhir.example.test/r4");
    }

    [Fact]
    public async Task Validity_IsTheProfiles_OrShorter_NeverLonger()
    {
        await SeedAsync(softwareP12: true);
        var request = P12Request("ECDSA-P256");

        request.ValidityDays = 30;
        var shorter = await Service().IssueAsync(request);
        shorter.Success.ShouldBeTrue(shorter.Error);
        (shorter.NotAfter!.Value - shorter.NotBefore!.Value).TotalDays.ShouldBe(30, 0.01);

        request.ValidityDays = 366;
        var longer = await Service().IssueAsync(request);
        longer.Success.ShouldBeFalse();
        longer.Error!.ShouldContain("between 1 and 365");
    }

    [Fact]
    public async Task BadRequests_AreRefusedBeforeAnythingIsIssued()
    {
        await SeedAsync(softwareP12: true);

        var both = P12Request("RSA-2048");
        both.CsrPem = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----";
        (await Service().IssueAsync(both)).Error!.ShouldContain("not both");

        var unknownKey = P12Request("RSA-1024");
        (await Service().IssueAsync(unknownKey)).Error!.ShouldContain("Unknown key algorithm");

        var noSans = P12Request("RSA-2048");
        noSans.RequestedSans = [];
        (await Service().IssueAsync(noSans)).Error!.ShouldContain("At least one");

        var caProfile = P12Request("RSA-2048");
        caProfile.ProfileId = CaProfileId;
        (await Service().IssueAsync(caProfile)).Error!.ShouldContain("Unknown profile");

        // The trust domain and the profile are said by id: none, or a name in its place, finds nothing.
        foreach (var notAnId in new[] { null, "", " ", "Client" })
        {
            var noProfile = P12Request("RSA-2048");
            noProfile.ProfileId = notAnId;
            (await Service().IssueAsync(noProfile)).Error.ShouldBe($"Unknown profile '{notAnId}'.");
        }
        foreach (var notAnId in new[] { null, "", " ", "Test TD" })
        {
            var noTrustDomain = P12Request("RSA-2048");
            noTrustDomain.TrustDomainId = notAnId;
            (await Service().IssueAsync(noTrustDomain)).Error.ShouldBe($"Unknown or disabled trust domain '{notAnId}'.");
        }

        await Should.ThrowAsync<OperatorAccessDeniedException>(
            () => Service(TestOperators.With(Permission.View)).IssueAsync(P12Request("RSA-2048")));

        await using var db = _dbFactory.CreateDbContext();
        db.IssuedCertificates.ShouldBeEmpty();
    }

    [Fact]
    public async Task AClientsCertificate_IsRevokedBySerial_Once_AndACaCertificateNever()
    {
        await SeedAsync(softwareP12: true);
        var issued = await Service().IssueAsync(P12Request("ECDSA-P256"));
        issued.Success.ShouldBeTrue(issued.Error);
        var management = Management(TestOperators.With(Permission.RevokeFromRa));

        // Another client's word is not enough, nor is an empty one, whoever the portal says is asking.
        foreach (var other in new[] { "client-2", "CLIENT-1", " " })
            (await management.RevokeForClientAsync(issued.SerialNumber!, 1, other, "client-1", "client-1")).Success.ShouldBeFalse();
        await using (var before = _dbFactory.CreateDbContext())
        {
            var held = before.IssuedCertificates.Single();
            (held.IsRevoked, held.IssuedThroughRa, held.ApiClientId).ShouldBe((false, true, "client-1"));
        }

        var revoked = await management.RevokeForClientAsync(issued.SerialNumber!.ToLowerInvariant(), 1, "client-1", "client-1", "client-1");
        revoked.Success.ShouldBeTrue(revoked.Error);
        revoked.AlreadyRevoked.ShouldBeFalse();
        revoked.CrlError.ShouldBeNull();

        var again = await management.RevokeForClientAsync(issued.SerialNumber!, null, "client-1", "client-1", "staff@example.test");
        again.Success.ShouldBeTrue();
        again.AlreadyRevoked.ShouldBeTrue();

        // It is on the CRL, so asking again made no other. Had that CRL failed, asking again would make it.
        await using (var crls = _dbFactory.CreateDbContext())
        {
            crls.Crls.RemoveRange(crls.Crls.ToList().ShouldHaveSingleItem());
            await crls.SaveChangesAsync();
        }
        (await management.RevokeForClientAsync(issued.SerialNumber!, null, "client-1", "client-1", "client-1")).AlreadyRevoked.ShouldBeTrue();

        await using var db = _dbFactory.CreateDbContext();
        var row = db.IssuedCertificates.Single();
        row.IsRevoked.ShouldBeTrue();
        row.RevocationReason.ShouldBe(1);
        db.Crls.ShouldNotBeEmpty();

        var caSerial = db.CaCertificates.First().SerialNumber;
        (await management.RevokeForClientAsync(caSerial, null, "client-1", "client-1", "client-1")).Success.ShouldBeFalse();
        (await management.RevokeForClientAsync(issued.SerialNumber!, 6, "client-1", "client-1", "client-1")).Success.ShouldBeFalse();
        db.CaCertificates.ShouldAllBe(c => !c.IsRevoked);
    }

    [Fact]
    public async Task ACertificateAnOlderSigyllIssuedForAClient_IsKnownFromTheAuditTrail()
    {
        await SeedAsync(softwareP12: true);
        var portal = TestOperators.As(OperatorIdentity.System("ra-client", Permission.IssueFromRa, Permission.RevokeFromRa));
        var order = P12Request("ECDSA-P256");
        order.ClientId = "api-Ab_1-c";
        order.ClientRef = "api-Ab_1-c ('Records, for API client api-Zz')";
        var issued = await Service(portal).IssueAsync(order);
        issued.Success.ShouldBeTrue(issued.Error);
        // An operator's certificate has no such record, whatever it is called.
        var operators = await Service(TestOperators.Full).IssueAsync(order);
        await using (var db = _dbFactory.CreateDbContext())
        {
            // As a Sigyll that does not know the two columns leaves them.
            foreach (var row in db.IssuedCertificates) (row.IssuedThroughRa, row.ApiClientId) = (false, null);
            await db.SaveChangesAsync();
        }

        (await Management(portal).RevokeForClientAsync(issued.SerialNumber!, 1, "api-Zz", "x", "x")).Success.ShouldBeFalse();
        (await Management(portal).RevokeForClientAsync(operators.SerialNumber!, 1, "api-Ab_1-c", "x", "x")).Success.ShouldBeFalse();
        var revoked = await Management(portal).RevokeForClientAsync(issued.SerialNumber!, 1, "api-Ab_1-c", "x", "x");

        revoked.Success.ShouldBeTrue(revoked.Error);
        await using var after = _dbFactory.CreateDbContext();
        var held = after.IssuedCertificates.Single(c => c.SerialNumber == issued.SerialNumber);
        (held.IsRevoked, held.IssuedThroughRa, held.ApiClientId).ShouldBe((true, true, "api-Ab_1-c"));
        after.IssuedCertificates.Single(c => c.SerialNumber == operators.SerialNumber).IsRevoked.ShouldBeFalse();
    }

    [Fact]
    public async Task ACrlTheCaDidNotSign_DoesNotCountAsListingARevokedCertificate()
    {
        await SeedAsync(softwareP12: true);
        var issued = await Service().IssueAsync(P12Request("ECDSA-P256"));
        var management = Management(TestOperators.With(Permission.RevokeFromRa));
        (await management.RevokeForClientAsync(issued.SerialNumber!, 1, "client-1", "client-1", "client-1")).Success.ShouldBeTrue();
        await using (var db = _dbFactory.CreateDbContext())
        {
            db.Crls.Single().SignatureValid = false;
            await db.SaveChangesAsync();
        }

        (await management.RevokeForClientAsync(issued.SerialNumber!, 1, "client-1", "client-1", "client-1")).AlreadyRevoked.ShouldBeTrue();

        await using var after = _dbFactory.CreateDbContext();
        after.Crls.Count(c => c.SignatureValid).ShouldBe(1);
    }

    private CertificateManagementService Management(IOperatorContext operatorContext)
    {
        var httpFactory = new NoHttpClientFactory();
        return new CertificateManagementService(_dbFactory, operatorContext,
            NullLogger<CertificateManagementService>.Instance,
            new ChainValidationService(_dbFactory, operatorContext, httpFactory, NullLogger<ChainValidationService>.Instance),
            new CrlGenerationService(_dbFactory, operatorContext, NullLogger<CrlGenerationService>.Instance, new LocalSigningProvider()));
    }

    private sealed class NoHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    /// <summary>The P12 loads with the client's password, has the new key, the issuing CA, and the root only if asked.</summary>
    private async Task ShouldBeAUsableP12Async(ClientIssuanceApiResult result, bool expectRoot)
    {
        result.Pkcs12Base64.ShouldNotBeNullOrEmpty();
        var bytes = Convert.FromBase64String(result.Pkcs12Base64);

        using var leaf = X509CertificateLoader.LoadPkcs12(bytes, Password);
        leaf.HasPrivateKey.ShouldBeTrue();
        leaf.SerialNumber.ShouldBe(result.SerialNumber);
        leaf.Thumbprint.ShouldBe(result.Thumbprint);
        Should.Throw<CryptographicException>(() => X509CertificateLoader.LoadPkcs12(bytes, "not the password"));

        var all = X509CertificateLoader.LoadPkcs12Collection(bytes, Password);
        var subjects = all.Select(c => c.Subject).ToList();
        subjects.ShouldContain("CN=Test Intermediate CA");
        if (expectRoot) subjects.ShouldContain("CN=Test Root CA");
        else subjects.ShouldNotContain("CN=Test Root CA");
        all.Count.ShouldBe(expectRoot ? 3 : 2);
        foreach (var c in all) c.Dispose();

        // The chain is returned whole beside the P12, root included, and the CA keeps no key.
        result.ChainPem!.ShouldContain("BEGIN CERTIFICATE");
        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(result.ChainPem);
        chain.Count.ShouldBe(2);

        await using var db = _dbFactory.CreateDbContext();
        var row = db.IssuedCertificates.Single(c => c.SerialNumber == result.SerialNumber);
        row.EncryptedPfxBytes.ShouldBeNull();
        row.PfxPassword.ShouldBeNull();
    }

    [Fact]
    public async Task AProfileTheTrustDomainDoesNotOffer_IsRefused_WithACsrAndWithAKeyMadeHere()
    {
        await SeedAsync(softwareP12: true);
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = await db.TrustDomains.SingleAsync();
            var kept = await db.CertificateProfiles.Where(p => p.Name != "Client").Select(p => p.Id).ToListAsync();
            await TrustDomainProfiles.SetAsync(db, trustDomain.Id, kept);
            await db.SaveChangesAsync();
        }
        const string message = "Certificate Profile 'Client' is not offered in Trust Domain 'Test TD'. Add it in the trust domain's settings.";

        var withKey = await Service().IssueAsync(P12Request("ECDSA-P256"));
        withKey.Success.ShouldBeFalse();
        withKey.Error.ShouldBe(message);
        // Not the "this trust domain makes no keys" refusal, which the portal reports differently.
        withKey.Refused.ShouldBeFalse();
        withKey.Pkcs12Base64.ShouldBeNull();

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = P12Request("unused");
        request.KeyAlgorithm = null;
        request.P12Password = null;
        request.CsrPem = new CertificateRequest("CN=from the csr", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var withCsr = await Service().IssueAsync(request);
        withCsr.Success.ShouldBeFalse();
        withCsr.Error.ShouldBe(message);

        await using var after = _dbFactory.CreateDbContext();
        (await after.IssuedCertificates.CountAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task WithTwoHierarchies_AnOrderIsRefused_UntilOneCaIsChosen_AndThenThatCaSigns()
    {
        await SeedAsync(softwareP12: true);
        int firstIntermediate;
        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = await db.TrustDomains.SingleAsync();
            firstIntermediate = await db.CaCertificates.Where(c => c.ParentId != null).Select(c => c.Id).SingleAsync();
            // Added later, so the newer of the two: the one that used to sign without anyone having said so.
            await AddHierarchyAsync(db, trustDomain.Id, "Other");
        }

        var refused = await Service().IssueAsync(P12Request("ECDSA-P256"));
        refused.Success.ShouldBeFalse();
        refused.Error.ShouldBe("More than one CA in trust domain 'Test TD' can sign and none is chosen to sign orders. " +
            "Choose one in the trust domain's settings.");
        await using (var db = _dbFactory.CreateDbContext())
            (await db.IssuedCertificates.CountAsync()).ShouldBe(0);

        var trustDomains = new TrustDomainService(_dbFactory, TestOperators.Full, NullLogger<TrustDomainService>.Instance);
        int trustDomainId;
        await using (var db = _dbFactory.CreateDbContext())
            trustDomainId = await db.TrustDomains.Select(t => t.Id).SingleAsync();
        (await trustDomains.GetAsync(trustDomainId))!.OrdersNeedAnIssuer.ShouldBeTrue();

        await Should.ThrowAsync<OperatorAccessDeniedException>(() =>
            new TrustDomainService(_dbFactory, TestOperators.With(Permission.View, Permission.Operate), NullLogger<TrustDomainService>.Instance)
                .SetOrderIssuingCaAsync(trustDomainId, firstIntermediate));
        await trustDomains.SetOrderIssuingCaAsync(trustDomainId, firstIntermediate);

        var view = (await trustDomains.GetAsync(trustDomainId))!;
        view.OrdersNeedAnIssuer.ShouldBeFalse();
        view.OrderIssuers.Select(c => c.Name).ShouldBe(["Other Intermediate CA", "Test Intermediate CA"]);

        var issued = await Service().IssueAsync(P12Request("ECDSA-P256"));
        issued.Success.ShouldBeTrue(issued.Error);
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
        certificate.Issuer.ShouldBe("CN=Test Intermediate CA");

        await using (var db = _dbFactory.CreateDbContext())
        {
            (await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.TrustDomainOrderIssuerChanged))
                .Detail!.ShouldContain("'Test Intermediate CA'");
            // The chosen CA stops signing: orders are refused, not handed to the other one.
            (await db.CaCertificates.SingleAsync(c => c.Id == firstIntermediate)).Enabled = false;
            await db.SaveChangesAsync();
        }
        var afterwards = await Service().IssueAsync(P12Request("ECDSA-P256"));
        afterwards.Success.ShouldBeFalse();
        afterwards.Error.ShouldBe("The CA chosen to sign orders in trust domain 'Test TD' can no longer sign. " +
            "Choose another in the trust domain's settings.");

        // A CA from elsewhere, or one that cannot sign, is not a choice.
        await Should.ThrowAsync<ArgumentException>(() => trustDomains.SetOrderIssuingCaAsync(trustDomainId, firstIntermediate + 1000));
    }

    [Fact]
    public async Task AnOrder_CarriesTheCrlAndIssuerAddresses_TheProfileAsksFor()
    {
        await SeedAsync(softwareP12: true);
        await using (var db = _dbFactory.CreateDbContext())
        {
            var profile = await db.CertificateProfiles.SingleAsync(p => p.Name == "Client");
            profile.IncludeCdp = true;
            profile.IncludeAia = true;
            await db.SaveChangesAsync();
        }

        // The CA has no address and no base URL to give it one: refused, where it used to go out with neither.
        var refused = await Service().IssueAsync(P12Request("ECDSA-P256"));
        refused.Success.ShouldBeFalse();
        refused.Error.ShouldBe("Certificate Profile 'Client' includes a CRL address, and CA 'Test Intermediate CA' has no CRL " +
            "address to write into certificates. Set one under Published addresses on the CA's page.");

        await using (var db = _dbFactory.CreateDbContext())
        {
            var trustDomain = await db.TrustDomains.SingleAsync();
            db.TrustDomainBaseUrls.Add(new TrustDomainBaseUrl { TrustDomainId = trustDomain.Id, Url = "http://crl.example.test/" });
            await db.SaveChangesAsync();
        }

        var issued = await Service().IssueAsync(P12Request("ECDSA-P256"));
        issued.Success.ShouldBeTrue(issued.Error);
        using var certificate = X509Certificate2.CreateFromPem(issued.CertificatePem!);
        AddressIn(certificate, "2.5.29.31").ShouldContain("http://crl.example.test/crls/Test%20Intermediate%20CA.crl");
        AddressIn(certificate, "1.3.6.1.5.5.7.1.1").ShouldContain("http://crl.example.test/certs/Test%20Intermediate%20CA.cer");

        static string AddressIn(X509Certificate2 certificate, string oid) =>
            System.Text.Encoding.ASCII.GetString(certificate.Extensions[oid].ShouldNotBeNull().RawData);
    }

    /// <summary>The keys profile "Client" allows besides its default, RSA-2048.</summary>
    private async Task AllowKeysAsync(string allowedKeys)
    {
        await using var db = _dbFactory.CreateDbContext();
        (await db.CertificateProfiles.SingleAsync(p => p.PublicId == ClientProfileId)).AllowedKeys = allowedKeys;
        await db.SaveChangesAsync();
    }

    private async Task SeedAsync(bool softwareP12, bool includesRoot = false)
    {
        await using var db = _dbFactory.CreateDbContext();

        var trustDomain = new TrustDomain
        {
            PublicId = TrustDomainId, Name = "Test TD", Enabled = true, ApiSoftwareP12 = softwareP12, ApiP12IncludesRoot = includesRoot,
        };
        db.TrustDomains.Add(trustDomain);
        db.CertificateProfiles.Add(new CertificateProfile
        {
            PublicId = ClientProfileId,
            Name = "Client",
            CertificateType = CertificateType.EndEntityClient,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            AllowedKeys = TestKeys.AnySigning,
            ValidityDays = 365,
            KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
            IsKeyUsageCritical = true,
            ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
            HashAlgorithm = "SHA256",
        });
        db.CertificateProfiles.Add(new CertificateProfile
        {
            PublicId = CaProfileId, Name = "Intermediate", CertificateType = CertificateType.IntermediateCa, KeyAlgorithm = "RSA", KeySize = 2048,
        });
        await db.SaveChangesAsync();

        await AddHierarchyAsync(db, trustDomain.Id, "Test");
    }

    /// <summary>A root without a key and an intermediate with one, named "<paramref name="name"/> Root CA" and "… Intermediate CA".</summary>
    private static async Task AddHierarchyAsync(Sigyll.Common.Data.SigyllDbContext db, int trustDomainId, string name)
    {
        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest($"CN={name} Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using var rootCert = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(10));

        using var intermediateKey = RSA.Create(2048);
        var intermediateRequest = new CertificateRequest($"CN={name} Intermediate CA", intermediateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        using var intermediatePublic = intermediateRequest.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(5), RandomNumberGenerator.GetBytes(12));
        using var intermediateCert = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        var root = new CaCertificate
        {
            TrustDomainId = trustDomainId,
            Name = $"{name} Root CA",
            Subject = rootCert.Subject,
            X509CertificatePem = rootCert.ExportCertificatePem(),
            Thumbprint = rootCert.Thumbprint,
            SerialNumber = rootCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = rootCert.NotBefore,
            NotAfter = rootCert.NotAfter,
        };
        db.CaCertificates.Add(root);
        await db.SaveChangesAsync();

        db.CaCertificates.Add(new CaCertificate
        {
            TrustDomainId = trustDomainId,
            ParentId = root.Id,
            Name = $"{name} Intermediate CA",
            Subject = intermediateCert.Subject,
            X509CertificatePem = intermediateCert.ExportCertificatePem(),
            EncryptedPfxBytes = intermediateCert.Export(X509ContentType.Pkcs12, "test"),
            PfxPassword = "test",
            Thumbprint = intermediateCert.Thumbprint,
            SerialNumber = intermediateCert.SerialNumber,
            KeyAlgorithm = "RSA",
            KeySize = 2048,
            NotBefore = intermediateCert.NotBefore,
            NotAfter = intermediateCert.NotAfter,
        });
        await db.SaveChangesAsync();
    }
}
