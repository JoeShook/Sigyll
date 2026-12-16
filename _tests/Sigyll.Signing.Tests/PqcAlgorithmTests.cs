#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using Sigyll.Common.Services.Pqc;
using Sigyll.Common.Services.Signing;

namespace Sigyll.Signing.Tests;

public class PqcAlgorithmTests
{
    [Fact]
    public void Catalog_CoversEveryRuntimeParameterSet()
    {
        var names = RuntimeNames(typeof(MLDsaAlgorithm))
            .Concat(RuntimeNames(typeof(SlhDsaAlgorithm)))
            .Concat(RuntimeNames(typeof(MLKemAlgorithm)))
            .Concat(RuntimeNames(typeof(CompositeMLDsaAlgorithm)))
            .ToArray();

        names.Length.ShouldBeGreaterThan(30);
        foreach (var name in names)
        {
            PqcAlgorithms.TryGet(name, out var info).ShouldBeTrue($"missing {name}");
            info.Id.ShouldBe(name);
            info.Id.Length.ShouldBeLessThanOrEqualTo(64);
        }

        PqcAlgorithms.ParameterSets.Count.ShouldBe(names.Length);
    }

    [Fact]
    public void Canonicalize_AcceptsFamilyPlusSize()
    {
        PqcAlgorithms.Canonicalize("ML-DSA", 87).ShouldBe("ML-DSA-87");
        PqcAlgorithms.Canonicalize("ML-KEM", 1024).ShouldBe("ML-KEM-1024");
        PqcAlgorithms.Canonicalize("ML-DSA-65", 0).ShouldBe("ML-DSA-65");
        PqcAlgorithms.Canonicalize("RSA", 2048).ShouldBeNull();
    }

    [Fact]
    public void Every_profile_algorithm_says_what_it_is_for()
    {
        foreach (var family in PqcAlgorithms.ProfileFamilies)
            PqcAlgorithms.FamilyLabel(family).ShouldStartWith(family + ": ");

        PqcAlgorithms.PurposeOf("ML-KEM").ShouldContain("cannot sign");
        PqcAlgorithms.PurposeOf("ML-DSA-87").ShouldBe(PqcAlgorithms.PurposeOf("ML-DSA"));
        PqcAlgorithms.PurposeOf("ECDSA").ShouldContain("key agreement");
        // The one that cannot sign is not in among the ones that can.
        PqcAlgorithms.ProfileFamilies[^1].ShouldBe("ML-KEM");
    }

    [Theory]
    [InlineData("ML-KEM", X509KeyUsageFlags.DigitalSignature, false, "cannot sign")]
    [InlineData("ML-KEM", X509KeyUsageFlags.KeyEncipherment, true, "cannot be a CA")]
    [InlineData("ML-DSA", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false, "only signs")]
    [InlineData("SLH-DSA", X509KeyUsageFlags.KeyAgreement, false, "only signs")]
    [InlineData("Composite ML-DSA", X509KeyUsageFlags.DataEncipherment, false, "only signs")]
    public void A_post_quantum_key_asked_for_the_wrong_job_is_flagged(
        string family, X509KeyUsageFlags keyUsage, bool isCa, string expected) =>
        PqcAlgorithms.KeyUsageMismatch(family, keyUsage, isCa).ShouldNotBeNull().ShouldContain(expected);

    [Theory]
    [InlineData("ML-KEM", X509KeyUsageFlags.KeyEncipherment, false)]
    [InlineData("ML-KEM", X509KeyUsageFlags.KeyAgreement, false)]
    [InlineData("ML-DSA", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true)]
    [InlineData("RSA", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false)]
    [InlineData("ECDSA", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement, false)]
    public void Key_usages_that_fit_the_algorithm_are_not_flagged(string family, X509KeyUsageFlags keyUsage, bool isCa) =>
        PqcAlgorithms.KeyUsageMismatch(family, keyUsage, isCa).ShouldBeNull();

    [Theory]
    [InlineData("RSA", 2048, null, "SHA256", "RSA 2048-bit, SHA256")]
    [InlineData("ECDSA", 384, "nistP384", "SHA384", "ECDSA P-384, SHA384")]
    [InlineData("MLDSA87-ECDSA-P384-SHA512", 87, null, "Pure", "ML-DSA-87 + ECDSA P-384, signing only (post-quantum and classical together)")]
    [InlineData("ML-DSA-87", 87, null, "Pure", "ML-DSA-87 (NIST level 5), signing only (post-quantum)")]
    [InlineData("ML-KEM-1024", 1024, null, "Pure", "ML-KEM-1024 (NIST level 5), encryption only, cannot sign (post-quantum)")]
    public void A_profile_key_is_described_in_words(string algorithm, int keySize, string? curve, string hash, string expected) =>
        PqcAlgorithms.DescribeProfileKey(algorithm, keySize, curve, hash).ShouldBe(expected);

    [Theory]
    [InlineData(0x30500050L, "3.5.5")]
    [InlineData(0x300000D0L, "3.0.13")]
    public void An_OpenSSL_version_number_is_read_as_major_minor_patch(long number, string expected) =>
        HostPlatform.FormatOpenSslVersion(number).ShouldBe(expected);

    [Fact]
    public void The_host_says_what_it_runs_on_and_which_post_quantum_algorithms_work()
    {
        var host = HostPlatform.Current;

        host.OperatingSystem.ShouldNotBeNullOrWhiteSpace();
        host.Runtime.ShouldStartWith(".NET");
        host.CryptoLibrary.ShouldNotBeNullOrWhiteSpace();
        host.PqcAvailable.Concat(host.PqcMissing).Order()
            .ShouldBe(new[] { "Composite ML-DSA", "ML-DSA", "ML-KEM", "SLH-DSA" });
        host.PqcAvailable.Contains("ML-DSA").ShouldBe(PqcAlgorithms.IsSupported("ML-DSA-87"));
    }

    [Fact]
    public void Kem_CannotSignACsr()
    {
        PqcAlgorithms.IsKem("ML-KEM-768").ShouldBeTrue();
        PqcAlgorithms.IsKem("ML-DSA-87").ShouldBeFalse();
        PqcAlgorithms.CsrAlgorithms.ShouldContain("ML-DSA-87");
        PqcAlgorithms.CsrAlgorithms.ShouldContain("SLH-DSA-SHA2-128s");
        PqcAlgorithms.CsrAlgorithms.ShouldNotContain("ML-KEM-1024");

        var ex = Should.Throw<InvalidOperationException>(() => CsrSigningKey.Generate("ML-KEM-1024", 1024));
        ex.Message.ShouldContain("cannot sign");
    }

    [Fact]
    public void UnsupportedPlatform_ExplainsWhy()
    {
        if (MLDsa.IsSupported)
            return;

        var reason = PqcAlgorithms.UnsupportedReason("ML-DSA-87");
        reason.ShouldNotBeNull();
        reason.ShouldContain("OpenSSL 3.5");
    }

    [Fact]
    public void TrySliceSigned_RecoversTheTbsAndPkcs1Signature()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=slicer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

        PqcCertificateVerifier.TrySliceSigned(cert.RawData, out var tbs, out var signature).ShouldBeTrue();
        rsa.VerifyData(tbs, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).ShouldBeTrue();
        PqcCertificateVerifier.TryVerify(cert.RawData, cert.RawData).ShouldBeNull();
    }

    [Fact]
    public async Task LocalProvider_GeneratesMlDsaWhenThePlatformAllowsIt()
    {
        if (!MLDsa.IsSupported)
            return;

        using var provider = new LocalSigningProvider();
        var key = await provider.GenerateKeyAsync("ML-DSA", 87, null);
        key.KeyAlgorithm.ShouldBe("ML-DSA-87");
        key.KeySize.ShouldBe(87);

        var publicKey = await provider.GetRawPublicKeyAsync(key);
        publicKey.Algorithm.ShouldBe("ML-DSA-87");
        publicKey.Bytes.Length.ShouldBeGreaterThan(32);

        var data = new byte[] { 1, 2, 3, 4 };
        var signature = await provider.SignDataAsync(data, HashAlgorithmName.SHA256, key);
        signature.Length.ShouldBeGreaterThan(1000);
    }

    [Fact]
    public void SelfSignedMlDsa_VerifiesAndRoundTripsPfx()
    {
        if (!MLDsa.IsSupported)
            return;

        using var key = PqcKeyPair.Generate("ML-DSA-65");
        var request = key.CreateCertificateRequest("CN=PQC Root");
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));

        PqcCertificateVerifier.TryVerify(cert.RawData, cert.RawData).ShouldBe(true);
        PqcAlgorithms.DescribeCertificate(cert).Algorithm.ShouldBe("ML-DSA-65");

        var pfx = cert.Export(X509ContentType.Pkcs12, "pqc");
        using var loaded = X509CertificateLoader.LoadPkcs12(pfx, "pqc", X509KeyStorageFlags.Exportable);
        loaded.GetMLDsaPrivateKey().ShouldNotBeNull();
    }

    private static IEnumerable<string> RuntimeNames(Type algorithmType)
    {
        foreach (var property in algorithmType.GetProperties(BindingFlags.Public | BindingFlags.Static))
        {
            if (property.PropertyType != algorithmType || property.GetIndexParameters().Length > 0)
                continue;
            yield return property.GetValue(null)!.ToString()!;
        }
    }
}
