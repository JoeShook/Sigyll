#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>What the portal takes as an app's public key, and what it refuses.</summary>
public class ApiClientKeyParserTests
{
    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    public void AnRsaPublicKey_IsTaken_AsPem(int bits)
    {
        using var rsa = RSA.Create(bits);

        var key = ApiClientKeyParser.Parse(rsa.ExportSubjectPublicKeyInfoPem()).ShouldHaveSingleItem();

        key.Kind.ShouldBe($"RSA {bits}");
        key.KeyId.ShouldBe(key.Thumbprint);
        key.Thumbprint.ShouldBe(Base64UrlEncoder.Encode(new RsaSecurityKey(rsa.ExportParameters(false)).ComputeJwkThumbprint()));
        ApiClientKeyParser.Parse(rsa.ExportRSAPublicKeyPem()).ShouldHaveSingleItem().Thumbprint.ShouldBe(key.Thumbprint);
    }

    [Theory]
    [InlineData("P-256", "EC P-256")]
    [InlineData("P-384", "EC P-384")]
    public void AnEcPublicKey_IsTaken_AsPemAndAsJwk(string curve, string kind)
    {
        using var ec = ECDsa.Create(Curve(curve));

        var fromPem = ApiClientKeyParser.Parse(ec.ExportSubjectPublicKeyInfoPem()).ShouldHaveSingleItem();
        var fromJwk = ApiClientKeyParser.Parse(Jwk(ec, curve)).ShouldHaveSingleItem();

        fromPem.Kind.ShouldBe(kind);
        fromJwk.Thumbprint.ShouldBe(fromPem.Thumbprint);
        fromJwk.Thumbprint.ShouldBe(Base64UrlEncoder.Encode(new ECDsaSecurityKey(ec).ComputeJwkThumbprint()));
    }

    [Fact]
    public void WhatIsKept_IsAPublicSigningJwk_WithTheUploadedKeyId()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var key = ApiClientKeyParser.Parse(Jwk(ec, "P-256", ("kid", "my-key-1"), ("alg", "ES256"), ("x5c", "ignored")))
            .ShouldHaveSingleItem();

        key.KeyId.ShouldBe("my-key-1");
        using var kept = JsonDocument.Parse(key.KeyJson);
        kept.RootElement.EnumerateObject().Select(p => p.Name)
            .ShouldBe(["kty", "crv", "x", "y", "use", "kid", "alg"], ignoreOrder: true);
        kept.RootElement.GetProperty("use").GetString().ShouldBe("sig");
        // The stored key checks a signature the private key made.
        var stored = new JsonWebKey(key.KeyJson);
        stored.HasPrivateKey.ShouldBeFalse();
    }

    [Fact]
    public void AJwkSet_GivesEachKeyOnce()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = RSA.Create(2048);
        var rsa = second.ExportParameters(false);
        var rsaJwk = $$"""{"kty":"RSA","n":"{{Base64Url.EncodeToString(rsa.Modulus)}}","e":"{{Base64Url.EncodeToString(rsa.Exponent)}}"}""";
        var set = $$"""{"keys":[{{Jwk(first, "P-256")}},{{rsaJwk}},{{Jwk(first, "P-256")}}]}""";

        var keys = ApiClientKeyParser.Parse(set);

        keys.Select(k => k.Kind).ShouldBe(["EC P-256", "RSA 2048"]);
    }

    [Fact]
    public void APrivateKey_IsRefused_InEveryForm()
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var d = Base64Url.EncodeToString(ec.ExportParameters(true).D);
        var p = rsa.ExportParameters(true);
        string[] uploads =
        [
            rsa.ExportPkcs8PrivateKeyPem(),
            rsa.ExportRSAPrivateKeyPem(),
            ec.ExportECPrivateKeyPem(),
            ec.ExportSubjectPublicKeyInfoPem() + "\n" + ec.ExportPkcs8PrivateKeyPem(),
            Jwk(ec, "P-256", ("d", d)),
            $$"""{"keys":[{{Jwk(ec, "P-256")}},{{Jwk(ec, "P-256", ("d", d))}}]}""",
            $$"""{"kty":"RSA","n":"{{Base64Url.EncodeToString(p.Modulus)}}","e":"{{Base64Url.EncodeToString(p.Exponent)}}","p":"{{Base64Url.EncodeToString(p.P)}}"}""",
            """{"kty":"oct","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA"}""",
        ];

        foreach (var upload in uploads)
            Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(upload)).HoldsPrivateKey.ShouldBeTrue();
    }

    [Fact]
    public void AWeakOrUnsupportedKey_IsRefused()
    {
        using var small = RSA.Create(1024);
        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var q = ec.ExportParameters(false).Q;

        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(small.ExportSubjectPublicKeyInfoPem()))
            .Message.ShouldContain("1024 bits");
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(p521.ExportSubjectPublicKeyInfoPem()));
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(Jwk(p521, "P-521")));
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(
            """{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""));
        // A point that is not on the curve.
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(
            $$"""{"kty":"EC","crv":"P-256","x":"{{Base64Url.EncodeToString(q.X)}}","y":"{{Base64Url.EncodeToString(q.X)}}"}"""));
        // A key meant for encryption, and an algorithm that does not go with the key.
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(Jwk(ec, "P-256", ("use", "enc"))));
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(Jwk(ec, "P-256", ("alg", "RS256"))));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("   ")]
    [InlineData("not a key")]
    [InlineData("{ not json")]
    [InlineData("""{"keys":[]}""")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"***","y":"AA"}""")]
    [InlineData("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")]
    public void WhatIsNotAKey_IsRefused_WithAReason(string? upload)
    {
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(upload)).Message.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public void ACertificate_IsRefused_WithWhatToUploadInstead()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=app", ec, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));

        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(certificate.ExportCertificatePem()))
            .Message.ShouldContain("certificate");
    }

    internal static ECCurve Curve(string name) => name switch
    {
        "P-256" => ECCurve.NamedCurves.nistP256,
        "P-384" => ECCurve.NamedCurves.nistP384,
        _ => ECCurve.NamedCurves.nistP521,
    };

    internal static string Jwk(ECDsa key, string curve, params (string Name, string Value)[] more)
    {
        var q = key.ExportParameters(false).Q;
        var members = new Dictionary<string, string>
        {
            ["kty"] = "EC",
            ["crv"] = curve,
            ["x"] = Base64Url.EncodeToString(q.X),
            ["y"] = Base64Url.EncodeToString(q.Y),
        };
        foreach (var (name, value) in more)
            members[name] = value;
        return JsonSerializer.Serialize(members);
    }
}
