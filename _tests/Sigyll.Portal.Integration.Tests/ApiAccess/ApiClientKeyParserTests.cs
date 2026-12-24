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
using System.Security.Cryptography.X509Certificates;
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
    public void AnRsaKey_IsTaken_AsACertificateItSignedItself(int bits)
    {
        using var rsa = RSA.Create(bits);
        using var certificate = TestKeys.SelfSigned(rsa);

        var key = ApiClientKeyParser.Parse(certificate.ExportCertificatePem()).ShouldHaveSingleItem();

        key.Kind.ShouldBe($"RSA {bits}");
        key.KeyId.ShouldBe(key.Thumbprint);
        key.Thumbprint.ShouldBe(Base64UrlEncoder.Encode(new RsaSecurityKey(rsa.ExportParameters(false)).ComputeJwkThumbprint()));
        key.ExpiresAt.ShouldBe(certificate.NotAfter.ToUniversalTime());
    }

    [Fact]
    public void ACertificate_IsTaken_WithOrWithoutItsBeginAndEndLines()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = TestKeys.SelfSigned(ec);
        var pem = certificate.ExportCertificatePem();
        var bare = string.Join('\n', pem.Split('\n').Where(line => !line.StartsWith("-----")));
        var oneLine = Convert.ToBase64String(certificate.RawData);

        var whole = ApiClientKeyParser.Parse("\n" + pem + "\n").ShouldHaveSingleItem();
        // What was uploaded is kept as it was.
        whole.Uploaded.ShouldBe(pem);

        foreach (var upload in new[] { bare, "  " + bare.Replace("\n", "\r\n") + "\r\n", oneLine })
        {
            var key = ApiClientKeyParser.Parse(upload).ShouldHaveSingleItem();
            key.Thumbprint.ShouldBe(whole.Thumbprint);
            key.ExpiresAt.ShouldBe(whole.ExpiresAt);
            // Without its BEGIN and END lines it is given them: the same certificate.
            X509Certificate2.CreateFromPem(key.Uploaded).RawData.ShouldBe(certificate.RawData);
        }
    }

    [Fact]
    public void AKeyThatDoesNotSayWhenItExpires_IsRefused()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rsa = RSA.Create(2048);
        string[] uploads =
        [
            ec.ExportSubjectPublicKeyInfoPem(),
            rsa.ExportSubjectPublicKeyInfoPem(),
            rsa.ExportRSAPublicKeyPem(),
            Jwk(ec, "P-256", ("exp", null)),
            $$"""{"keys":[{{Jwk(ec, "P-256")}},{{Jwk(ec, "P-256", ("exp", null), ("kid", "second"))}}]}""",
        ];

        foreach (var upload in uploads)
            Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(upload)).Message.ShouldContain("does not say when it expires");

        // A time that is not a number of seconds is no expiry either.
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(Jwk(ec, "P-256", ("exp", "2027-01-01"))))
            .Message.ShouldContain("\"exp\"");
    }

    [Fact]
    public void AnExpiryMoreThanAYearAway_IsRefused_NotShortened()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
        var oneYear = now.AddYears(1);

        // One year to the second is taken, and so is a clock a few minutes ahead of the portal's.
        ApiClientKeyParser.Parse(TestKeys.Certificate(ec, oneYear), now).ShouldHaveSingleItem().ExpiresAt.ShouldBe(oneYear);
        ApiClientKeyParser.Parse(Jwk(ec, "P-256", ("exp", oneYear.AddMinutes(2).ToUnixTimeSeconds())), now).ShouldHaveSingleItem();

        foreach (var upload in new[] { TestKeys.Certificate(ec, oneYear.AddDays(1)), Jwk(ec, "P-256", ("exp", oneYear.AddDays(1).ToUnixTimeSeconds())) })
        {
            var message = Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(upload, now)).Message;
            message.ShouldContain("more than one year away");
            message.ShouldContain("24 Dec 2027");
        }
    }

    [Fact]
    public void AKeyThatHasExpired_IsRefused()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var yesterday = DateTimeOffset.UtcNow.AddDays(-1);

        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(TestKeys.Certificate(ec, yesterday))).Message.ShouldContain("expired on");
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(Jwk(ec, "P-256", ("exp", yesterday.ToUnixTimeSeconds()))))
            .Message.ShouldContain("expired on");
    }

    [Fact]
    public void ACertificateAnotherKeySigned_IsRefused()
    {
        using var appKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var end = DateTimeOffset.UtcNow.AddDays(30);
        var request = new CertificateRequest("CN=test app", appKey, HashAlgorithmName.SHA256);

        // Issued by a CA, and issued under the app's own name by a key that is not the app's.
        using var ca = new CertificateRequest("CN=Some CA", otherKey, HashAlgorithmName.SHA256).CreateSelfSigned(end.AddDays(-60), end.AddDays(1));
        using var issued = request.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey), end.AddDays(-30), end, [1, 2, 3]);
        using var forged = request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey), end.AddDays(-30), end, [1, 2, 4]);

        foreach (var certificate in new[] { issued, forged })
            Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(certificate.ExportCertificatePem())).Message.ShouldContain("not self-signed");
    }

    [Theory]
    [InlineData("P-256", "EC P-256")]
    [InlineData("P-384", "EC P-384")]
    public void AnEcKey_IsTaken_AsACertificateAndAsAJwk(string curve, string kind)
    {
        using var ec = ECDsa.Create(Curve(curve));
        var expires = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddDays(200).ToUnixTimeSeconds());

        var fromPem = ApiClientKeyParser.Parse(TestKeys.Certificate(ec)).ShouldHaveSingleItem();
        var fromJwk = ApiClientKeyParser.Parse(Jwk(ec, curve, ("exp", expires.ToUnixTimeSeconds()))).ShouldHaveSingleItem();

        fromJwk.ExpiresAt.ShouldBe(expires);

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
        key.Uploaded.ShouldContain("\"kid\":\"my-key-1\"");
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
        var rsaJwk = $$"""{"kty":"RSA","n":"{{Base64Url.EncodeToString(rsa.Modulus)}}","e":"{{Base64Url.EncodeToString(rsa.Exponent)}}","exp":{{TestKeys.Exp()}}}""";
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
            TestKeys.Certificate(ec) + "\n" + ec.ExportPkcs8PrivateKeyPem(),
            // Pasted without the BEGIN and END lines.
            Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()),
            Convert.ToBase64String(rsa.ExportRSAPrivateKey()),
            Convert.ToBase64String(ec.ExportPkcs8PrivateKey()),
            Convert.ToBase64String(ec.ExportECPrivateKey()),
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

        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(TestKeys.Certificate(small)))
            .Message.ShouldContain("1024 bits");
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(TestKeys.Certificate(p521)));
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(Jwk(p521, "P-521")));
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(
            """{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""));
        // A point that is not on the curve.
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(
            $$"""{"kty":"EC","crv":"P-256","x":"{{Base64Url.EncodeToString(q.X)}}","y":"{{Base64Url.EncodeToString(q.X)}}","exp":{{TestKeys.Exp()}}}""")).Message.ShouldContain("not valid");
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
    [InlineData("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")]
    [InlineData("AAAA")]
    public void WhatIsNotAKey_IsRefused_WithAReason(string? upload)
    {
        Should.Throw<ApiClientKeyException>(() => ApiClientKeyParser.Parse(upload)).Message.ShouldNotBeNullOrWhiteSpace();
    }

    internal static ECCurve Curve(string name) => name switch
    {
        "P-256" => ECCurve.NamedCurves.nistP256,
        "P-384" => ECCurve.NamedCurves.nistP384,
        _ => ECCurve.NamedCurves.nistP521,
    };

    /// <summary>
    /// The public key as a JWK that expires in 90 days. <paramref name="more"/> adds or replaces members; one
    /// given as null is left out.
    /// </summary>
    internal static string Jwk(ECDsa key, string curve, params (string Name, object? Value)[] more)
    {
        var q = key.ExportParameters(false).Q;
        var members = new Dictionary<string, object?>
        {
            ["kty"] = "EC",
            ["crv"] = curve,
            ["x"] = Base64Url.EncodeToString(q.X),
            ["y"] = Base64Url.EncodeToString(q.Y),
            ["exp"] = TestKeys.Exp(),
        };
        foreach (var (name, value) in more)
            members[name] = value;
        return JsonSerializer.Serialize(members.Where(m => m.Value is not null).ToDictionary());
    }
}
