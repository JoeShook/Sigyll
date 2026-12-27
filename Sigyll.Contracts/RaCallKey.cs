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
using System.Text;
using System.Text.Json;

namespace Sigyll.Contracts;

/// <summary>The public half of a key the portal calls the CA with, as read from what someone pasted or configured.</summary>
/// <param name="KeyId">The key's RFC 7638 thumbprint: worked out from the key itself, never taken from what was pasted.</param>
/// <param name="PublicKeyPem">The key alone, as a PEM public key.</param>
/// <param name="ExpiresAt">When the key expires (UTC), if what was pasted says: a certificate's end date, or a JWK's <c>exp</c>.</param>
/// <param name="Form">What was pasted, in words: a certificate, a JSON Web Key or a public key.</param>
/// <param name="Algorithm">The one algorithm the key signs with (<see cref="RaCallAlgorithms"/>), read from the key itself.</param>
public sealed record RaCallKey(string KeyId, string PublicKeyPem, DateTime? ExpiresAt, string Form, string Algorithm = RaCallAlgorithms.Es256)
{
    private const string P256 = "1.2.840.10045.3.1.7";
    private const string MlDsaOidPrefix = "2.16.840.1.101.3.4.3.";

    /// <summary>The key, ready to check a signature with.</summary>
    /// <exception cref="PlatformNotSupportedException">This machine has no such algorithm.</exception>
    public RaCallSigningKey Open() => RaCallSigningKey.OpenPublic(Algorithm, PublicKeyPem);

    /// <summary>The key id of an EC P-256 key: the base64url SHA-256 of its JWK's required members (RFC 7638).</summary>
    public static string KeyIdOf(ECDsa key)
    {
        var (x, y) = Coordinates(key);
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes($$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{y}}"}""")));
    }

    /// <summary>The public half as a JSON Web Key, with its expiry as <c>exp</c> when it has one.</summary>
    public static string PublicJwk(ECDsa key, DateTimeOffset? expires = null)
    {
        var (x, y) = Coordinates(key);
        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC", ["crv"] = "P-256", ["x"] = x, ["y"] = y, ["kid"] = KeyIdOf(key), ["use"] = "sig", ["alg"] = RaCallToken.Algorithm,
        };
        if (expires is { } end)
            jwk["exp"] = end.ToUnixTimeSeconds();
        return JsonSerializer.Serialize(jwk);
    }

    /// <summary>
    /// Reads a public key from any form it is handed over in: a JSON Web Key (or a key set holding one key), a PEM
    /// public key, or a PEM certificate the key signed itself. The PEM forms are taken with or without their
    /// BEGIN and END lines. The key is EC P-256 or ML-DSA, and says which itself.
    /// </summary>
    /// <exception cref="FormatException">
    /// It is none of those, not a key of those kinds, or an ML-DSA key on a machine that cannot read one; the
    /// message says which.
    /// </exception>
    public static RaCallKey Parse(string? pasted)
    {
        var text = pasted?.Trim() ?? "";
        if (text.Length == 0)
            throw new FormatException("Paste the key: a certificate, a JSON Web Key or a public key.");
        if (text.Length > 20_000)
            throw new FormatException("That is too long to be one key.");
        return text[0] == '{' ? FromJwk(text) : FromPem(text);
    }

    private static RaCallKey FromJwk(string text)
    {
        JsonElement jwk;
        try
        {
            using var document = JsonDocument.Parse(text);
            jwk = document.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new FormatException("That starts like JSON but does not read as a JSON Web Key.");
        }
        if (jwk.TryGetProperty("keys", out var keys))
        {
            if (keys.ValueKind != JsonValueKind.Array || keys.GetArrayLength() != 1)
                throw new FormatException("That key set holds more or fewer than one key. Paste the one key.");
            jwk = keys[0];
        }
        if (jwk.TryGetProperty("d", out _) || jwk.TryGetProperty("priv", out _))
            throw new FormatException("That JSON Web Key holds the private half. Paste the public key only, and treat that key as exposed.");
        DateTime? expires = jwk.TryGetProperty("exp", out var exp) && exp.ValueKind == JsonValueKind.Number && exp.TryGetInt64(out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime
            : null;
        if (Member(jwk, "kty") == "AKP")
        {
            if (Member(jwk, "alg") is not { } alg || !RaCallAlgorithms.IsMlDsa(alg) || Member(jwk, "pub") is not { } pub)
                throw new FormatException("An AKP key must name its algorithm (alg ML-DSA-44, ML-DSA-65 or ML-DSA-87) and carry its public key (pub).");
            if (RaCallAlgorithms.Unavailable(alg) is { } why)
                throw new FormatException(why);
            try
            {
                using var mlDsa = MLDsa.ImportMLDsaPublicKey(RaCallAlgorithms.MlDsa(alg), Base64Url.DecodeFromChars(pub));
                return Of(mlDsa, expires, "JSON Web Key");
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            {
                throw new FormatException($"That JSON Web Key's pub is not an {alg} public key.");
            }
        }
        if (Member(jwk, "kty") != "EC" || Member(jwk, "crv") != "P-256" || Member(jwk, "x") is not { } x || Member(jwk, "y") is not { } y)
            throw new FormatException("The key must be an EC P-256 key (kty EC, crv P-256, with x and y) or an ML-DSA key (kty AKP, with alg and pub).");

        using var key = ECDsa.Create();
        try
        {
            key.ImportParameters(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = Base64Url.DecodeFromChars(x), Y = Base64Url.DecodeFromChars(y) },
            });
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            throw new FormatException("That JSON Web Key's x and y are not a point on P-256.");
        }
        return Of(key, expires, "JSON Web Key");
    }

    private static RaCallKey FromPem(string text)
    {
        byte[] der;
        string? label = null;
        if (text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            if (!PemEncoding.TryFind(text, out var fields))
                throw new FormatException("The BEGIN and END lines do not match up. Paste the whole block.");
            label = text[fields.Label];
            if (label.Contains("PRIVATE", StringComparison.OrdinalIgnoreCase))
                throw new FormatException("That is a private key. Paste the public key or the certificate, and treat that key as exposed.");
            der = Convert.FromBase64String(text[fields.Base64Data]);
        }
        else
        {
            try
            {
                der = Convert.FromBase64String(string.Concat(text.Where(c => !char.IsWhiteSpace(c))));
            }
            catch (FormatException)
            {
                throw new FormatException("That is not a certificate, a JSON Web Key or a public key.");
            }
        }

        if (label is null or "CERTIFICATE")
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                var ends = certificate.NotAfter.ToUniversalTime();
                if (certificate.PublicKey.Oid.Value?.StartsWith(MlDsaOidPrefix, StringComparison.Ordinal) == true)
                {
                    if (!MLDsa.IsSupported)
                        throw new FormatException(
                            "The certificate's key is an ML-DSA key, and this machine cannot read one: its cryptography library does not provide ML-DSA (on Linux that takes OpenSSL 3.5 or later).");
                    using var mlDsa = certificate.GetMLDsaPublicKey()
                        ?? throw new FormatException("The certificate's key must be an EC P-256 or ML-DSA key.");
                    return Of(mlDsa, ends, "certificate");
                }
                using var certified = certificate.GetECDsaPublicKey()
                    ?? throw new FormatException("The certificate's key must be an EC P-256 or ML-DSA key.");
                return Of(certified, ends, "certificate");
            }
            catch (CryptographicException) when (label is null)
            {
                // Not a certificate: a bare public key, tried next.
            }
            catch (CryptographicException)
            {
                throw new FormatException("That certificate does not read.");
            }
        }
        else if (label != "PUBLIC KEY")
        {
            throw new FormatException($"A \"{label}\" block is not a key this takes. Paste a certificate or a public key.");
        }

        using var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(der, out _);
            return Of(key, null, "public key");
        }
        catch (CryptographicException)
        {
            // Not an EC key: an ML-DSA key, tried next where this machine reads one.
        }
        if (MLDsa.IsSupported)
        {
            try
            {
                using var mlDsa = MLDsa.ImportSubjectPublicKeyInfo(der);
                return Of(mlDsa, null, "public key");
            }
            catch (CryptographicException)
            {
                // Neither kind.
            }
        }
        throw new FormatException(
            label is null ? "That is not a certificate, a JSON Web Key or a public key."
            : MLDsa.IsSupported ? "The key must be an EC P-256 or ML-DSA key."
            : "The key must be an EC P-256 key. If it is an ML-DSA key, this machine cannot read one: its cryptography library does not provide ML-DSA.");
    }

    private static RaCallKey Of(MLDsa key, DateTime? expires, string form)
    {
        string algorithm;
        try
        {
            algorithm = RaCallAlgorithms.NameOf(key.Algorithm);
        }
        catch (ArgumentException)
        {
            throw new FormatException("The key must be an EC P-256 or ML-DSA key.");
        }
        using var held = RaCallSigningKey.Of(key);
        return new RaCallKey(held.KeyId, held.PublicKeyPem(), expires, form, algorithm);
    }

    private static RaCallKey Of(ECDsa key, DateTime? expires, string form)
    {
        var curve = key.ExportParameters(false).Curve.Oid;
        if (curve.Value != P256 && !(string.IsNullOrEmpty(curve.Value) && curve.FriendlyName is "nistP256" or "ECDSA_P256" or "prime256v1"))
            throw new FormatException("The key must be an EC P-256 key.");
        return new RaCallKey(KeyIdOf(key), key.ExportSubjectPublicKeyInfoPem(), expires, form);
    }

    private static (string X, string Y) Coordinates(ECDsa key)
    {
        var point = key.ExportParameters(false).Q;
        return (Base64Url.EncodeToString(point.X), Base64Url.EncodeToString(point.Y));
    }

    private static string? Member(JsonElement jwk, string name) =>
        jwk.ValueKind == JsonValueKind.Object && jwk.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
