#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>A public key as the portal keeps it for an API client.</summary>
/// <param name="Thumbprint">JWK thumbprint (RFC 7638, SHA-256, base64url).</param>
/// <param name="KeyId">The uploaded <c>kid</c>, or the thumbprint when none was given.</param>
/// <param name="Kind">The kind of key, for people: "RSA 2048", "EC P-256".</param>
/// <param name="KeyJson">The key as a JWK holding public members only.</param>
/// <param name="ExpiresAt">When the key stops being accepted, as the upload itself says.</param>
public sealed record ApiClientPublicKey(string Thumbprint, string KeyId, string Kind, string KeyJson, DateTimeOffset ExpiresAt)
{
    /// <summary>
    /// What was uploaded for this key, as it was: the certificate as PEM, or the JWK. A certificate pasted without
    /// its BEGIN and END lines is given them.
    /// </summary>
    public string Uploaded { get; init; } = string.Empty;
}

/// <summary>An upload that cannot be used as a public key. The message is written for the person who uploaded it.</summary>
public sealed class ApiClientKeyException(string message, bool holdsPrivateKey = false) : Exception(message)
{
    /// <summary>Whether the upload was refused because it holds private key material.</summary>
    public bool HoldsPrivateKey { get; } = holdsPrivateKey;
}

/// <summary>
/// Reads what a person uploads as their app's public key: a self-signed certificate as PEM, a JWK, or a JWK Set.
/// Only RSA keys of 2048 bits or more and EC keys on P-256 or P-384 are taken. Anything holding private key
/// material is refused outright, so a private key pasted by mistake is never stored.
/// </summary>
/// <remarks>
/// Every key says when it expires: a certificate by its end date, a JWK by an <c>exp</c> member (seconds since
/// 1970-01-01 UTC, as in a JWT). A key with no expiry is refused, and so is one that expires more than
/// <see cref="MaxLifetimeYears"/> year from now: the date is never made up or shortened for the owner.
/// </remarks>
public static class ApiClientKeyParser
{
    public const int MaxInputLength = 16 * 1024;
    public const int MinRsaBits = 2048;
    public const int MaxRsaBits = 8192;
    public const int MaxKeyIdLength = 128;

    /// <summary>The furthest away a key's expiry may be when it is uploaded.</summary>
    public const int MaxLifetimeYears = 1;

    /// <summary>How far past the limit an expiry may be, for a clock that differs a little from the portal's.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    public const string AcceptedForms =
        "a self-signed certificate (PEM, with or without its BEGIN and END lines), a JWK with \"exp\", or a JWK Set";

    public const string DateFormat = "d MMM yyyy";

    public const string AcceptedKinds = "RSA keys of 2048 bits or more and EC keys on P-256 or P-384";

    private const string PrivateKeyRefused =
        "This contains a private key. Upload the public key only: the private key must stay with your app. "
        + "Treat the key you pasted as exposed and make a new pair.";

    /// <summary>JWK members that only a private or a symmetric key has (RFC 7518 sections 6.2.2, 6.3.2 and 6.4.1).</summary>
    private static readonly string[] PrivateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

    private static readonly string[] RsaAlgorithms = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];

    private const string NoExpiry =
        "This key does not say when it expires. Upload a self-signed certificate (\"BEGIN CERTIFICATE\"), whose end "
        + "date becomes the key's expiry, or a JWK with an \"exp\" member. The expiry can be at most one year away.";

    private static readonly string[] RsaSignatures = ["1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"];
    private static readonly string[] EcSignatures = ["1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"];

    /// <summary>
    /// The public keys in <paramref name="text"/>, each once. Throws <see cref="ApiClientKeyException"/>.
    /// <paramref name="now"/> is the time the expiry is checked against; left out, it is the current time.
    /// </summary>
    public static IReadOnlyList<ApiClientPublicKey> Parse(string? text, DateTimeOffset? now = null)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text))
            throw new ApiClientKeyException($"Paste a public key: {AcceptedForms}.");
        if (text.Length > MaxInputLength)
            throw new ApiClientKeyException("That is too long to be a public key.");
        if (text.Contains("PRIVATE KEY-----", StringComparison.OrdinalIgnoreCase))
            throw new ApiClientKeyException(PrivateKeyRefused, holdsPrivateKey: true);

        var keys = text[0] == '{' ? FromJson(text)
            : text.Contains("-----BEGIN", StringComparison.Ordinal) ? FromPem(text)
            : FromBareCertificate(text);

        var today = now ?? DateTimeOffset.UtcNow;
        var latest = today.AddYears(MaxLifetimeYears);
        foreach (var key in keys)
        {
            if (key.ExpiresAt <= today)
                throw new ApiClientKeyException($"The key expired on {key.ExpiresAt.UtcDateTime.ToString(DateFormat)}. Upload one that is still good.");
            if (key.ExpiresAt > latest + ClockSkew)
            {
                throw new ApiClientKeyException(
                    $"The key expires on {key.ExpiresAt.UtcDateTime.ToString(DateFormat)}, more than one year away. "
                    + $"The latest expiry accepted today is {latest.UtcDateTime.ToString(DateFormat)}.");
            }
        }

        return [.. keys.DistinctBy(k => k.Thumbprint)];
    }

    private static List<ApiClientPublicKey> FromJson(string text)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 8 });
        }
        catch (JsonException)
        {
            throw new ApiClientKeyException("This is not valid JSON.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (!root.TryGetProperty("keys", out var set))
                return [FromJwk(root) with { Uploaded = root.GetRawText() }];
            if (set.ValueKind != JsonValueKind.Array || set.GetArrayLength() == 0)
                throw new ApiClientKeyException("The JWK Set has no keys.");
            return [.. set.EnumerateArray().Select(jwk => FromJwk(jwk) with { Uploaded = jwk.GetRawText() })];
        }
    }

    private static ApiClientPublicKey FromJwk(JsonElement jwk)
    {
        if (jwk.ValueKind != JsonValueKind.Object)
            throw new ApiClientKeyException("A JWK must be a JSON object.");
        if (PrivateMembers.Any(member => jwk.TryGetProperty(member, out _)))
            throw new ApiClientKeyException(PrivateKeyRefused, holdsPrivateKey: true);
        if (Text(jwk, "use") is { } use && use != "sig")
            throw new ApiClientKeyException("The key is marked for encryption (\"use\"). Upload a signing key.");

        var keyId = Text(jwk, "kid");
        if (keyId is { Length: 0 or > MaxKeyIdLength })
            throw new ApiClientKeyException($"The key identifier (\"kid\") must be 1 to {MaxKeyIdLength} characters.");
        var algorithm = Text(jwk, "alg");

        switch (Text(jwk, "kty"))
        {
            case "RSA":
                if (algorithm is not null && !RsaAlgorithms.Contains(algorithm))
                    throw new ApiClientKeyException($"The algorithm \"{algorithm}\" does not go with an RSA key.");
                return Rsa(Bytes(jwk, "n"), Bytes(jwk, "e"), keyId, algorithm, Expiry(jwk));
            case "EC":
                return Ec(Text(jwk, "crv"), Bytes(jwk, "x"), Bytes(jwk, "y"), keyId, algorithm, Expiry(jwk));
            default:
                throw new ApiClientKeyException($"Only {AcceptedKinds} are accepted.");
        }
    }

    /// <summary>The JWK's <c>exp</c>: seconds since 1970-01-01 UTC, as a JWT writes a time (RFC 7519 section 2).</summary>
    private static DateTimeOffset Expiry(JsonElement jwk)
    {
        if (!jwk.TryGetProperty("exp", out var exp))
            throw new ApiClientKeyException(NoExpiry);
        try
        {
            if (exp.ValueKind == JsonValueKind.Number)
                return DateTimeOffset.FromUnixTimeSeconds(exp.TryGetInt64(out var seconds) ? seconds : checked((long)exp.GetDouble()));
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or OverflowException or FormatException)
        {
            // Not a time; refused below.
        }
        throw new ApiClientKeyException("The JWK member \"exp\" must be a time in seconds since 1970-01-01 UTC.");
    }

    private static List<ApiClientPublicKey> FromPem(string text)
    {
        var keys = new List<ApiClientPublicKey>();
        ReadOnlySpan<char> rest = text;
        while (PemEncoding.TryFind(rest, out var fields))
        {
            var label = rest[fields.Label].ToString();
            byte[] der;
            try
            {
                der = Convert.FromBase64String(rest[fields.Base64Data].ToString());
            }
            catch (FormatException)
            {
                throw new ApiClientKeyException("The PEM block is damaged.");
            }
            var block = rest[fields.Location].ToString();
            rest = rest[fields.Location.End..];

            keys.Add(label switch
            {
                "CERTIFICATE" => FromCertificate(der) with { Uploaded = block },
                "PUBLIC KEY" or "RSA PUBLIC KEY" => throw new ApiClientKeyException(NoExpiry),
                _ => throw new ApiClientKeyException($"A PEM block labelled \"{label}\" is not a public key."),
            });
        }

        if (keys.Count == 0)
            throw new ApiClientKeyException("No PEM certificate was found.");
        return keys;
    }

    /// <summary>A certificate pasted without its "BEGIN CERTIFICATE" and "END CERTIFICATE" lines: the base64 alone.</summary>
    private static List<ApiClientPublicKey> FromBareCertificate(string text)
    {
        var der = new byte[text.Length];
        if (!Convert.TryFromBase64String(string.Concat(text.Where(c => !char.IsWhiteSpace(c))), der, out var length))
            throw new ApiClientKeyException($"This is not a public key the portal can read. Upload {AcceptedForms}.");
        der = der[..length];
        if (IsPrivateKey(der))
            throw new ApiClientKeyException(PrivateKeyRefused, holdsPrivateKey: true);
        return [FromCertificate(der) with { Uploaded = PemEncoding.WriteString("CERTIFICATE", der) }];
    }

    /// <summary>Whether <paramref name="der"/> is a private key (PKCS #8, or the older RSA and EC forms).</summary>
    private static bool IsPrivateKey(byte[] der)
    {
        using var rsa = RSA.Create();
        using var ec = ECDsa.Create();
        Action[] imports =
        [
            () => rsa.ImportPkcs8PrivateKey(der, out _),
            () => rsa.ImportRSAPrivateKey(der, out _),
            () => ec.ImportPkcs8PrivateKey(der, out _),
            () => ec.ImportECPrivateKey(der, out _),
        ];
        foreach (var import in imports)
        {
            try
            {
                import();
                return true;
            }
            catch (CryptographicException)
            {
                // Not that form.
            }
        }
        return false;
    }

    /// <summary>
    /// The key of a certificate its own key signed, expiring when the certificate does. Nothing else in the
    /// certificate is used: its names and extensions are the owner's business.
    /// </summary>
    private static ApiClientPublicKey FromCertificate(byte[] der)
    {
        const string notSelfSigned =
            "The certificate is not self-signed. Upload a certificate made and signed with the app's own key.";
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (!certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
                throw new ApiClientKeyException(notSelfSigned);

            var outer = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
            var signed = outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence().ReadObjectIdentifier();
            var signature = outer.ReadBitString(out _);
            var hash = (Array.IndexOf(RsaSignatures, algorithm), Array.IndexOf(EcSignatures, algorithm)) switch
            {
                (0, _) or (_, 0) => HashAlgorithmName.SHA256,
                (1, _) or (_, 1) => HashAlgorithmName.SHA384,
                (2, _) or (_, 2) => HashAlgorithmName.SHA512,
                _ => throw new ApiClientKeyException(
                    "The certificate's signature is of a kind the portal does not check. Sign it with SHA-256, SHA-384 or SHA-512, with RSA (PKCS #1) or ECDSA."),
            };

            using var rsa = certificate.GetRSAPublicKey();
            using var ec = certificate.GetECDsaPublicKey();
            var good = rsa is not null && RsaSignatures.Contains(algorithm)
                ? rsa.VerifyData(signed.Span, signature, hash, RSASignaturePadding.Pkcs1)
                : ec is not null && EcSignatures.Contains(algorithm)
                    && ec.VerifyData(signed.Span, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
            if (!good)
                throw new ApiClientKeyException(notSelfSigned);

            return FromSubjectPublicKeyInfo(certificate.PublicKey.ExportSubjectPublicKeyInfo(), certificate.NotAfter.ToUniversalTime());
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException)
        {
            throw new ApiClientKeyException("The certificate could not be read.");
        }
    }

    private static ApiClientPublicKey FromSubjectPublicKeyInfo(byte[] der, DateTimeOffset expires)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(der, out var read);
            if (read == der.Length)
            {
                var parameters = rsa.ExportParameters(false);
                return Rsa(parameters.Modulus!, parameters.Exponent!, null, null, expires);
            }
        }
        catch (CryptographicException)
        {
            // Not an RSA key; it may be an EC one.
        }

        try
        {
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(der, out var read);
            if (read == der.Length)
            {
                var parameters = ec.ExportParameters(false);
                return Ec(CurveName(parameters.Curve), parameters.Q.X!, parameters.Q.Y!, null, null, expires);
            }
        }
        catch (CryptographicException)
        {
            // Neither kind.
        }

        throw new ApiClientKeyException($"The certificate's key could not be read. Only {AcceptedKinds} are accepted.");
    }

    private static ApiClientPublicKey Rsa(byte[] modulus, byte[] exponent, string? keyId, string? algorithm, DateTimeOffset expires)
    {
        modulus = Unsigned(modulus);
        exponent = Unsigned(exponent);
        var bits = modulus.Length == 0 ? 0 : (modulus.Length - 1) * 8 + (32 - int.LeadingZeroCount(modulus[0]));
        if (bits < MinRsaBits)
            throw new ApiClientKeyException($"The RSA key has {bits} bits. It must have {MinRsaBits} or more.");
        if (bits > MaxRsaBits)
            throw new ApiClientKeyException($"The RSA key has {bits} bits. The most accepted is {MaxRsaBits}.");
        if (exponent.Length is 0 or > 4 || (exponent[^1] & 1) == 0 || exponent is [1] || (modulus[^1] & 1) == 0)
            throw new ApiClientKeyException("The RSA key is not valid.");

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Modulus = modulus, Exponent = exponent });
        }
        catch (CryptographicException)
        {
            throw new ApiClientKeyException("The RSA key is not valid.");
        }

        var n = Base64Url.EncodeToString(modulus);
        var e = Base64Url.EncodeToString(exponent);
        var thumbprint = Thumbprint($$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""");
        return new ApiClientPublicKey(thumbprint, keyId ?? thumbprint, $"RSA {bits}",
            Json(keyId ?? thumbprint, algorithm, ("kty", "RSA"), ("n", n), ("e", e)), expires);
    }

    private static ApiClientPublicKey Ec(string? curve, byte[] x, byte[] y, string? keyId, string? algorithm, DateTimeOffset expires)
    {
        var (named, size, expected) = curve switch
        {
            "P-256" => (ECCurve.NamedCurves.nistP256, 32, "ES256"),
            "P-384" => (ECCurve.NamedCurves.nistP384, 48, "ES384"),
            _ => throw new ApiClientKeyException($"Only {AcceptedKinds} are accepted."),
        };
        if (algorithm is not null && algorithm != expected)
            throw new ApiClientKeyException($"The algorithm \"{algorithm}\" does not go with a {curve} key.");
        if (x.Length != size || y.Length != size)
            throw new ApiClientKeyException("The EC key is not valid.");

        try
        {
            using var ec = ECDsa.Create(new ECParameters { Curve = named, Q = new ECPoint { X = x, Y = y } });
            // Exporting forces the platform to have taken the point, which it refuses when it is not on the curve.
            _ = ec.ExportSubjectPublicKeyInfo();
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            throw new ApiClientKeyException("The EC key is not valid.");
        }

        var xText = Base64Url.EncodeToString(x);
        var yText = Base64Url.EncodeToString(y);
        var thumbprint = Thumbprint($$"""{"crv":"{{curve}}","kty":"EC","x":"{{xText}}","y":"{{yText}}"}""");
        return new ApiClientPublicKey(thumbprint, keyId ?? thumbprint, $"EC {curve}",
            Json(keyId ?? thumbprint, algorithm, ("kty", "EC"), ("crv", curve!), ("x", xText), ("y", yText)), expires);
    }

    private static string? CurveName(ECCurve curve) => curve.Oid?.Value switch
    {
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        _ => curve.Oid?.FriendlyName switch
        {
            "nistP256" or "ECDSA_P256" => "P-256",
            "nistP384" or "ECDSA_P384" => "P-384",
            _ => null,
        },
    };

    /// <summary>The key as a JWK for signature checking: the public members, its identifier and its use.</summary>
    private static string Json(string keyId, string? algorithm, params (string Name, string Value)[] members)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in members)
                writer.WriteString(name, value);
            writer.WriteString("use", "sig");
            writer.WriteString("kid", keyId);
            if (algorithm is not null)
                writer.WriteString("alg", algorithm);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static string Thumbprint(string canonical) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

    private static byte[] Unsigned(byte[] value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0)
            start++;
        return start == 0 ? value : value[start..];
    }

    private static string? Text(JsonElement jwk, string member)
    {
        if (!jwk.TryGetProperty(member, out var value))
            return null;
        return value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : throw new ApiClientKeyException($"The JWK member \"{member}\" must be text.");
    }

    private static byte[] Bytes(JsonElement jwk, string member)
    {
        var text = Text(jwk, member);
        if (string.IsNullOrEmpty(text))
            throw new ApiClientKeyException($"The JWK has no \"{member}\".");
        try
        {
            return Base64Url.DecodeFromChars(text);
        }
        catch (FormatException)
        {
            throw new ApiClientKeyException($"The JWK member \"{member}\" is not base64url.");
        }
    }
}
