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
using System.Text;
using System.Text.Json;

namespace Sigyll.Portal.Services.Acme;

/// <summary>Base64url as JOSE writes it (RFC 7515 section 2): no padding, no characters outside the alphabet.</summary>
public static class AcmeBase64Url
{
    public static string Encode(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);

    public static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = [];
        if (text is null)
            return false;
        foreach (var c in text)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                return false;
        if (text.Length % 4 == 1)
            return false;
        try
        {
            bytes = Base64Url.DecodeFromChars(text);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

/// <summary>
/// A public key in JWK form (RFC 7517), limited to what the ACME server accepts for account keys: EC on P-256 or
/// P-384, and RSA of at least 2048 bits.
/// </summary>
public sealed class AcmeJwk
{
    public const int MinRsaBits = 2048;
    public const int MaxRsaBits = 8192;

    private static readonly string[] PrivateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

    private readonly byte[] _a;   // EC x, or RSA modulus
    private readonly byte[] _b;   // EC y, or RSA exponent

    private AcmeJwk(string kty, string? crv, byte[] a, byte[] b)
    {
        KeyType = kty;
        Curve = crv;
        _a = a;
        _b = b;
        // RFC 7638: required members only, in lexicographic order, no whitespace.
        CanonicalJson = kty == "EC"
            ? $$"""{"crv":"{{crv}}","kty":"EC","x":"{{AcmeBase64Url.Encode(a)}}","y":"{{AcmeBase64Url.Encode(b)}}"}"""
            : $$"""{"e":"{{AcmeBase64Url.Encode(b)}}","kty":"RSA","n":"{{AcmeBase64Url.Encode(a)}}"}""";
        Thumbprint = AcmeBase64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalJson)));
    }

    /// <summary><c>EC</c> or <c>RSA</c>.</summary>
    public string KeyType { get; }

    /// <summary><c>P-256</c> or <c>P-384</c> for an EC key.</summary>
    public string? Curve { get; }

    /// <summary>The key with only its required members, as RFC 7638 orders them.</summary>
    public string CanonicalJson { get; }

    /// <summary>RFC 7638 SHA-256 thumbprint, base64url.</summary>
    public string Thumbprint { get; }

    /// <summary>Reads a key the server stored itself (<see cref="CanonicalJson"/>).</summary>
    public static AcmeJwk FromCanonicalJson(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return Parse(doc.RootElement);
    }

    /// <summary>Reads a client's key. Throws <c>badPublicKey</c> for anything the server does not accept.</summary>
    public static AcmeJwk Parse(JsonElement jwk)
    {
        if (jwk.ValueKind != JsonValueKind.Object)
            throw Bad("The key is not a JSON object.");
        foreach (var member in PrivateMembers)
            if (jwk.TryGetProperty(member, out _))
                throw Bad("The key carries private or symmetric key material; send the public key only.");

        switch (Text(jwk, "kty"))
        {
            case "EC":
            {
                var crv = Text(jwk, "crv");
                var size = crv switch
                {
                    "P-256" => 32,
                    "P-384" => 48,
                    _ => throw Bad("EC keys must be on curve P-256 or P-384."),
                };
                var x = Bytes(jwk, "x");
                var y = Bytes(jwk, "y");
                if (x.Length != size || y.Length != size)
                    throw Bad($"The coordinates of a {crv} key are {size} bytes each.");
                var key = new AcmeJwk("EC", crv, x, y);
                try
                {
                    using var ecdsa = key.CreateEcdsa();   // refuses a point that is not on the curve
                }
                catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
                {
                    throw Bad("The EC public key is not a point on its curve.");
                }
                return key;
            }
            case "RSA":
            {
                var n = Bytes(jwk, "n");
                var e = Bytes(jwk, "e");
                if (n.Length == 0 || n[0] == 0 || e.Length == 0 || e[0] == 0)
                    throw Bad("RSA key values must not be empty or start with a zero byte.");
                var bits = (n.Length - 1) * 8 + (8 - (int)byte.LeadingZeroCount(n[0]));
                if (bits < MinRsaBits)
                    throw Bad($"RSA keys must be at least {MinRsaBits} bits; this one is {bits}.");
                if (bits > MaxRsaBits)
                    throw Bad($"RSA keys larger than {MaxRsaBits} bits are not accepted.");
                if (e.Length > 4 || (e[^1] & 1) == 0 || (e.Length == 1 && e[0] < 3))
                    throw Bad("The RSA public exponent must be an odd number from 3 to 2^32-1.");
                if ((n[^1] & 1) == 0)
                    throw Bad("The RSA modulus is even.");
                return new AcmeJwk("RSA", null, n, e);
            }
            default:
                throw Bad("Account keys must be EC (P-256, P-384) or RSA.");
        }
    }

    /// <summary>Whether <paramref name="alg"/> is a signature algorithm this key may use.</summary>
    public bool Supports(string alg) => (alg, KeyType, Curve) is ("ES256", "EC", "P-256") or ("ES384", "EC", "P-384")
        or ("RS256", "RSA", _);

    /// <summary>Checks a JWS signature over <paramref name="signingInput"/>.</summary>
    public bool Verify(string alg, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        if (!Supports(alg))
            return false;
        try
        {
            if (KeyType == "EC")
            {
                if (signature.Length != _a.Length * 2)
                    return false;
                using var ecdsa = CreateEcdsa();
                return ecdsa.VerifyData(signingInput, signature,
                    alg == "ES384" ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            using var rsa = CreateRsa();
            return rsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>The key as a DER SubjectPublicKeyInfo, to compare with the key in a CSR.</summary>
    public byte[] ExportSubjectPublicKeyInfo()
    {
        if (KeyType == "EC")
        {
            using var ecdsa = CreateEcdsa();
            return ecdsa.ExportSubjectPublicKeyInfo();
        }

        using var rsa = CreateRsa();
        return rsa.ExportSubjectPublicKeyInfo();
    }

    private ECDsa CreateEcdsa() => ECDsa.Create(new ECParameters
    {
        Curve = Curve == "P-384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256,
        Q = new ECPoint { X = _a, Y = _b },
    });

    private RSA CreateRsa() => RSA.Create(new RSAParameters { Modulus = _a, Exponent = _b });

    private static string? Text(JsonElement jwk, string name) =>
        jwk.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static byte[] Bytes(JsonElement jwk, string name) =>
        AcmeBase64Url.TryDecode(Text(jwk, name), out var bytes) && bytes.Length > 0
            ? bytes
            : throw Bad($"The key's \"{name}\" is missing or is not base64url.");

    private static AcmeProblemException Bad(string detail) => new("badPublicKey", detail);
}

/// <summary>A flattened JWS (RFC 7515 section 7.2.2) as ACME requests carry it, parsed but not yet verified.</summary>
public sealed class AcmeJws
{
    private AcmeJws(string protectedB64, string payloadB64, byte[] signature, JsonElement header, byte[] payload)
    {
        SigningInput = Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}");
        Signature = signature;
        Header = header;
        Payload = payload;
    }

    public byte[] SigningInput { get; }
    public byte[] Signature { get; }

    /// <summary>The protected header.</summary>
    public JsonElement Header { get; }

    /// <summary>The decoded payload; empty for a POST-as-GET request.</summary>
    public byte[] Payload { get; }

    public string? HeaderText(string name) =>
        Header.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>Parses a JWS from its JSON text. Throws <c>malformed</c> when it is not a flattened JWS.</summary>
    public static AcmeJws Parse(ReadOnlySpan<byte> json)
    {
        JsonElement root;
        try
        {
            root = JsonSerializer.Deserialize<JsonElement>(json);
        }
        catch (JsonException)
        {
            throw AcmeProblem.Malformed("The request body is not JSON.");
        }
        return Parse(root);
    }

    public static AcmeJws Parse(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
            throw AcmeProblem.Malformed("The request body is not a JWS object.");
        // RFC 8555 section 6.2: flattened serialization, no unprotected header, one signature.
        if (root.TryGetProperty("header", out _) || root.TryGetProperty("signatures", out _))
            throw AcmeProblem.Malformed("The JWS must use the flattened serialization with no unprotected header.");

        var protectedB64 = Member(root, "protected");
        var payloadB64 = Member(root, "payload");
        var signatureB64 = Member(root, "signature");
        if (protectedB64.Length == 0 || !AcmeBase64Url.TryDecode(protectedB64, out var headerBytes)
            || !AcmeBase64Url.TryDecode(payloadB64, out var payload)
            || signatureB64.Length == 0 || !AcmeBase64Url.TryDecode(signatureB64, out var signature))
            throw AcmeProblem.Malformed("The JWS protected header, payload and signature must be base64url without padding.");

        JsonElement header;
        try
        {
            header = JsonSerializer.Deserialize<JsonElement>(headerBytes);
        }
        catch (JsonException)
        {
            throw AcmeProblem.Malformed("The JWS protected header is not JSON.");
        }
        if (header.ValueKind != JsonValueKind.Object)
            throw AcmeProblem.Malformed("The JWS protected header is not a JSON object.");
        if (header.TryGetProperty("crit", out _) || header.TryGetProperty("b64", out _))
            throw AcmeProblem.Malformed("The JWS uses header parameters this server does not understand (crit, b64).");

        return new AcmeJws(protectedB64, payloadB64, signature, header, payload);
    }

    private static string Member(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()!
            : throw AcmeProblem.Malformed($"The JWS has no \"{name}\" string.");
}
