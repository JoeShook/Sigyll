#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sigyll.Portal.ApiSample;

/// <summary>
/// Signed JWTs with an elliptic curve key, written out in full so that nothing is hidden in a library: the same
/// steps in any language. A JWT is three base64url parts joined by dots: the header, the claims, and the
/// signature over the first two.
/// </summary>
public static class Jws
{
    /// <summary>Base64 with <c>-</c> and <c>_</c> for <c>+</c> and <c>/</c>, and no padding.</summary>
    public static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>The JWS algorithm of a key: ES256 for P-256, ES384 for P-384, ES512 for P-521.</summary>
    public static string Algorithm(ECDsa key) => key.KeySize switch
    {
        256 => "ES256",
        384 => "ES384",
        521 => "ES512",
        _ => throw new NotSupportedException($"A {key.KeySize}-bit curve has no JWS algorithm."),
    };

    /// <summary>The public key as a JWK (RFC 7517), which is how a DPoP proof carries it.</summary>
    public static Dictionary<string, object> PublicJwk(ECDsa key)
    {
        var p = key.ExportParameters(includePrivateParameters: false);
        return new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = Curve(key),
            ["x"] = Base64Url(p.Q.X),
            ["y"] = Base64Url(p.Q.Y),
        };
    }

    /// <summary>
    /// The key's JWK thumbprint (RFC 7638): the base64url SHA-256 of its JWK with the members in alphabetical
    /// order and no spaces. The portal uses it as the key ID of a key that was registered without one.
    /// </summary>
    public static string Thumbprint(ECDsa key)
    {
        var p = key.ExportParameters(includePrivateParameters: false);
        var canonical = $$"""{"crv":"{{Curve(key)}}","kty":"EC","x":"{{Base64Url(p.Q.X)}}","y":"{{Base64Url(p.Q.Y)}}"}""";
        return Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(canonical)));
    }

    /// <summary>Signs a JWT with <paramref name="key"/>. The header's <c>alg</c> is set from the key.</summary>
    public static string Sign(ECDsa key, Dictionary<string, object> header, Dictionary<string, object> claims)
    {
        header["alg"] = Algorithm(key);
        var signed = Base64Url(JsonSerializer.SerializeToUtf8Bytes(header)) + "." + Base64Url(JsonSerializer.SerializeToUtf8Bytes(claims));
        var hash = key.KeySize switch { 256 => HashAlgorithmName.SHA256, 384 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
        // JWS wants the signature as r then s, each the length of the curve: .NET's default form.
        var signature = key.SignData(Encoding.ASCII.GetBytes(signed), hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return signed + "." + Base64Url(signature);
    }

    private static string Curve(ECDsa key) => key.KeySize switch
    {
        256 => "P-256",
        384 => "P-384",
        521 => "P-521",
        _ => throw new NotSupportedException($"A {key.KeySize}-bit curve is not one a JWK names."),
    };
}
