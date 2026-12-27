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

namespace Sigyll.Contracts;

/// <summary>What the CA made of a call token: accepted, or why not (for the CA's log, never for the caller).</summary>
public sealed record RaCallTokenCheck(bool Ok, string? Problem, string? Issuer = null, string? TokenId = null, DateTimeOffset ExpiresAt = default)
{
    public static RaCallTokenCheck Refused(string problem) => new(false, problem);
}

/// <summary>
/// The token the portal signs for each call to the CA's RA API, and the CA's check of it. One token is good for
/// one request: it names the method, the path and a hash of the body, lasts about a minute, and carries an id the
/// CA takes once. The portal signs with its own key, EC P-256 (ES256) or ML-DSA; the CA holds only the public half.
/// A token carries one signature, and its header names the algorithm and the key (<see cref="RaCallAlgorithms"/>).
/// </summary>
/// <remarks>
/// A compact JWS written and read here, by both sides, so neither can drift from the other. The header's
/// <c>typ</c> keeps a token made for anything else from being taken as one of these.
/// </remarks>
public static class RaCallToken
{
    /// <summary>The request header the token travels in.</summary>
    public const string Header = "X-RA-Token";

    /// <summary>The response header that says how the CA let the call in: <see cref="BySignedCall"/> or <see cref="BySharedKey"/>.</summary>
    public const string AcceptedByHeader = "X-RA-Accepted-By";

    /// <summary>
    /// The response header that says why a token was not taken, sent only on a call the CA let in another way
    /// (the shared key), so only to a caller it already trusts.
    /// </summary>
    public const string TokenProblemHeader = "X-RA-Token-Problem";

    public const string BySignedCall = "signed-call";
    public const string BySharedKey = "shared-key";
    public const string ByClientCertificate = "client-certificate";

    public const string Type = "sigyll-ra+jwt";
    /// <summary>The algorithm of a key made before keys recorded theirs.</summary>
    public const string Algorithm = RaCallAlgorithms.Es256;
    public const string DefaultAudience = "sigyll-ca";
    public const string DefaultIssuer = "sigyll-portal";

    /// <summary>How long a token the portal signs is good for.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);

    /// <summary>The longest life the CA takes, whatever the token says.</summary>
    public static readonly TimeSpan LongestLifetime = TimeSpan.FromSeconds(120);

    /// <summary>How far the two clocks may differ.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    private const int LongestTokenId = 64;

    /// <summary>The body hash both sides put beside the method and path: SHA-256, base64url. An empty body has one too.</summary>
    public static string HashBody(ReadOnlySpan<byte> body) => Base64Url.EncodeToString(SHA256.HashData(body));

    /// <summary>Signs a token for one request.</summary>
    /// <param name="pathAndQuery">The path as the CA will see it, with the query string if there is one.</param>
    public static string Create(
        ECDsa key, string keyId, string issuer, string audience, string method, string pathAndQuery, ReadOnlySpan<byte> body,
        DateTimeOffset now)
    {
        using var held = RaCallSigningKey.Of(key);
        return Create(held, keyId, issuer, audience, method, pathAndQuery, body, now);
    }

    /// <summary>Signs a token for one request with a key of either kind; the header names the key's own algorithm.</summary>
    /// <param name="pathAndQuery">The path as the CA will see it, with the query string if there is one.</param>
    public static string Create(
        RaCallSigningKey key, string keyId, string issuer, string audience, string method, string pathAndQuery, ReadOnlySpan<byte> body,
        DateTimeOffset now)
    {
        var header = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["alg"] = key.Algorithm, ["typ"] = Type, ["kid"] = keyId,
        });
        var payload = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["iss"] = issuer,
            ["aud"] = audience,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = (now + Lifetime).ToUnixTimeSeconds(),
            ["jti"] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)),
            ["htm"] = method.ToUpperInvariant(),
            ["path"] = pathAndQuery,
            ["bsh"] = HashBody(body),
        });
        var signed = $"{Base64Url.EncodeToString(header)}.{Base64Url.EncodeToString(payload)}";
        var signature = key.Sign(Encoding.ASCII.GetBytes(signed));
        return $"{signed}.{Base64Url.EncodeToString(signature)}";
    }

    /// <summary>The key id a token names, so the CA can find the key to check it with. Null for anything that is not one of these tokens.</summary>
    public static string? KeyIdOf(string token) => HeaderOf(token)?.KeyId;

    /// <summary>
    /// The algorithm and key id a token's header names. Null for anything that is not one of these tokens,
    /// including one that names an algorithm this code does not know.
    /// </summary>
    public static (string Algorithm, string KeyId)? HeaderOf(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3 || Json(parts[0]) is not { } header)
            return null;
        using (header)
        {
            return Text(header, "alg") is { } alg && RaCallAlgorithms.IsKnown(alg) && Text(header, "typ") == Type
                && Text(header, "kid") is { Length: > 0 and <= 128 } kid
                ? (alg, kid)
                : null;
        }
    }

    /// <summary>
    /// Checks a token against the request it came with. <paramref name="bodyHash"/> is <see cref="HashBody"/> of
    /// the body the CA received. Whether the token's id was seen before is for the caller to decide.
    /// </summary>
    public static RaCallTokenCheck Verify(
        string token, ECDsa key, string audience, string method, string pathAndQuery, string bodyHash, DateTimeOffset now)
    {
        using var held = RaCallSigningKey.Of(key);
        return Verify(token, held, audience, method, pathAndQuery, bodyHash, now);
    }

    /// <summary>
    /// Checks a token against the request it came with, with a key of either kind. The token must name the key's
    /// own algorithm: a key is never used under another.
    /// </summary>
    public static RaCallTokenCheck Verify(
        string token, RaCallSigningKey key, string audience, string method, string pathAndQuery, string bodyHash, DateTimeOffset now)
    {
        var parts = token.Split('.');
        if (parts.Length != 3 || HeaderOf(token) is not { } named)
            return RaCallTokenCheck.Refused("it is not a call token (typ " + Type + ", signed with one of " + string.Join(", ", RaCallAlgorithms.Known) + ")");
        if (named.Algorithm != key.Algorithm)
            return RaCallTokenCheck.Refused($"it says it is signed with {named.Algorithm}, and its key is an {key.Algorithm} key");

        byte[] signature;
        try
        {
            signature = Base64Url.DecodeFromChars(parts[2]);
        }
        catch (FormatException)
        {
            return RaCallTokenCheck.Refused("its signature is not base64url");
        }
        if (!key.Verify(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), signature))
            return RaCallTokenCheck.Refused("its signature is not this key's");

        if (Json(parts[1]) is not { } payload)
            return RaCallTokenCheck.Refused("its claims are not JSON");
        using (payload)
        {
            if (Number(payload, "iat") is not { } issued || Number(payload, "exp") is not { } expires)
                return RaCallTokenCheck.Refused("it carries no iat or exp");
            var issuedAt = DateTimeOffset.FromUnixTimeSeconds(issued);
            var expiresAt = DateTimeOffset.FromUnixTimeSeconds(expires);
            if (expiresAt + ClockSkew < now)
                return RaCallTokenCheck.Refused($"it expired at {expiresAt:u}");
            if (issuedAt - ClockSkew > now)
                return RaCallTokenCheck.Refused($"it is dated {issuedAt:u}, which is ahead of this clock");
            if (expiresAt <= issuedAt || expiresAt - issuedAt > LongestLifetime)
                return RaCallTokenCheck.Refused($"it lasts longer than {LongestLifetime.TotalSeconds:0} seconds");
            if (Text(payload, "aud") != audience)
                return RaCallTokenCheck.Refused($"it is for '{Text(payload, "aud")}', not '{audience}'");
            if (!string.Equals(Text(payload, "htm"), method, StringComparison.OrdinalIgnoreCase))
                return RaCallTokenCheck.Refused("it was signed for another method");
            if (Text(payload, "path") != pathAndQuery)
                return RaCallTokenCheck.Refused("it was signed for another path");
            if (Text(payload, "bsh") != bodyHash)
                return RaCallTokenCheck.Refused("it was signed for another body");
            if (Text(payload, "jti") is not { Length: > 0 and <= LongestTokenId } tokenId)
                return RaCallTokenCheck.Refused("it carries no id");
            return new RaCallTokenCheck(true, null, Text(payload, "iss"), tokenId, expiresAt);
        }
    }

    private static JsonDocument? Json(string segment)
    {
        try
        {
            return JsonDocument.Parse(Base64Url.DecodeFromChars(segment)) is { RootElement.ValueKind: JsonValueKind.Object } document
                ? document
                : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }

    private static string? Text(JsonDocument document, string name) =>
        document.RootElement.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static long? Number(JsonDocument document, string name) =>
        document.RootElement.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            ? number
            : null;
}
