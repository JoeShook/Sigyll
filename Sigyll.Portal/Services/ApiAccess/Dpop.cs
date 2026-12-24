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
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// DPoP (RFC 9449) for the portal's API: an app proves on every request that it holds a private key, and the access
/// token it is given works only with that key. A token someone copies is then no use without the key.
/// </summary>
public static class Dpop
{
    /// <summary>The request header carrying the proof, and the Authorization scheme of a bound token.</summary>
    public const string Name = "DPoP";

    public const string ProofType = "dpop+jwt";
    public const string InvalidProof = "invalid_dpop_proof";

    /// <summary>The claim in an access token naming the key it is bound to: the key's RFC 7638 SHA-256 thumbprint.</summary>
    public const string ThumbprintClaim = "sigyll_dpop_jkt";

    /// <summary>How old a proof may be. The clock difference of <see cref="ApiAccess.ClockSkew"/> is tolerated on top.</summary>
    public static readonly TimeSpan ProofLifetime = TimeSpan.FromSeconds(60);

    /// <summary>The signature algorithms a proof may use (asymmetric only).</summary>
    public static readonly string[] Algorithms =
    [
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
    ];

    private static readonly string[] PrivateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

    /// <summary>Whether every token must be bound to a key. It must, unless <c>ApiAccess:RequireDpop</c> is set to false.</summary>
    public static bool IsRequired(IConfiguration configuration) => configuration.GetValue("ApiAccess:RequireDpop", true);

    /// <summary>
    /// The address a proof for this request must name (<c>htu</c>): the request's own, on the portal's public
    /// address when <c>ApiAccess:Issuer</c> sets one. Query and fragment are not part of it.
    /// </summary>
    public static Uri RequestUrl(HttpRequest request, IConfiguration configuration)
    {
        var path = request.PathBase.Add(request.Path).Value;
        return configuration["ApiAccess:Issuer"] is { Length: > 0 } issuer
            ? new Uri(new Uri(issuer), path)
            : new Uri($"{request.Scheme}://{request.Host}{path}");
    }

    /// <summary>The <c>ath</c> value for an access token: the base64url SHA-256 of its ASCII form.</summary>
    public static string TokenHash(string accessToken) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));

    /// <summary>
    /// Checks a proof against the request it came with. <paramref name="accessToken"/> is the token sent with it
    /// (an API call), or null at the token endpoint. Whether the proof was used before is the caller's to check
    /// (<see cref="DpopProofLog"/>).
    /// </summary>
    public static async Task<DpopResult> ValidateAsync(
        string? proof, string method, Uri url, DateTimeOffset now, string? accessToken = null)
    {
        if (string.IsNullOrWhiteSpace(proof) || proof.Length > 8192)
            return DpopResult.Refused("The DPoP proof is missing or too long.");

        JsonWebToken token;
        JsonWebKey key;
        try
        {
            token = new JsonWebToken(proof);
            using var header = JsonDocument.Parse(Base64UrlEncoder.Decode(token.EncodedHeader));
            if (!header.RootElement.TryGetProperty("jwk", out var jwk) || jwk.ValueKind != JsonValueKind.Object)
                return DpopResult.Refused("The DPoP proof must carry its public key (jwk) in the header.");
            if (PrivateMembers.Any(member => jwk.TryGetProperty(member, out _)))
                return DpopResult.Refused("The DPoP proof's jwk must be a public key.");
            key = new JsonWebKey(jwk.GetRawText());
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or JsonException or SecurityTokenException)
        {
            return DpopResult.Refused("The DPoP proof is not a valid JWT.");
        }

        if (!string.Equals(token.Typ, ProofType, StringComparison.OrdinalIgnoreCase))
            return DpopResult.Refused($"The DPoP proof's typ must be {ProofType}.");
        if (!Algorithms.Contains(token.Alg, StringComparer.Ordinal))
            return DpopResult.Refused("The DPoP proof's alg is not supported.");
        var keyIsUsable = key.Kty switch
        {
            JsonWebAlgorithmsKeyTypes.EllipticCurve => true,
            JsonWebAlgorithmsKeyTypes.RSA => key.KeySize >= 2048,
            _ => false,
        };
        if (!keyIsUsable)
            return DpopResult.Refused("The DPoP proof's key must be an EC key or an RSA key of at least 2048 bits.");

        var signature = await new JsonWebTokenHandler().ValidateTokenAsync(proof, new TokenValidationParameters
        {
            IssuerSigningKey = key,
            ValidAlgorithms = Algorithms,
            RequireSignedTokens = true,
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            // The key comes with the proof and is used once: nothing to cache.
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
        });
        if (!signature.IsValid)
            return DpopResult.Refused("The DPoP proof's signature does not match its key.");

        if (!token.TryGetPayloadValue<string>("htm", out var htm) || !string.Equals(htm, method, StringComparison.Ordinal))
            return DpopResult.Refused("The DPoP proof's htm must be the request's method.");
        if (!token.TryGetPayloadValue<string>("htu", out var htu) || !SameAddress(htu, url))
            return DpopResult.Refused($"The DPoP proof's htu must be the request's address, {url}.");
        if (!token.TryGetPayloadValue<long>("iat", out var iat))
            return DpopResult.Refused("The DPoP proof must say when it was made (iat).");
        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(iat);
        if (issuedAt > now + ApiAccess.ClockSkew || issuedAt < now - ProofLifetime - ApiAccess.ClockSkew)
            return DpopResult.Refused($"The DPoP proof must be made within the last {ProofLifetime.TotalSeconds:0} seconds.");
        if (!token.TryGetPayloadValue<string>("jti", out var identifier) || identifier is not { Length: > 0 and <= 256 })
            return DpopResult.Refused("The DPoP proof must carry a unique identifier (jti).");
        if (accessToken is not null &&
            (!token.TryGetPayloadValue<string>("ath", out var ath) ||
             !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(ath ?? ""), Encoding.ASCII.GetBytes(TokenHash(accessToken)))))
        {
            return DpopResult.Refused("The DPoP proof's ath must be the hash of the access token sent with it.");
        }

        return new DpopResult(Base64UrlEncoder.Encode(key.ComputeJwkThumbprint()), identifier, issuedAt, null);
    }

    // RFC 9449 section 4.3: compared without query and fragment, scheme and host without regard to case.
    private static bool SameAddress(string? htu, Uri url) =>
        Uri.TryCreate(htu, UriKind.Absolute, out var named) &&
        Uri.Compare(named, url, UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.SafeUnescaped,
            StringComparison.Ordinal) == 0;
}

/// <summary>A checked proof: the thumbprint of its key, its identifier and when it was made; or why it was refused.</summary>
public sealed record DpopResult(string Thumbprint, string Identifier, DateTimeOffset IssuedAt, string? Error)
{
    public bool IsValid => Error is null;

    public static DpopResult Refused(string error) => new("", "", default, error);
}

/// <summary>Remembers each proof until it is too old to be accepted, so the same one is refused if sent again.</summary>
public sealed class DpopProofLog(IServiceScopeFactory scopes)
{
    /// <summary>Records the proof; false when it was used before.</summary>
    public async Task<bool> TryUseAsync(DpopResult proof, DateTimeOffset now)
    {
        // A context of its own: the record must be saved whatever happens to the request.
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        await db.ApiDpopProofs.Where(p => p.ExpiresAt < now.UtcDateTime).ExecuteDeleteAsync();
        db.ApiDpopProofs.Add(new ApiDpopProof
        {
            ProofHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{proof.Thumbprint}:{proof.Identifier}"))),
            ExpiresAt = (proof.IssuedAt + Dpop.ProofLifetime + ApiAccess.ClockSkew + ApiAccess.ClockSkew).UtcDateTime,
        });
        try
        {
            await db.SaveChangesAsync();
            return true;
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            return false;
        }
    }
}
