#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Headers;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Services.ApiAccess;

namespace Sigyll.Portal.Integration.Tests.ApiAccess;

/// <summary>What an app does for DPoP (RFC 9449): a proof for each request, signed with a key it holds.</summary>
public static class TestDpop
{
    /// <summary>A key for tests that are not about DPoP itself.</summary>
    public static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>A DPoP proof signed with <paramref name="key"/> for one request.</summary>
    public static string Proof(
        ECDsa key, string method, string url, string? accessToken = null, string? type = null, DateTime? issuedAt = null,
        string? identifier = null, bool withPrivateKey = false, ECDsa? publicKeyOf = null)
    {
        var p = (publicKeyOf ?? key).ExportParameters(withPrivateKey);
        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC", ["crv"] = "P-256",
            ["x"] = Base64UrlEncoder.Encode(p.Q.X), ["y"] = Base64UrlEncoder.Encode(p.Q.Y),
        };
        if (withPrivateKey)
            jwk["d"] = Base64UrlEncoder.Encode(p.D);
        var claims = new Dictionary<string, object> { ["htm"] = method, ["htu"] = url };
        if ((identifier ?? Guid.NewGuid().ToString("N")) is { Length: > 0 } jti)
            claims["jti"] = jti;
        if (accessToken is not null)
            claims["ath"] = Dpop.TokenHash(accessToken);
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            IssuedAt = issuedAt ?? DateTime.UtcNow,
            TokenType = type ?? "dpop+jwt",
            AdditionalHeaderClaims = new Dictionary<string, object> { ["jwk"] = jwk },
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(key), SecurityAlgorithms.EcdsaSha256)
            {
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
            },
        });
    }

    /// <summary>
    /// Adds a proof to every request, and once <see cref="AccessToken"/> is set sends that token with it, the way
    /// an app's HTTP client would.
    /// </summary>
    public sealed class Handler(ECDsa key) : DelegatingHandler
    {
        public string? AccessToken { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.GetLeftPart(UriPartial.Path);
            if (AccessToken is not null)
                request.Headers.Authorization = new AuthenticationHeaderValue(Dpop.Name, AccessToken);
            request.Headers.Remove(Dpop.Name);
            request.Headers.Add(Dpop.Name, Proof(key, request.Method.Method, url, AccessToken));
            return base.SendAsync(request, cancellationToken);
        }
    }
}
