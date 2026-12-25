#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Services.SignIn;

namespace Sigyll.Portal.Integration.Tests.SignIn;

/// <summary>Who signs in at the stand-in provider, and what the provider says about the sign-in.</summary>
public sealed record FakeUser(
    string Subject, string? Email = null, bool? EmailVerified = null, string[]? Amr = null, string? Acr = null,
    DateTimeOffset? AuthTime = null);

/// <summary>
/// A stand-in OpenID Connect provider with nothing of any product in it: discovery, keys, the authorization
/// endpoint (which signs in <see cref="User"/> at once), the token endpoint and an end-session endpoint.
/// </summary>
public sealed class FakeProvider : IAsyncDisposable
{
    public const string Issuer = "https://idp.test";
    public const string ClientId = "the-portal";
    public const string ClientSecret = "a-secret-only-these-tests-know";

    private readonly WebApplication _app;
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly ConcurrentDictionary<string, Grant> _grants = new();

    /// <summary>The person the next sign-in is for.</summary>
    public FakeUser User { get; set; } = new("subject-1");

    /// <summary>For private_key_jwt: the portal's public key. Without it the client secret is asked for.</summary>
    public ECDsa? ClientPublicKey { get; set; }

    /// <summary>The portal is a public client here: it sends its id and nothing to prove it.</summary>
    public bool PublicClient { get; set; }

    public bool OffersEndSession { get; set; } = true;

    /// <summary>
    /// Nobody is signed in at the provider: it shows its sign-in page and sends nobody back. Otherwise it takes
    /// <see cref="User"/> as signed in already and sends the browser straight back.
    /// </summary>
    public bool AsksWhoIsThere { get; set; }

    /// <summary>The query of the last authorization request, and how the client last proved itself.</summary>
    public IQueryCollection? LastAuthorization { get; private set; }
    public string? LastClientAuthentication { get; private set; }
    public string? LastAssertionAudience { get; private set; }
    public IQueryCollection? LastEndSession { get; private set; }

    private sealed record Grant(string Nonce, string Challenge, string RedirectUri, FakeUser User);

    public FakeProvider()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        _app = builder.Build();

        _app.MapGet("/.well-known/openid-configuration", () =>
        {
            var metadata = new Dictionary<string, object>
            {
                ["issuer"] = Issuer,
                ["authorization_endpoint"] = Issuer + "/authorize",
                ["token_endpoint"] = Issuer + "/token",
                ["jwks_uri"] = Issuer + "/jwks",
                ["response_types_supported"] = new[] { "code" },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
            };
            if (OffersEndSession)
                metadata["end_session_endpoint"] = Issuer + "/logout";
            return Results.Json(metadata);
        });

        _app.MapGet("/jwks", () =>
        {
            var p = _rsa.ExportParameters(false);
            return Results.Json(new
            {
                keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = "idp-1", n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) } },
            });
        });

        _app.MapGet("/authorize", (HttpRequest request) =>
        {
            LastAuthorization = request.Query;
            if (AsksWhoIsThere)
                return Results.Content("<!DOCTYPE html><title>Sign in</title><h1>Sign in to Example accounts</h1>", "text/html");
            var code = Guid.NewGuid().ToString("N");
            _grants[code] = new Grant(request.Query["nonce"]!, request.Query["code_challenge"]!, request.Query["redirect_uri"]!, User);
            return Results.Redirect($"{request.Query["redirect_uri"]}?code={code}&state={Uri.EscapeDataString(request.Query["state"]!)}");
        });

        _app.MapPost("/token", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            if (!_grants.TryRemove(form["code"].ToString(), out var grant) || form["redirect_uri"] != grant.RedirectUri)
                return Results.Json(new { error = "invalid_grant" }, statusCode: 400);
            var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"].ToString())));
            if (challenge != grant.Challenge)
                return Results.Json(new { error = "invalid_grant", error_description = "PKCE" }, statusCode: 400);

            if (PublicClient)
            {
                if (form["client_id"] != ClientId || form.ContainsKey("client_secret") || form.ContainsKey("client_assertion"))
                    return Results.Json(new { error = "invalid_client" }, statusCode: 401);
                LastClientAuthentication = "none";
            }
            else if (ClientPublicKey is not null)
            {
                var assertion = await new JsonWebTokenHandler().ValidateTokenAsync(form["client_assertion"].ToString(), new TokenValidationParameters
                {
                    IssuerSigningKey = new ECDsaSecurityKey(ClientPublicKey),
                    ValidIssuer = ClientId,
                    ValidAudiences = [Issuer, Issuer + "/token"],
                });
                // As strict as the strictest provider: the token must say it is a client's proof of itself.
                if (!assertion.IsValid || form.ContainsKey("client_secret") ||
                    ((JsonWebToken)assertion.SecurityToken).Typ != ProviderOptions.ClientAssertionType ||
                    form["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                {
                    return Results.Json(new { error = "invalid_client" }, statusCode: 401);
                }
                LastClientAuthentication = "private_key_jwt";
                LastAssertionAudience = ((JsonWebToken)assertion.SecurityToken).Audiences.Single();
            }
            else if (form["client_id"] == ClientId && form["client_secret"] == ClientSecret)
            {
                LastClientAuthentication = "client_secret";
            }
            else
            {
                return Results.Json(new { error = "invalid_client" }, statusCode: 401);
            }

            var user = grant.User;
            var now = DateTimeOffset.UtcNow;
            var claims = new Dictionary<string, object>
            {
                ["sub"] = user.Subject,
                ["nonce"] = grant.Nonce,
                ["auth_time"] = (user.AuthTime ?? now).ToUnixTimeSeconds(),
            };
            if (user.Email is not null) claims["email"] = user.Email;
            if (user.EmailVerified is { } verified) claims["email_verified"] = verified;
            if (user.Amr is not null) claims["amr"] = user.Amr;
            if (user.Acr is not null) claims["acr"] = user.Acr;
            var idToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = ClientId,
                Claims = claims,
                IssuedAt = now.UtcDateTime,
                Expires = now.UtcDateTime.AddMinutes(5),
                SigningCredentials = new SigningCredentials(new RsaSecurityKey(_rsa) { KeyId = "idp-1" }, SecurityAlgorithms.RsaSha256)
                {
                    CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
                },
            });
            return Results.Json(new { access_token = Guid.NewGuid().ToString("N"), token_type = "Bearer", expires_in = 300, id_token = idToken });
        });

        _app.MapGet("/logout", (HttpRequest request) =>
        {
            LastEndSession = request.Query;
            var back = request.Query["post_logout_redirect_uri"].ToString();
            return Results.Redirect(request.Query.TryGetValue("state", out var state) ? $"{back}?state={Uri.EscapeDataString(state!)}" : back);
        });

        _app.StartAsync().GetAwaiter().GetResult();
    }

    /// <summary>Sends requests to the provider, for the portal's back channel and for the test's browser.</summary>
    public HttpMessageHandler Handler() => _app.GetTestServer().CreateHandler();

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        _rsa.Dispose();
    }
}
