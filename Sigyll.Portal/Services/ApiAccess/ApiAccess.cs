#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>
/// API access for apps (OAuth 2.0 client credentials). An app registered in the portal and approved by staff asks
/// the token endpoint for a short-lived access token, proving itself with a JWT it signs with its private key
/// (<c>private_key_jwt</c>); there are no client secrets. The token lets it call the portal's API.
/// </summary>
public static class ApiAccess
{
    /// <summary>The one permission an app can ask for: use the certificate API.</summary>
    public const string IssueScope = "certificates.issue";

    public const string TokenPath = "/connect/token";

    /// <summary>The policy for an API endpoint: an access token carrying <see cref="IssueScope"/>.</summary>
    public const string ApiPolicy = "Sigyll.Portal.ApiClient";

    public static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromMinutes(10);

    /// <summary>The longest an app may make its assertion valid for, and the clock difference tolerated on top.</summary>
    public static readonly TimeSpan MaxAssertionLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    public static IServiceCollection AddApiAccess(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddScoped<ApiClientService>();
        services.AddScoped<ApiIssuanceService>();
        services.AddScoped<ApiRecipeService>();
        services.AddScoped<ApiRenewalService>();
        services.AddSingleton<ApiRequestCounter>();
        services.AddSingleton<DpopProofLog>();
        services.TryAddSingleton(TimeProvider.System);
        services.Configure<ApiIssuanceLimits>(configuration.GetSection(ApiIssuanceLimits.Section));

        services.AddOpenIddict()
            .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<PortalDbContext>())
            .AddServer(options =>
            {
                options.SetTokenEndpointUris(TokenPath.TrimStart('/'));
                options.AllowClientCredentialsFlow();
                options.RegisterScopes(IssueScope);
                options.SetAccessTokenLifetime(AccessTokenLifetime);

                // An assertion must name this server as its audience, by the portal's public address. Only in
                // Development may that be unset, and then it is the request's.
                if (PublicAddress.Issuer(configuration) is { } issuer)
                    options.SetIssuer(issuer);

                // Access tokens are protected with the Data Protection keys, which are kept in the database, so
                // they work on every instance and outlive a restart. OpenIddict still wants a signing and an
                // encryption key registered; nothing this server gives out is signed with them, so keys made at
                // start-up are enough.
                options.UseDataProtection();
                options.AddEphemeralSigningKey().AddEphemeralEncryptionKey();

                // Tokens are short-lived and every API call checks that the client is still approved, so no row
                // is kept per token.
                options.DisableTokenStorage();

                options.AddEventHandler<ProcessAuthenticationContext>(handler => handler
                    .UseScopedHandler<CheckClientAssertion>()
                    .SetOrder(OpenIddictServerHandlers.ValidateClientAssertionIssuer.Descriptor.Order + 500));

                // A token bound to a key says so: token_type DPoP (RFC 9449 section 5).
                options.AddEventHandler<ApplyTokenResponseContext>(handler => handler
                    .UseInlineHandler(static context =>
                    {
                        if (context.Response.AccessToken is not null &&
                            context.Transaction.GetHttpRequest()?.HttpContext.Items.ContainsKey(BoundTokenItem) is true)
                        {
                            context.Response.TokenType = Dpop.Name;
                        }
                        return default;
                    })
                    .SetOrder(int.MinValue + 100_000));

                options.AddEventHandler<HandleConfigurationRequestContext>(handler => handler
                    .UseInlineHandler(context =>
                    {
                        // The endpoints are where the issuer is, whatever host this request names.
                        if (PublicAddress.Issuer(configuration) is { } address)
                        {
                            context.TokenEndpoint = OnAddress(context.TokenEndpoint);
                            context.JsonWebKeySetEndpoint = OnAddress(context.JsonWebKeySetEndpoint);
                            Uri? OnAddress(Uri? endpoint) => endpoint is null ? null : new Uri(address, endpoint.AbsolutePath);
                        }
                        context.Metadata["dpop_signing_alg_values_supported"] = new OpenIddictParameter(System.Text.Json.JsonSerializer.SerializeToElement(Dpop.Algorithms));
                        // The one way a client proves itself here; client secrets are refused.
                        context.TokenEndpointAuthenticationMethods.Clear();
                        context.TokenEndpointAuthenticationMethods.Add(ClientAuthenticationMethods.PrivateKeyJwt);
                        return default;
                    })
                    .SetOrder(OpenIddictServerHandlers.Discovery.AttachClientAuthenticationMethods.Descriptor.Order + 1));

                options.UseAspNetCore().EnableTokenEndpointPassthrough();
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseDataProtection();
                options.UseAspNetCore();
            });

        services.AddAuthorizationBuilder().AddPolicy(ApiPolicy, policy => policy
            .AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .RequireAssertion(context => context.User.HasScope(IssueScope)));

        return services;
    }

    public static void MapApiAccess(this WebApplication app)
    {
        // By the time a request gets here the client has proved itself: OpenIddict checked the assertion's
        // signature against the client's registered keys, and CheckClientAssertion the rest.
        app.MapPost(TokenPath, async (HttpContext http, IOpenIddictApplicationManager applications, ILoggerFactory loggers,
            IConfiguration configuration, DpopProofLog proofs, TimeProvider clock) =>
        {
            var request = http.GetOpenIddictServerRequest()
                ?? throw new InvalidOperationException("The token request could not be read.");
            if (!request.IsClientCredentialsGrantType() || string.IsNullOrEmpty(request.ClientId))
                return Refuse(Errors.UnsupportedGrantType, "Only the client credentials grant is supported.");

            var application = await applications.FindByClientIdAsync(request.ClientId);
            if (application is null)
                return Refuse(Errors.InvalidClient, "The client is not known.");

            var identity = new ClaimsIdentity(
                TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            identity.SetClaim(Claims.Subject, request.ClientId)
                .SetClaim(Claims.Name, await applications.GetDisplayNameAsync(application));
            identity.SetScopes(request.GetScopes().Intersect([IssueScope]));

            // With a DPoP proof the token is bound to the proof's key and works only with further proofs from it.
            var sent = http.Request.Headers[Dpop.Name];
            if (sent.Count > 1)
                return Refuse(Dpop.InvalidProof, "Send one DPoP proof.");
            if (sent.Count == 1)
            {
                var now = clock.GetUtcNow();
                var proof = await Dpop.ValidateAsync(sent[0], http.Request.Method, Dpop.RequestUrl(http.Request, configuration), now);
                if (!proof.IsValid)
                    return Refuse(Dpop.InvalidProof, proof.Error!);
                if (!await proofs.TryUseAsync(proof, now))
                    return Refuse(Dpop.InvalidProof, "The DPoP proof has been used before. Sign a new one for each request.");
                identity.SetClaim(Dpop.ThumbprintClaim, proof.Thumbprint);
                http.Items[BoundTokenItem] = true;
            }
            else if (Dpop.IsRequired(configuration))
            {
                return Refuse(Dpop.InvalidProof, "A DPoP proof is required: send one in the DPoP header.");
            }

            identity.SetDestinations(static _ => [Destinations.AccessToken]);

            loggers.CreateLogger(typeof(ApiAccess)).LogInformation(
                "API access: a token was given to client {ClientId}{Bound}", request.ClientId,
                sent.Count == 1 ? ", bound to its DPoP key" : "");
            return Results.SignIn(new ClaimsPrincipal(identity), properties: null,
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }).AllowAnonymous().DisableAntiforgery()
            .WithName("requestToken").WithTags("Token")
            .WithSummary("Get an access token")
            .WithDescription(
                "The OAuth 2.0 client credentials grant, with the app proving itself by a signed JWT " +
                "(private_key_jwt, RFC 7523) and binding the token to a key of its own by a DPoP proof (RFC 9449). " +
                "The token works for ten minutes. The address is also in `/.well-known/oauth-authorization-server`.")
            .Accepts<ApiTokenRequest>("application/x-www-form-urlencoded")
            .Produces<ApiTokenAnswer>()
            .Produces<ApiTokenRefusal>(StatusCodes.Status400BadRequest)
            .Produces<ApiTokenRefusal>(StatusCodes.Status401Unauthorized);

        var api = app.MapGroup("/api/v1")
            .RequireAuthorization(ApiPolicy)
            // A refused call answers with its status and headers, not with the site's "not found" page.
            .WithMetadata(new Microsoft.AspNetCore.Mvc.SkipStatusCodePagesAttribute())
            .AddEndpointFilter(async (context, next) =>
                await CheckDpopAsync(context.HttpContext) is { } refused ? refused : await next(context))
            .AddEndpointFilter(async (context, next) =>
            {
                // A token outlives a suspension by a few minutes; the client's standing is what counts.
                var clientId = context.HttpContext.User.GetClaim(Claims.Subject);
                var db = context.HttpContext.RequestServices.GetRequiredService<PortalDbContext>();
                var approved = clientId is not null && await db.ApiClients.AsNoTracking()
                    .AnyAsync(c => c.ClientId == clientId && c.Status == ApiClientStatus.Approved);
                return approved
                    ? await next(context)
                    : Results.Problem(statusCode: StatusCodes.Status403Forbidden, title: "The client is not approved.",
                        type: ApiCertificateEndpoints.ProblemTypePrefix + "client-not-approved",
                        extensions: new Dictionary<string, object?> { ["code"] = "client-not-approved" });
            });

        api.MapApiCertificates();
        app.MapApiOpenApi();
    }

    /// <summary>
    /// Lets the API read a token sent as <c>Authorization: DPoP &lt;token&gt;</c>, and remembers that it came that
    /// way. Also names DPoP in the challenge of a call refused before its token was looked at more closely (no token,
    /// or one that is expired or not the portal's). Goes before authentication.
    /// </summary>
    public static IApplicationBuilder UseApiAccessDpop(this IApplicationBuilder app) => app.Use(async (http, next) =>
    {
        if (!http.Request.Path.StartsWithSegments("/api/v1"))
        {
            await next(http);
            return;
        }

        http.Response.OnStarting(() =>
        {
            if (http.Response.StatusCode == StatusCodes.Status401Unauthorized)
                http.Response.Headers.WWWAuthenticate = DpopChallenges(http.Response.Headers.WWWAuthenticate,
                    Dpop.IsRequired(http.RequestServices.GetRequiredService<IConfiguration>()));
            return Task.CompletedTask;
        });

        if (http.Request.Headers.Authorization is [{ } authorization] &&
            authorization.StartsWith(Dpop.Name + " ", StringComparison.OrdinalIgnoreCase))
        {
            var token = authorization[(Dpop.Name.Length + 1)..].Trim();
            http.Items[DpopTokenItem] = token;
            http.Request.Headers.Authorization = "Bearer " + token;
        }
        await next(http);
    });

    /// <summary>
    /// The token handler challenges with Bearer, which is not how this API takes a token. Each such challenge
    /// becomes a DPoP one with the same error and the accepted algorithms (RFC 9449, section 7.1); the Bearer one
    /// stays beside it only where Bearer tokens are still taken.
    /// </summary>
    internal static Microsoft.Extensions.Primitives.StringValues DpopChallenges(
        Microsoft.Extensions.Primitives.StringValues challenges, bool dpopRequired)
    {
        const string bearer = "Bearer";
        var algs = $"algs=\"{string.Join(' ', Dpop.Algorithms)}\"";
        var named = new List<string>();
        foreach (var challenge in challenges)
        {
            if (challenge is null || !challenge.StartsWith(bearer, StringComparison.OrdinalIgnoreCase) ||
                (challenge.Length > bearer.Length && challenge[bearer.Length] != ' '))
            {
                if (challenge is not null)
                    named.Add(challenge);
                continue;
            }

            var said = challenge[bearer.Length..].Trim();
            named.Add(said.Length == 0 ? $"{Dpop.Name} {algs}" : $"{Dpop.Name} {said}, {algs}");
            if (!dpopRequired)
                named.Add(challenge);
        }
        return named.Count == 0 ? $"{Dpop.Name} {algs}" : named.ToArray();
    }

    private const string DpopTokenItem = "Sigyll.Portal.ApiAccess.DpopToken";
    private const string BoundTokenItem = "Sigyll.Portal.ApiAccess.BoundToken";

    /// <summary>
    /// What an API call must show for its token: a bound token comes under the DPoP scheme with a new proof from
    /// its key for this very request; an unbound one comes as Bearer, and only while DPoP is not required. Null
    /// when the call may go on.
    /// </summary>
    private static async Task<IResult?> CheckDpopAsync(HttpContext http)
    {
        var bound = http.User.GetClaim(Dpop.ThumbprintClaim);
        var token = http.Items[DpopTokenItem] as string;
        var configuration = http.RequestServices.GetRequiredService<IConfiguration>();

        if (string.IsNullOrEmpty(bound))
        {
            if (token is not null)
                return DpopRefused(http, Errors.InvalidToken, "The access token is not bound to a DPoP key.");
            return Dpop.IsRequired(configuration)
                ? DpopRefused(http, Errors.InvalidToken, "This API takes DPoP-bound access tokens only: ask for the token with a DPoP proof.")
                : null;
        }
        if (token is null)
            return DpopRefused(http, Errors.InvalidToken, "The access token is bound to a DPoP key: send it as \"Authorization: DPoP <token>\" with a proof in the DPoP header.");

        var sent = http.Request.Headers[Dpop.Name];
        if (sent.Count != 1)
            return DpopRefused(http, Dpop.InvalidProof, "Send one DPoP proof in the DPoP header.");
        var now = http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
        var proof = await Dpop.ValidateAsync(sent[0], http.Request.Method, Dpop.RequestUrl(http.Request, configuration), now, token);
        if (!proof.IsValid)
            return DpopRefused(http, Dpop.InvalidProof, proof.Error!);
        if (!string.Equals(proof.Thumbprint, bound, StringComparison.Ordinal))
            return DpopRefused(http, Dpop.InvalidProof, "The DPoP proof is signed with a different key than the one the access token is bound to.");
        if (!await http.RequestServices.GetRequiredService<DpopProofLog>().TryUseAsync(proof, now))
            return DpopRefused(http, Dpop.InvalidProof, "The DPoP proof has been used before. Sign a new one for each request.");
        return null;
    }

    private static IResult DpopRefused(HttpContext http, string error, string description)
    {
        http.Response.Headers.WWWAuthenticate =
            $"{Dpop.Name} error=\"{error}\", error_description=\"{description.Replace('"', '\'')}\", algs=\"{string.Join(' ', Dpop.Algorithms)}\"";
        return Results.Problem(statusCode: StatusCodes.Status401Unauthorized, title: description,
            type: ApiCertificateEndpoints.ProblemTypePrefix + error.Replace('_', '-'),
            extensions: new Dictionary<string, object?> { ["code"] = error.Replace('_', '-') });
    }

    private static IResult Refuse(string error, string description) => Results.Forbid(
        new Microsoft.AspNetCore.Authentication.AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        }),
        [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);

    /// <summary>
    /// What the portal asks of a client assertion beyond a good signature, issuer, subject and audience: it names
    /// an approved client, the key that signed it has not expired, it carries an identifier (<c>jti</c>) that has
    /// not been used before, and it expires soon.
    /// </summary>
    public sealed class CheckClientAssertion(DbContextOptions<PortalDbContext> options)
        : IOpenIddictServerHandler<ProcessAuthenticationContext>
    {
        public async ValueTask HandleAsync(ProcessAuthenticationContext context)
        {
            if (context.EndpointType != OpenIddictServerEndpointType.Token ||
                context.ClientAssertionPrincipal is not { } assertion)
            {
                return;
            }

            var clientId = assertion.GetClaim(Claims.Issuer);
            var identifier = assertion.GetClaim(Claims.JwtId) ?? assertion.GetClaim(Claims.Private.TokenId);
            var expires = assertion.GetExpirationDate();
            var now = DateTimeOffset.UtcNow;

            if (string.IsNullOrEmpty(clientId) || expires is null)
            {
                context.Reject(Errors.InvalidClient, "The client assertion is not valid.");
                return;
            }
            if (string.IsNullOrEmpty(identifier))
            {
                context.Reject(Errors.InvalidClient, "The client assertion must carry a unique identifier (jti).");
                return;
            }
            if (expires > now + MaxAssertionLifetime + ClockSkew)
            {
                context.Reject(Errors.InvalidClient,
                    $"The client assertion must expire within {MaxAssertionLifetime.TotalMinutes:0} minutes.");
                return;
            }

            // A context of its own: the record of a used assertion must be saved whatever happens to the request.
            await using var db = new PortalDbContext(options);
            var today = now.UtcDateTime;
            var client = await db.ApiClients.AsNoTracking()
                .Where(c => c.ClientId == clientId && c.Status == ApiClientStatus.Approved)
                .Select(c => new { Expired = c.Keys.Where(k => k.ExpiresAt <= today).ToList() })
                .FirstOrDefaultAsync();
            if (client is null)
            {
                context.Reject(Errors.InvalidClient, "The client is not approved.");
                return;
            }

            // The signature was already checked against all the client's keys. Only when one of them has expired
            // is it checked again, to learn whether that is the one that signed.
            foreach (var key in client.Expired)
            {
                if (await SignedWithAsync(context.ClientAssertion, key))
                {
                    context.Reject(Errors.InvalidClient,
                        $"The key that signed the client assertion ({key.KeyId}) expired on {key.ExpiresAt:yyyy-MM-dd}. "
                        + "Upload a new public key for the app on the portal's API Access page and sign with that one.");
                    return;
                }
            }

            await db.ApiClientAssertions.Where(a => a.ExpiresAt < now.UtcDateTime - ClockSkew).ExecuteDeleteAsync();
            db.ApiClientAssertions.Add(new ApiClientAssertion
            {
                ClientId = clientId,
                JtiHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(identifier))),
                ExpiresAt = expires.Value.UtcDateTime,
            });
            try
            {
                await db.SaveChangesAsync();
            }
            catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
            {
                context.Reject(Errors.InvalidClient, "The client assertion has been used before. Sign a new one for each request.");
            }
        }

        private static async Task<bool> SignedWithAsync(string? assertion, ApiClientKey key)
        {
            if (string.IsNullOrEmpty(assertion))
                return false;
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(assertion, new TokenValidationParameters
            {
                IssuerSigningKey = new JsonWebKey(key.KeyJson),
                RequireSignedTokens = true,
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false,
                RequireExpirationTime = false,
            });
            return result.IsValid;
        }
    }
}
