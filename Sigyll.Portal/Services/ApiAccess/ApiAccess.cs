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
        services.AddSingleton<ApiRequestCounter>();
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

                // An assertion must name this server as its audience. Behind a proxy the request's host may not be
                // the public one; set ApiAccess:Issuer to the portal's public address. Unset, it is the request's.
                if (configuration["ApiAccess:Issuer"] is { Length: > 0 } issuer)
                    options.SetIssuer(new Uri(issuer));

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
        app.MapPost(TokenPath, async (HttpContext http, IOpenIddictApplicationManager applications, ILoggerFactory loggers) =>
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
            identity.SetDestinations(static _ => [Destinations.AccessToken]);

            loggers.CreateLogger(typeof(ApiAccess)).LogInformation(
                "API access: a token was given to client {ClientId}", request.ClientId);
            return Results.SignIn(new ClaimsPrincipal(identity), properties: null,
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }).AllowAnonymous().DisableAntiforgery();

        var api = app.MapGroup("/api/v1")
            .RequireAuthorization(ApiPolicy)
            // A refused call answers with its status and headers, not with the site's "not found" page.
            .WithMetadata(new Microsoft.AspNetCore.Mvc.SkipStatusCodePagesAttribute())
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
    /// an approved client, it carries an identifier (<c>jti</c>) that has not been used before, and it expires soon.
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
            if (!await db.ApiClients.AsNoTracking()
                    .AnyAsync(c => c.ClientId == clientId && c.Status == ApiClientStatus.Approved))
            {
                context.Reject(Errors.InvalidClient, "The client is not approved.");
                return;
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
    }
}
