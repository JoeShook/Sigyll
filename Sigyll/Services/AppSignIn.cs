#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using Serilog;
using Sigyll.Common.Security;
using Sigyll.Data;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sigyll.Services;

/// <summary>
/// Sign-in for Sigyll's own apps (OAuth 2.0 authorization code with PKCE). The app opens the system
/// browser, the operator signs in as they always do, and the app is given a short-lived access token
/// and a refresh token. A token lets the app read status and nothing else, whatever the operator's role.
/// </summary>
public static class AppSignIn
{
    /// <summary>The one permission an app can ask for: read the status report.</summary>
    public const string StatusScope = "status.read";

    /// <summary>The status app. It is installed on a device, so it has no secret and must use PKCE.</summary>
    public const string StatusAppClientId = "sigyll-status-app";

    /// <summary>Where the status app may be sent back to: its own scheme on a phone, loopback on a desktop.</summary>
    public static readonly string[] StatusAppRedirectUris = ["sigyll-status://callback", "http://127.0.0.1/callback"];

    /// <summary>The policy for an endpoint that takes an operator's browser session or an app's token.</summary>
    public const string SessionOrTokenPolicy = "Sigyll.SessionOrAppToken";

    public const string AuthorizePath = "/connect/authorize";
    public const string TokenPath = "/connect/token";

    public static IServiceCollection AddAppSignIn(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOpenIddict()
            .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<SigyllAuthDbContext>())
            .AddServer(options =>
            {
                options.SetAuthorizationEndpointUris(AuthorizePath.TrimStart('/'))
                    .SetTokenEndpointUris(TokenPath.TrimStart('/'));

                options.AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .RequireProofKeyForCodeExchange();

                options.RegisterScopes(StatusScope);
                options.SetAccessTokenLifetime(TimeSpan.FromMinutes(15));

                // When the sign-in page and the token endpoint are reached by different host names, tokens
                // must name one issuer; set AppSignIn:Issuer to it. Unset, the issuer is the request's host.
                if (configuration["AppSignIn:Issuer"] is { Length: > 0 } issuer)
                    options.SetIssuer(new Uri(issuer));

                // Codes and tokens are protected with the Data Protection keys, which are kept in the
                // database and so outlive a restart. OpenIddict still wants a signing and an encryption key
                // registered; they would only sign an identity token, which this server never gives out, so
                // keys made at start-up are enough and nothing is lost when they change.
                options.UseDataProtection();
                options.AddEphemeralSigningKey().AddEphemeralEncryptionKey();

                options.UseAspNetCore().EnableAuthorizationEndpointPassthrough();
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseDataProtection();
                options.UseAspNetCore();
                // Each call checks the token's row, so a revoked sign-in stops working at once.
                options.EnableTokenEntryValidation();
                options.EnableAuthorizationEntryValidation();
            });

        services.AddAuthorizationBuilder().AddPolicy(SessionOrTokenPolicy, policy => policy
            .AddAuthenticationSchemes(IdentityConstants.ApplicationScheme,
                OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser());

        services.AddHostedService<StatusAppRegistration>();
        return services;
    }

    public static void MapAppSignIn(this WebApplication app)
    {
        // The app's browser lands here. The operator's own sign-in decides who they are; an operator who is
        // not signed in is sent to the sign-in page and comes back.
        app.MapMethods(AuthorizePath, [HttpMethods.Get, HttpMethods.Post], async (
            HttpContext http, UserManager<SigyllUser> users) =>
        {
            var request = http.GetOpenIddictServerRequest()
                ?? throw new InvalidOperationException("The sign-in request could not be read.");

            var session = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
            if (session is not { Succeeded: true, Principal: not null })
            {
                return Results.Challenge(
                    new AuthenticationProperties
                    {
                        RedirectUri = http.Request.PathBase + http.Request.Path + http.Request.QueryString,
                    },
                    [IdentityConstants.ApplicationScheme]);
            }

            var user = await users.GetUserAsync(session.Principal);
            if (user == null || !OperatorIdentity.FromPrincipal(session.Principal).Has(Permission.View))
            {
                return Results.Forbid(
                    new AuthenticationProperties(new Dictionary<string, string?>
                    {
                        [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
                        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
                            "This account may not view Sigyll.",
                    }),
                    [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
            }

            // The token names the operator and what the app may do. It carries no role: what a token can
            // do is decided when it is used, from the account as it is then.
            var identity = new ClaimsIdentity(
                TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            identity.SetClaim(Claims.Subject, await users.GetUserIdAsync(user))
                .SetClaim(Claims.Name, await users.GetUserNameAsync(user));
            identity.SetScopes(request.GetScopes().Intersect([StatusScope, Scopes.OfflineAccess]));
            identity.SetDestinations(static _ => [Destinations.AccessToken]);

            Log.Information("App sign-in: {ClientId} was signed in by {Operator}", request.ClientId, user.UserName);
            return Results.SignIn(new ClaimsPrincipal(identity), properties: null,
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }).AllowAnonymous().DisableAntiforgery();
    }

    /// <summary>
    /// Decides who a request to a session-or-token endpoint acts as. An app's token acts as its operator
    /// with the View permission only, and only while that operator's account can still sign in and still
    /// has View. A browser session acts as the signed-in operator, as everywhere else. Returns a refusal,
    /// or null when the request may go on.
    /// </summary>
    public static async Task<IResult?> EnterAsync(
        HttpContext http, OperatorContext operatorContext,
        UserManager<SigyllUser> users, SignInManager<SigyllUser> signIn)
    {
        var token = await http.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (token is not { Succeeded: true, Principal: not null })
        {
            var session = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
            return session.Succeeded && OperatorIdentity.FromPrincipal(session.Principal).Has(Permission.View)
                ? null
                : Results.Forbid();
        }

        if (!token.Principal.HasScope(StatusScope))
            return Results.Forbid(authenticationSchemes: [OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme]);

        var subject = token.Principal.GetClaim(Claims.Subject);
        var user = subject == null ? null : await users.FindByIdAsync(subject);
        if (user == null || !await signIn.CanSignInAsync(user) || await users.IsLockedOutAsync(user))
            return Results.Unauthorized();

        var account = OperatorIdentity.FromPrincipal(await signIn.CreateUserPrincipalAsync(user));
        if (!account.Has(Permission.View))
            return Results.Forbid(authenticationSchemes: [OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme]);

        operatorContext.RunAs(new OperatorIdentity($"{account.Name} (status app)", new HashSet<Permission> { Permission.View }));
        return null;
    }

    /// <summary>Makes sure the status app is registered, with the redirect addresses and permissions above.</summary>
    private sealed class StatusAppRegistration(IServiceProvider services) : IHostedService
    {
        public async Task StartAsync(CancellationToken cancellationToken)
        {
            await using var scope = services.CreateAsyncScope();
            var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = StatusAppClientId,
                ClientType = ClientTypes.Public,
                ApplicationType = ApplicationTypes.Native,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "Sigyll Status",
                Permissions =
                {
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken,
                    Permissions.ResponseTypes.Code,
                    Permissions.Prefixes.Scope + StatusScope,
                },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            };
            foreach (var uri in StatusAppRedirectUris)
                descriptor.RedirectUris.Add(new Uri(uri));

            try
            {
                var existing = await manager.FindByClientIdAsync(StatusAppClientId, cancellationToken);
                if (existing == null)
                    await manager.CreateAsync(descriptor, cancellationToken);
                else
                    await manager.UpdateAsync(existing, descriptor, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // A database without the sign-in tables yet: the rest of Sigyll still starts.
                Log.Error(ex, "App sign-in is not available: the status app could not be registered");
            }
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
