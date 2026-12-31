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
using Microsoft.AspNetCore.Antiforgery;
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
/// <remarks>
/// Any program on the operator's computer, and any app that claims the address scheme, can start a sign-in in the
/// status app's name: an app on a device has nothing to prove itself with. So the operator is asked each time
/// (<see cref="AllowPath"/>). The answer is not remembered: what the sign-in library would keep names the client and
/// not the receiver, and the next program to ask looks the same.
/// </remarks>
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

    /// <summary>The page that asks the operator whether an app may be signed in.</summary>
    public const string AllowPath = "/Account/AllowApp";

    /// <summary>The field that page answers in.</summary>
    public const string AnswerField = "answer";
    public const string Allow = "allow";
    public const string Deny = "deny";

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
                // Counted from the last use: each refresh gives a new one. The page that asks says so.
                options.SetRefreshTokenLifetime(TimeSpan.FromDays(14));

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
            HttpContext http, UserManager<SigyllUser> users, IAntiforgery antiforgery) =>
        {
            var request = http.GetOpenIddictServerRequest()
                ?? throw new InvalidOperationException("The sign-in request could not be read.");

            var mayAsk = !request.HasPromptValue(PromptValues.None);
            var session = await http.AuthenticateAsync(IdentityConstants.ApplicationScheme);
            if (session is not { Succeeded: true, Principal: not null })
            {
                if (!mayAsk)
                    return Refuse(Errors.LoginRequired, "Nobody is signed in.");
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
                return Refuse(Errors.AccessDenied, "This account may not view Sigyll.");
            }

            var answer = http.Request.HasFormContentType
                ? (await http.Request.ReadFormAsync(http.RequestAborted))[AnswerField].ToString()
                : "";
            if (answer.Length == 0)
            {
                if (!mayAsk)
                    return Refuse(Errors.ConsentRequired, "The operator has to allow the app.");
                return Results.Redirect(http.Request.PathBase + AllowPath + QueryString.Create(
                    request.GetParameters().Select(p => KeyValuePair.Create(p.Key, (string?)p.Value))));
            }
            // Only the page's own form carries this token: no other page can answer for the operator.
            if (!await antiforgery.IsRequestValidAsync(http))
                return Results.BadRequest("The answer did not come from Sigyll's own page. Start again from the app.");
            if (answer != Allow)
            {
                Log.Information("App sign-in: {Operator} did not allow {ClientId}", user.UserName, request.ClientId);
                return Refuse(Errors.AccessDenied, "The operator did not allow the app.");
            }

            // The token names the operator and what the app may do. It carries no role: what a token can
            // do is decided when it is used, from the account as it is then.
            var identity = new ClaimsIdentity(
                TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
            identity.SetClaim(Claims.Subject, await users.GetUserIdAsync(user))
                .SetClaim(Claims.Name, await users.GetUserNameAsync(user));
            identity.SetScopes(request.GetScopes().Intersect([StatusScope, Scopes.OfflineAccess]));
            identity.SetDestinations(static _ => [Destinations.AccessToken]);

            Log.Information("App sign-in: {ClientId} at {Receiver} was allowed by {Operator}", request.ClientId, request.RedirectUri, user.UserName);
            return Results.SignIn(new ClaimsPrincipal(identity), properties: null,
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }).AllowAnonymous().DisableAntiforgery();   // an app may post its request here; the answer is checked above
    }

    /// <summary>Sends the app away with a standard error, at the address it gave.</summary>
    private static IResult Refuse(string error, string why) => Results.Forbid(
        new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = why,
        }),
        [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);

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
                ConsentType = ConsentTypes.Explicit,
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
