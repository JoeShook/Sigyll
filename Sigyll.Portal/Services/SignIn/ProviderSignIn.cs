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
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Portal.Components.Account.Pages;
using Sigyll.Portal.Data;
using Sigyll.ServiceDefaults;

namespace Sigyll.Portal.Services.SignIn;

/// <summary>
/// The sign-in provider the portal can hand sign-in to: any OpenID Connect provider, set up under
/// <c>Auth:Provider</c>. Nothing here is specific to one product. With no issuer set there is no provider and the
/// portal signs people in itself, as before.
/// </summary>
public sealed class ProviderOptions
{
    public const string Section = "Auth:Provider";

    /// <summary>The provider's issuer address. Everything else about it is read from its discovery document.</summary>
    public string? Issuer { get; set; }

    public string? ClientId { get; set; }

    /// <summary>The portal's secret at the provider, for a provider that takes one.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// In place of a secret: the portal's private key (PEM), with which it signs a client assertion
    /// (<c>private_key_jwt</c>). <see cref="ClientKeyPath"/> names a file holding it instead.
    /// </summary>
    public string? ClientKey { get; set; }

    public string? ClientKeyPath { get; set; }

    /// <summary>The <c>kid</c> the provider knows the key by, when it wants one.</summary>
    public string? ClientKeyId { get; set; }

    /// <summary>
    /// What a client assertion names as its audience: <c>issuer</c> (the default) or <c>token_endpoint</c>.
    /// Providers differ.
    /// </summary>
    public string ClientAssertionAudience { get; set; } = "issuer";

    /// <summary>
    /// The portal is registered at the provider as a public client: it has no secret and no key, and the
    /// authorization code is protected by PKCE alone. Off unless set, and then neither a secret nor a key may be
    /// given. For a provider on a developer's machine; a deployed portal proves itself with a key.
    /// </summary>
    public bool PublicClient { get; set; }

    /// <summary>
    /// The path of the redirect address registered at the provider, when it is not
    /// <see cref="ProviderSignIn.CallbackPath"/>.
    /// </summary>
    public string? CallbackPath { get; set; }

    /// <summary>
    /// The path of the signed-out redirect address registered at the provider, when it is not
    /// <see cref="ProviderSignIn.SignedOutCallbackPath"/>.
    /// </summary>
    public string? SignedOutCallbackPath { get; set; }

    /// <summary>The name on the sign-in button.</summary>
    public string DisplayName { get; set; } = "Single sign-on";

    /// <summary>The scopes asked for; <c>openid email</c> when none are set.</summary>
    public List<string>? Scopes { get; set; }

    /// <summary>How the provider says a second factor was used. One match in either list is enough.</summary>
    public SecondFactorRule SecondFactor { get; set; } = new();

    /// <summary>When set, a sign-in older than this many seconds at the provider is not taken (<c>max_age</c>).</summary>
    public int? MaxAgeSeconds { get; set; }

    /// <summary>Whether someone the portal has not seen before gets an account on their first sign-in.</summary>
    public bool AllowNewAccounts { get; set; } = true;

    /// <summary>
    /// Opens the portal's own sign-in (password, passkey, authenticator app) beside the provider, for portal
    /// administrators only. Off unless set: with a provider, the provider is the only way in. For getting back in
    /// when the provider can't be reached, and for an administrator to connect the account they had before the
    /// provider did.
    /// </summary>
    public bool EmergencyAdminSignIn { get; set; }

    /// <summary>Whether everyone signs in through the provider and the portal keeps no credentials of its own in use.</summary>
    public bool IsOnlyWay => IsEnabled && !EmergencyAdminSignIn;

    /// <summary>
    /// Where administrators find the portal's own sign-in while the emergency sign-in is open. The login page
    /// does not link to it or mention it: with a provider, the login page offers the provider and nothing else.
    /// </summary>
    public const string EmergencyLoginPath = "/Account/EmergencyLogin";

    /// <summary>The address people sign in at. With a provider it leads straight there and shows nothing itself.</summary>
    public const string LoginPath = "/Account/Login";

    /// <summary>
    /// Where a sign-in through the provider that did not finish ends: a page that says why and offers another try.
    /// It has its own address because <see cref="LoginPath"/> would send the browser to the provider again, and a
    /// provider that keeps refusing would then send it round without end.
    /// </summary>
    public const string LoginStoppedPath = "/Account/LoginStopped";

    /// <summary>The <c>typ</c> of the token the portal signs to prove itself to the provider (RFC 7523 as revised).</summary>
    public const string ClientAssertionType = "client-authentication+jwt";

    public bool IsEnabled => !string.IsNullOrWhiteSpace(Issuer) && !string.IsNullOrWhiteSpace(ClientId);

    /// <summary>
    /// A provider whose sign-in or sign-out pages are not at its issuer's address: the other addresses the
    /// portal's sign-in and sign-out buttons may lead to. None unless set.
    /// </summary>
    public List<string>? OtherAddresses { get; set; }

    /// <summary>
    /// Where the portal's sign-in and sign-out buttons may take a browser: the provider, and nowhere when there
    /// is none. The portal's content security policy names these.
    /// </summary>
    public IEnumerable<string> FormTargets => _formTargets ??= IsEnabled ? [Issuer!, .. OtherAddresses ?? []] : [];

    // Kept once read: the options are not changed after they are put in force, and the same list back each
    // time lets the content security policy be put together once.
    private string[]? _formTargets;

    public bool UsesClientKey => !string.IsNullOrWhiteSpace(ClientKey) || !string.IsNullOrWhiteSpace(ClientKeyPath);

    public sealed class SecondFactorRule
    {
        /// <summary>
        /// Values of the <c>amr</c> claim that mean a second factor was used. RFC 8176's <c>mfa</c> when neither
        /// list is set.
        /// </summary>
        public List<string>? Amr { get; set; }

        /// <summary>Values of the <c>acr</c> claim that mean a second factor was used. None unless set.</summary>
        public List<string>? Acr { get; set; }

        public bool IsMet(IEnumerable<string> amr, string? acr)
        {
            var wantedAmr = Amr is null && Acr is null ? ["mfa"] : Amr ?? [];
            return amr.Any(value => wantedAmr.Contains(value, StringComparer.Ordinal))
                || (!string.IsNullOrEmpty(acr) && (Acr ?? []).Contains(acr, StringComparer.Ordinal));
        }
    }
}

/// <summary>What the provider said about one sign-in.</summary>
/// <param name="Issuer">The provider (<c>iss</c>). With <paramref name="Subject"/> it is who the person is.</param>
/// <param name="Subject">The person at that provider (<c>sub</c>).</param>
/// <param name="Email">Their email, when the provider gave one.</param>
/// <param name="EmailVerified">Whether the provider vouches for that email.</param>
/// <param name="SecondFactor">Whether the provider reported a second factor, by the portal's rule.</param>
/// <param name="IdToken">The ID token, kept to tell the provider who is signing out.</param>
public sealed record ProviderIdentity(
    string Issuer, string Subject, string? Email, bool EmailVerified, bool SecondFactor, string? IdToken)
{
    /// <summary>The key the account is linked under. A subject too long for the column is stored as its hash.</summary>
    public string ProviderKey => Subject.Length <= 128
        ? Subject
        : "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Subject)));

    public UserLoginInfo ToLogin(string displayName) => new(Issuer, ProviderKey, displayName);
}

public static class ProviderSignIn
{
    /// <summary>The authentication scheme, and so the value the sign-in button posts.</summary>
    public const string Scheme = "provider";

    /// <summary>Marks a session the provider reported a second factor for; its value is the issuer.</summary>
    public const string SecondFactorClaim = "sigyll:provider_mfa";

    /// <summary>Marks a session that came through the provider; its value is the issuer.</summary>
    public const string SessionClaim = "sigyll:provider";

    public const string CallbackPath = "/signin-provider";
    public const string SignedOutCallbackPath = "/signout-callback-provider";

    private const string IdTokenHintItem = "sigyll.id_token_hint";

    private static string PathOr(string? configured, string standard, string setting)
    {
        if (string.IsNullOrWhiteSpace(configured))
            return standard;
        if (!configured.StartsWith('/') || configured.StartsWith("//", StringComparison.Ordinal) || configured.Contains('?') || configured.Contains('#'))
            throw new InvalidOperationException($"{ProviderOptions.Section}:{setting} must be a path on this portal, such as {standard}.");
        return configured;
    }

    /// <summary>
    /// Offers sign-in through a provider: the one the deployment's settings name (<c>Auth:Provider</c>), or the
    /// one a portal admin saved. <see cref="ProviderSettings"/> says which is in force, offers or withdraws the
    /// sign-in button as that changes, and is what <see cref="IOptions{ProviderOptions}"/> resolves to.
    /// </summary>
    public static IServiceCollection AddProviderSignIn(this IServiceCollection services)
    {
        services.TryAddSingleton<ISignInKeyProtector, DataProtectionSignInKeyProtector>();
        services.AddSingleton<ProviderSettings>();
        services.AddSingleton<IOptions<ProviderOptions>>(provider => provider.GetRequiredService<ProviderSettings>());
        services.AddHostedService(provider => provider.GetRequiredService<ProviderSettings>());
        services.AddScoped<SignInProviderService>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<OpenIdConnectOptions>, OpenIdConnectPostConfigureOptions>());
        services.TryAddTransient<OpenIdConnectHandler>();
        services.AddOptions<OpenIdConnectOptions>(Scheme).Configure<IOptions<ProviderOptions>, IConfiguration>((options, configured, configuration) =>
        {
            // Everything the portal asks a provider for goes over this: its discovery document and keys, the code it
            // redeems, and an admin's check of an address, which is why it is set with no provider in force too.
            options.BackchannelHttpHandler = OutboundFetch.CreateHandler(configuration);

            var provider = configured.Value;
            if (!provider.IsEnabled)
                return;
            if (provider.Issuer!.Length > 128)
                throw new InvalidOperationException($"{ProviderOptions.Section}:Issuer is longer than 128 characters.");
            var hasSecret = !string.IsNullOrEmpty(provider.ClientSecret);
            if (provider.PublicClient ? provider.UsesClientKey || hasSecret : provider.UsesClientKey == hasSecret)
                throw new InvalidOperationException(
                    $"{ProviderOptions.Section} needs exactly one of ClientSecret, or ClientKey / ClientKeyPath for private_key_jwt; " +
                    "or PublicClient with neither.");
            var clientKey = provider.UsesClientKey ? ReadClientKey(provider) : null;

            options.Authority = provider.Issuer;
            options.ClientId = provider.ClientId;
            options.ClientSecret = hasSecret ? provider.ClientSecret : null;
            options.SignInScheme = IdentityConstants.ExternalScheme;
            options.ResponseType = OpenIdConnectResponseType.Code;
            options.ResponseMode = OpenIdConnectResponseMode.Query;
            options.UsePkce = true;
            options.CallbackPath = PathOr(provider.CallbackPath, CallbackPath, nameof(provider.CallbackPath));
            options.SignedOutCallbackPath = PathOr(provider.SignedOutCallbackPath, SignedOutCallbackPath, nameof(provider.SignedOutCallbackPath));
            // Claims keep the names the provider gave them: sub, email, amr, acr.
            options.MapInboundClaims = false;
            options.GetClaimsFromUserInfoEndpoint = false;
            options.SaveTokens = true;
            options.Scope.Clear();
            foreach (var scope in provider.Scopes is { Count: > 0 } scopes ? scopes : ["openid", "email"])
                options.Scope.Add(scope);
            if (provider.MaxAgeSeconds is { } seconds)
                options.MaxAge = TimeSpan.FromSeconds(seconds);

            options.Events.OnAuthorizationCodeReceived = async context =>
            {
                if (clientKey is null || context.TokenEndpointRequest is not { } request)
                    return;
                // private_key_jwt (RFC 7523): the portal proves itself with a short-lived JWT it signs.
                var audience = provider.Issuer!;
                if (string.Equals(provider.ClientAssertionAudience, "token_endpoint", StringComparison.OrdinalIgnoreCase))
                    audience = (await context.Options.ConfigurationManager!.GetConfigurationAsync(context.HttpContext.RequestAborted)).TokenEndpoint;
                var now = DateTime.UtcNow;
                request.ClientSecret = null;
                request.ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
                request.ClientAssertion = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
                {
                    // Says what the token is for, so it can't be mistaken for another kind signed with the same key.
                    // Some providers take nothing else (OpenIddict 7); the others don't look.
                    TokenType = ProviderOptions.ClientAssertionType,
                    Issuer = provider.ClientId,
                    Audience = audience,
                    Claims = new Dictionary<string, object> { ["sub"] = provider.ClientId!, ["jti"] = Guid.NewGuid().ToString("N") },
                    IssuedAt = now,
                    NotBefore = now,
                    Expires = now.AddMinutes(2),
                    SigningCredentials = clientKey,
                });
            };
            // A sign-in the provider did not finish (it refused the portal, or the person turned back) ends on a
            // page that says so, not on the error page. The reason is the provider's own words: logged, not shown.
            options.Events.OnRemoteFailure = context =>
            {
                context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ProviderSignIn))
                    .LogError(context.Failure, "The sign-in through {Provider} was not finished", provider.Issuer);
                context.Response.Cookies.Append(Sigyll.Portal.Components.Account.IdentityRedirectManager.StatusCookieName,
                    $"Error: {provider.DisplayName} did not finish the sign-in. The portal's log has the reason.",
                    new CookieOptions { SameSite = SameSiteMode.Strict, HttpOnly = true, IsEssential = true, Secure = true, MaxAge = TimeSpan.FromSeconds(5) });
                context.Response.Redirect(context.HttpContext.User.Identity?.IsAuthenticated == true ? "/Account/Manage/ExternalLogins" : ProviderOptions.LoginStoppedPath);
                context.HandleResponse();
                return Task.CompletedTask;
            };
            options.Events.OnRedirectToIdentityProviderForSignOut = context =>
            {
                if (context.Properties.Items.TryGetValue(IdTokenHintItem, out var hint) && !string.IsNullOrEmpty(hint))
                    context.ProtocolMessage.IdTokenHint = hint;
                context.ProtocolMessage.ClientId = provider.ClientId;
                return Task.CompletedTask;
            };
        });
        return services;
    }

    /// <summary>
    /// What to tell a portal admin when the portal would not connect to an address because of where it is: which host,
    /// and the setting that lists it. Null when <paramref name="failure"/> is something else.
    /// </summary>
    /// <param name="address">The provider's address the portal started from; it may have led on to the refused one.</param>
    public static string? RefusedAddress(Exception failure, string address)
    {
        for (Exception? cause = failure; cause is not null; cause = cause.InnerException)
        {
            if (cause is not OutboundFetchBlockedException blocked)
                continue;
            var ledOn = Uri.TryCreate(address, UriKind.Absolute, out var start)
                && !string.Equals(start.IdnHost.Trim('[', ']'), blocked.Host, StringComparison.OrdinalIgnoreCase);
            var refused = (ledOn ? $"The provider at {address} leads on to {blocked.Host}, and the portal" : "The portal")
                + $" did not connect to {blocked.Host} because that is not a public address.";
            return refused + (blocked.CanBeAllowed
                ? $" If it is the one you mean, whoever runs this deployment adds {blocked.Host} to the setting "
                  + $"{OutboundFetch.SectionName}:{nameof(OutboundFetchOptions.AllowedHosts)} and restarts the portal."
                : " Addresses of its kind are always refused; no setting allows them.");
        }
        return null;
    }

    // The portal's own ways of signing in and of holding credentials. Confirming an email, the profile, the email
    // and the personal data pages stay: none of them signs anyone in.
    private static readonly string[] OwnSignInPaths =
    [
        "/Account/Register", "/Account/ForgotPassword", "/Account/ForgotPasswordConfirmation",
        "/Account/ResetPassword", "/Account/ResetPasswordConfirmation", "/Account/InvalidPasswordReset",
        "/Account/ResendEmailConfirmation", "/Account/LoginWith2fa", "/Account/LoginWithEmailCode",
        "/Account/LoginWithRecoveryCode", "/Account/PasskeyCreationOptions", "/Account/PasskeyRequestOptions",
        "/Account/Manage/ChangePassword", "/Account/Manage/SetPassword", "/Account/Manage/EnableAuthenticator",
        "/Account/Manage/ResetAuthenticator", "/Account/Manage/GenerateRecoveryCodes", "/Account/Manage/Disable2fa",
        "/Account/Manage/CodesByEmail", "/Account/Manage/EmailCodes", "/Account/Manage/Passkeys",
        "/Account/Manage/RenamePasskey", "/Account/Manage/ExternalLogins", "/Account/Manage/LinkExternalLogin",
    ];

    /// <summary>
    /// When the provider is the only way in (<see cref="ProviderOptions.IsOnlyWay"/>), closes the portal's own
    /// sign-in: its pages lead back to the login page or the profile, and nothing posted to them is taken. With
    /// the emergency sign-in on they are open again, except registering; who may then use them to sign in is
    /// decided at sign-in (<c>PortalSignInManager</c>). With a provider the login address shows no page of its own:
    /// it sends whoever is not signed in straight to the provider (<see cref="ProviderOptions.LoginPath"/>). The
    /// emergency sign-in has its own address (<see cref="ProviderOptions.EmergencyLoginPath"/>), which is there
    /// only while the emergency sign-in is open.
    /// </summary>
    public static WebApplication UseProviderOnlySignIn(this WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path;
            var provider = context.RequestServices.GetRequiredService<IOptions<ProviderOptions>>().Value;
            if (!path.StartsWithSegments("/Account"))
            {
                await next();
                return;
            }

            var reading = HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method);
            if (path.Equals(ProviderOptions.EmergencyLoginPath, StringComparison.OrdinalIgnoreCase)
                && !(provider.IsEnabled && provider.EmergencyAdminSignIn))
            {
                // No emergency sign-in to offer: without a provider the login page is the portal's own sign-in already.
                if (reading)
                    context.Response.Redirect(ProviderOptions.LoginPath);
                else
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            if (!provider.IsEnabled)
            {
                // No provider, so no sign-in of its to have stopped: the login page is the portal's own.
                if (path.Equals(ProviderOptions.LoginStoppedPath, StringComparison.OrdinalIgnoreCase))
                    context.Response.Redirect(ProviderOptions.LoginPath);
                else
                    await next();
                return;
            }

            // Nobody registers here once there is a provider, the emergency sign-in included: it is for accounts
            // that are administrators already.
            if (provider.IsOnlyWay ? OwnSignInPaths.Any(own => path.StartsWithSegments(own)) : path.StartsWithSegments("/Account/Register"))
            {
                if (reading)
                    context.Response.Redirect(context.User.Identity?.IsAuthenticated == true ? "/Account/Manage" : ProviderOptions.LoginPath);
                else
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            if (path.Equals(ProviderOptions.LoginPath, StringComparison.OrdinalIgnoreCase)
                || path.Equals(ProviderOptions.LoginStoppedPath, StringComparison.OrdinalIgnoreCase))
            {
                // Neither address takes a password or passkey.
                if (!reading)
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return;
                }
                // The provider is the one way in, so signing in starts there with no page in between. Someone
                // signed in already is here because a page refused them: they get the page, which lets them sign
                // in as someone else, where the provider would only send the same person back.
                if (HttpMethods.IsGet(context.Request.Method)
                    && path.Equals(ProviderOptions.LoginPath, StringComparison.OrdinalIgnoreCase)
                    && context.User.Identity?.IsAuthenticated != true)
                {
                    // A page's script following a link here can't go on to the provider: the browser holds a
                    // script's requests to this site. It is told to load the address whole instead, the way
                    // Blazor has a page's script leave for another address.
                    if (context.Request.Headers.Accept.Any(a => a?.Contains("blazor-enhanced-nav=on", StringComparison.OrdinalIgnoreCase) == true))
                    {
                        context.Response.Headers["blazor-enhanced-nav-redirect-location"] =
                            UriHelper.BuildRelative(context.Request.PathBase, context.Request.Path, context.Request.QueryString);
                        return;
                    }
                    // Nothing left over from an earlier try.
                    await context.SignOutAsync(IdentityConstants.ExternalScheme);
                    await context.ChallengeAsync(Scheme, Begin(context, Scheme, context.Request.Query["ReturnUrl"]));
                    return;
                }
            }
            await next();
        });
        return app;
    }

    /// <summary>
    /// What a sign-in through <paramref name="scheme"/> starts with: the browser comes back to the page that
    /// finishes the sign-in, and goes on from there to <paramref name="returnUrl"/>.
    /// </summary>
    internal static AuthenticationProperties Begin(HttpContext context, string scheme, string? returnUrl)
    {
        var back = UriHelper.BuildRelative(
            context.Request.PathBase,
            "/Account/ExternalLogin",
            QueryString.Create(new KeyValuePair<string, string?>[] { new("ReturnUrl", returnUrl), new("Action", ExternalLogin.LoginCallbackAction) }));
        return context.RequestServices.GetRequiredService<SignInManager<PortalUser>>()
            .ConfigureExternalAuthenticationProperties(scheme, back);
    }

    /// <summary>
    /// Reads what the provider said from the sign-in it just completed, or says why it can't be used.
    /// </summary>
    public static (ProviderIdentity? Identity, string? Refusal) Read(ExternalLoginInfo info, ProviderOptions provider, DateTimeOffset now)
    {
        // The ID token itself, which the sign-in handler has already checked (signature, issuer, audience, nonce,
        // lifetime): its claims are exactly what the provider said, under the names it used.
        var idToken = info.AuthenticationTokens?.FirstOrDefault(t => t.Name == "id_token")?.Value;
        if (string.IsNullOrEmpty(idToken))
            return (null, "The sign-in provider did not say who signed in.");
        var token = new JsonWebToken(idToken);
        var issuer = token.Issuer;
        var subject = token.Subject;
        if (string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(subject))
            return (null, "The sign-in provider did not say who signed in.");
        if (!string.Equals(issuer, provider.Issuer, StringComparison.Ordinal))
            return (null, "The sign-in came from a different provider than the one this portal uses.");

        if (provider.MaxAgeSeconds is { } maxAge)
        {
            // The provider was asked for a recent sign-in (max_age); it says when the person signed in (auth_time).
            if (!token.TryGetPayloadValue<long>("auth_time", out var authTime) ||
                now - DateTimeOffset.FromUnixTimeSeconds(authTime) > TimeSpan.FromSeconds(maxAge) + TimeSpan.FromMinutes(1))
            {
                return (null, "The sign-in at the provider is too old. Sign in again.");
            }
        }

        var amr = token.Claims.Where(c => c.Type == "amr").Select(c => c.Value);
        var acr = token.Claims.FirstOrDefault(c => c.Type == "acr")?.Value;
        var email = token.Claims.FirstOrDefault(c => c.Type == "email")?.Value;
        var emailVerified = string.Equals(token.Claims.FirstOrDefault(c => c.Type == "email_verified")?.Value, "true", StringComparison.OrdinalIgnoreCase);
        return (new ProviderIdentity(issuer, subject, string.IsNullOrWhiteSpace(email) ? null : email.Trim(), emailVerified,
            provider.SecondFactor.IsMet(amr, acr), idToken), null);
    }

    /// <summary>
    /// After the portal's own sign-out: where to send a browser whose session came through the provider, so the
    /// provider ends its session too (RP-initiated logout). Null when the session was the portal's own, or the
    /// provider publishes no end-session address.
    /// </summary>
    public static async Task<AuthenticationProperties?> SignOutAtProviderAsync(HttpContext http, ClaimsPrincipal user, string returnUrl)
    {
        if (!user.HasClaim(c => c.Type == SessionClaim))
            return null;
        var options = http.RequestServices.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>();
        var schemes = http.RequestServices.GetRequiredService<IAuthenticationSchemeProvider>();
        if (await schemes.GetSchemeAsync(Scheme) is null)
            return null;
        try
        {
            var configuration = await options.Get(Scheme).ConfigurationManager!.GetConfigurationAsync(http.RequestAborted);
            if (string.IsNullOrEmpty(configuration.EndSessionEndpoint))
                return null;
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or TaskCanceledException)
        {
            // The provider can't be reached: the portal's own session is over all the same.
            return null;
        }

        var properties = new AuthenticationProperties { RedirectUri = returnUrl };
        if (await http.GetTokenAsync(IdentityConstants.ApplicationScheme, "id_token") is { Length: > 0 } idToken)
            properties.Items[IdTokenHintItem] = idToken;
        return properties;
    }

    private static SigningCredentials ReadClientKey(ProviderOptions provider)
    {
        var pem = !string.IsNullOrWhiteSpace(provider.ClientKey) ? provider.ClientKey! : File.ReadAllText(provider.ClientKeyPath!);
        SecurityKey key;
        string algorithm;
        if (IsEc(pem))
        {
            var ec = ECDsa.Create();
            ec.ImportFromPem(pem);
            key = new ECDsaSecurityKey(ec);
            algorithm = ec.KeySize switch { 384 => SecurityAlgorithms.EcdsaSha384, 521 => SecurityAlgorithms.EcdsaSha512, _ => SecurityAlgorithms.EcdsaSha256 };
        }
        else
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            key = new RsaSecurityKey(rsa);
            algorithm = SecurityAlgorithms.RsaSha256;
        }
        key.KeyId = string.IsNullOrWhiteSpace(provider.ClientKeyId) ? null : provider.ClientKeyId;
        return new SigningCredentials(key, algorithm);
    }

    private static bool IsEc(string pem)
    {
        try
        {
            using var probe = ECDsa.Create();
            probe.ImportFromPem(pem);
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }
}
