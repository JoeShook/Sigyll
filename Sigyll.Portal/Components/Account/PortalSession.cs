#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.ServiceDefaults;

namespace Sigyll.Portal.Components.Account;

/// <summary>How long someone stays signed in to the portal. Configuration section <c>Auth:Session</c>.</summary>
public sealed class PortalSessionOptions
{
    public const string SectionName = "Auth:Session";

    /// <summary>Signed out after this long without activity.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>Signed out this long after signing in, however active.</summary>
    public TimeSpan MaxSessionLength { get; set; } = TimeSpan.FromHours(8);

    /// <summary>
    /// How often a session is checked against its account. A changed role or password and a removed account end the
    /// account's sessions within this long. The sign-in cookie is renewed by the same check, so it has to be well
    /// under the idle timeout.
    /// </summary>
    public TimeSpan AccountCheckInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>What is wrong with these settings, or null. A bare number is read as days, which this catches.</summary>
    public string? Problem() =>
        IdleTimeout <= TimeSpan.Zero || MaxSessionLength <= TimeSpan.Zero
            ? $"{SectionName}: IdleTimeout and MaxSessionLength must be longer than zero."
        : IdleTimeout > MaxSessionLength
            ? $"{SectionName}: IdleTimeout ({IdleTimeout}) is longer than MaxSessionLength ({MaxSessionLength}). Write times as hh:mm:ss."
        : AccountCheckInterval < TimeSpan.Zero || AccountCheckInterval > IdleTimeout / 2
            ? $"{SectionName}: AccountCheckInterval ({AccountCheckInterval}) must be at most half of IdleTimeout ({IdleTimeout})."
        : null;
}

/// <summary>Why a session ended without the person signing out.</summary>
public enum SessionEnd
{
    /// <summary>No activity for the idle timeout.</summary>
    Idle,

    /// <summary>It reached the longest a session may be.</summary>
    Limit,

    /// <summary>It does not say when it began, so it can't be held to a limit: it was made before there was one.</summary>
    NoStart,
}

/// <summary>
/// The portal's session limits, for everyone who signs in to it. API clients and ACME clients have no session and are
/// not touched. The same rules as the CA's (<c>OperatorSession</c>):
/// <list type="bullet">
/// <item>Every sign-in, whichever way it was made, ends in the cookie being issued; its start is stamped there and
/// stays with it through renewals and refreshed sign-ins.</item>
/// <item>The cookie is renewed when it is checked against its account, so its issue time is when the person was last
/// active, give or take <see cref="PortalSessionOptions.AccountCheckInterval"/>. An open page makes no requests of its
/// own: portal.js calls <see cref="KeepAlivePath"/> while the person is active and leaves through
/// <see cref="ExpiredPath"/> when they are not.</item>
/// <item>An open page's circuit is held to the same limits by
/// <see cref="IdentityRevalidatingAuthenticationStateProvider"/> and <see cref="SessionCircuitHandler"/>.</item>
/// </list>
/// The limits are checked here and not left to the cookie's own expiry, because an expired cookie no longer says whose
/// it was: the end could be neither recorded nor explained.
/// </summary>
public static class PortalSession
{
    public const string StartClaimType = "sigyll:session_start";
    public const string IdClaimType = "sigyll:session_id";
    public const string KeepAlivePath = "/Account/KeepAlive";
    public const string ExpiredPath = "/Account/SessionExpired";

    private const string StartItem = ".sigyll.session_start";
    private const string IdItem = ".sigyll.session_id";
    private static readonly object EndKey = new();
    private static readonly object LastActiveKey = new();

    public static IServiceCollection AddPortalSession(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<PortalSessionOptions>()
            .Bind(configuration.GetSection(PortalSessionOptions.SectionName))
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<PortalSessionOptions>, ValidateSession>();
        services.AddSingleton<SessionActivity>();
        services.AddScoped<CircuitSession>();
        services.AddScoped<CircuitHandler, SessionCircuitHandler>();

        services.AddOptions<CookieAuthenticationOptions>(IdentityConstants.ApplicationScheme)
            .Configure<IOptions<PortalSessionOptions>, TimeProvider>((cookie, session, clock) => Configure(cookie, session.Value, clock));
        return services;
    }

    private sealed class ValidateSession : IValidateOptions<PortalSessionOptions>
    {
        public ValidateOptionsResult Validate(string? name, PortalSessionOptions options) =>
            options.Problem() is { } problem ? ValidateOptionsResult.Fail(problem) : ValidateOptionsResult.Success;
    }

    private static void Configure(CookieAuthenticationOptions cookie, PortalSessionOptions options, TimeProvider clock)
    {
        // Longer than any session on purpose: someone who comes back days later is still told what happened.
        cookie.ExpireTimeSpan = options.MaxSessionLength + TimeSpan.FromDays(7);
        cookie.SlidingExpiration = false;

        cookie.Events.OnSigningIn = context =>
        {
            var now = clock.GetUtcNow();
            // A refreshed sign-in brings its session's properties along and keeps its start; a new one has none yet.
            var items = context.Properties.Items;
            if (!items.TryGetValue(StartItem, out var start) || start is null)
                items[StartItem] = start = now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
            if (!items.TryGetValue(IdItem, out var id) || id is null)
                items[IdItem] = id = Guid.NewGuid().ToString("N");
            if (context.Principal?.Identity is ClaimsIdentity identity)
            {
                Set(identity, StartClaimType, start);
                Set(identity, IdClaimType, id);
            }
            context.Properties.IssuedUtc = now;
            context.Properties.IsPersistent = false;   // gone with the browser
            return Task.CompletedTask;
        };

        var checkAccount = cookie.Events.OnValidatePrincipal;
        cookie.Events.OnValidatePrincipal = async context =>
        {
            var http = context.HttpContext;
            var lastActive = context.Properties.IssuedUtc ?? DateTimeOffset.MinValue;
            if (EndOf(context.Principal, lastActive, clock.GetUtcNow(), options) is { } end)
            {
                var principal = context.Principal;   // RejectPrincipal clears it
                context.RejectPrincipal();
                await http.SignOutAsync(IdentityConstants.ApplicationScheme);
                http.Items[EndKey] = end;
                await RecordEndAsync(http, principal, end, options);
                return;
            }

            http.Items[LastActiveKey] = lastActive;
            await checkAccount(context);
            if (context.Principal is null)
                return;
            if (IsActivity(http.Request.Path))
                http.RequestServices.GetRequiredService<SessionActivity>().Touch(context.Principal);
            else
                context.ShouldRenew = false;
        };

        // A page that needs a sign-in would go on to the login page, and from there to the sign-in provider, which may
        // sign the same person in again without a word. A session that just ended for a limit says so first.
        var toLogin = cookie.Events.OnRedirectToLogin;
        cookie.Events.OnRedirectToLogin = context =>
        {
            if (Ended(context.HttpContext) is { } end)
                context.RedirectUri = ExpiredUrl(context.HttpContext, end);
            return toLogin(context);
        };
    }

    private static void Set(ClaimsIdentity identity, string type, string value)
    {
        foreach (var old in identity.FindAll(type).ToList())
            identity.RemoveClaim(old);
        identity.AddClaim(new Claim(type, value));
    }

    /// <summary>
    /// Whether a request is something the person did. The connection behind an open page comes back by itself after a
    /// lost network, and a browser reports what a page's policy refused by itself.
    /// </summary>
    private static bool IsActivity(PathString path) =>
        !path.StartsWithSegments("/_blazor")
        && !path.StartsWithSegments(ExpiredPath)
        && !path.StartsWithSegments(SecurityHeaders.CspReportPath);

    /// <summary>
    /// Why the session of <paramref name="principal"/> is over at <paramref name="now"/>: the limit it reached first,
    /// or null while it is within both.
    /// </summary>
    public static SessionEnd? EndOf(ClaimsPrincipal? principal, DateTimeOffset lastActive, DateTimeOffset now, PortalSessionOptions options)
    {
        if (principal?.Identity?.IsAuthenticated != true)
            return null;
        if (!long.TryParse(principal.FindFirst(StartClaimType)?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
            return SessionEnd.NoStart;
        var idleFor = now - lastActive - options.IdleTimeout;
        var over = now - DateTimeOffset.FromUnixTimeSeconds(seconds) - options.MaxSessionLength;
        if (idleFor < TimeSpan.Zero && over < TimeSpan.Zero)
            return null;
        return idleFor >= over ? SessionEnd.Idle : SessionEnd.Limit;
    }

    private static SessionEnd? Ended(HttpContext http) => http.Items[EndKey] as SessionEnd?;

    private static async Task RecordEndAsync(HttpContext http, ClaimsPrincipal? principal, SessionEnd end, PortalSessionOptions options)
    {
        if (principal?.Identity is not { IsAuthenticated: true, Name: { } account })
            return;
        // A page and what it loads can arrive together with the same cookie; one session has one end.
        var activity = http.RequestServices.GetRequiredService<SessionActivity>();
        if (!activity.TryEnd(principal))
            return;
        var why = end switch
        {
            SessionEnd.Idle => $"Signed out after {Words(options.IdleTimeout)} without activity",
            SessionEnd.Limit => $"Signed out {Words(options.MaxSessionLength)} after signing in",
            _ => "Signed out: the session did not say when it began",
        };
        try
        {
            await http.RequestServices.GetRequiredService<PortalAuditTrail>().RecordAsync(
                account, PortalAuditActions.SessionEnded, account, AuditedSignInManager<PortalUser>.From(http, why));
        }
        catch
        {
            activity.NotEnded(principal);
            throw;
        }
    }

    /// <summary>
    /// What leads to the page that says a session has ended. Goes right after authentication, before anything that
    /// sends a visitor on to the sign-in provider.
    /// </summary>
    public static WebApplication UsePortalSession(this WebApplication app)
    {
        app.Use(async (http, next) =>
        {
            var path = http.Request.Path;
            var reading = HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method);
            var end = Ended(http);
            if (reading && path.Equals(ExpiredPath, StringComparison.OrdinalIgnoreCase))
            {
                if (end is null && http.User.Identity?.IsAuthenticated == true)
                {
                    var options = http.RequestServices.GetRequiredService<IOptions<PortalSessionOptions>>().Value;
                    var clock = http.RequestServices.GetRequiredService<TimeProvider>();
                    // The page's script says the person is idle, and it may be a little ahead of the cookie. A cookie
                    // in recent use says otherwise: they are active elsewhere, or only followed a link here.
                    if (http.Items[LastActiveKey] is not DateTimeOffset lastActive
                        || clock.GetUtcNow() - lastActive < options.IdleTimeout / 2)
                    {
                        http.Response.Redirect(LocalReturnUrl(http.Request.Query["returnUrl"]) ?? "/");
                        return;
                    }
                    var principal = http.User;
                    await http.SignOutAsync(IdentityConstants.ApplicationScheme);
                    await RecordEndAsync(http, principal, SessionEnd.Idle, options);
                    end = SessionEnd.Idle;
                }
                if (end is not null)
                {
                    http.Response.Redirect(ExpiredUrl(http, end.Value));
                    return;
                }
            }
            // The home page and the sign-out button need no sign-in, so nothing else would say what happened.
            else if (end is not null && ((reading && path == "/")
                || (HttpMethods.IsPost(http.Request.Method) && path.Equals("/Account/Logout", StringComparison.OrdinalIgnoreCase))))
            {
                http.Response.Redirect(ExpiredUrl(http, end.Value));
                return;
            }
            await next();
        });
        return app;
    }

    /// <summary>The call an open page's script makes while the person is active.</summary>
    public static void MapPortalSession(this IEndpointRouteBuilder endpoints) =>
        // Reaching here with a session has renewed it; one past a limit was refused before. The answer to a session
        // that is over is for the script, so it is said here and not by a redirect to the login page.
        endpoints.MapPost(KeepAlivePath, (HttpContext http) => http.User.Identity?.IsAuthenticated == true
                ? Results.NoContent()
                : Results.Text(Ended(http) is { } end ? Reason(end) : "signed-out", "text/plain", statusCode: StatusCodes.Status401Unauthorized))
            .ExcludeFromDescription();

    private static string ExpiredUrl(HttpContext http, SessionEnd end)
    {
        var request = http.Request;
        var back = request.Path.Equals(ExpiredPath, StringComparison.OrdinalIgnoreCase)
            ? LocalReturnUrl(request.Query["returnUrl"])
            : HttpMethods.IsGet(request.Method) ? LocalReturnUrl($"{request.PathBase}{request.Path}{request.QueryString}") : null;
        var query = QueryString.Create("reason", Reason(end));
        if (back is not null and not "/")
            query = query.Add("returnUrl", back);
        return $"{request.PathBase}{ExpiredPath}{query}";
    }

    private static string Reason(SessionEnd end) => end switch
    {
        SessionEnd.Idle => "idle",
        SessionEnd.Limit => "limit",
        _ => "ended",
    };

    /// <summary><paramref name="url"/> when it is an address of this portal's to go back to, otherwise null.</summary>
    public static string? LocalReturnUrl(string? url) =>
        url is ['/', ..] && url is not ['/', '/' or '\\', ..]
        && Uri.IsWellFormedUriString(url, UriKind.Relative)
        && !url.StartsWith(ExpiredPath, StringComparison.OrdinalIgnoreCase)
            ? url : null;

    /// <summary>A length of time as a person says it: "30 minutes", "8 hours".</summary>
    public static string Words(TimeSpan time)
    {
        var (count, unit) = time.TotalHours >= 1 && time.TotalHours % 1 == 0 ? ((int)time.TotalHours, "hour")
            : time.TotalMinutes >= 1 ? ((int)time.TotalMinutes, "minute")
            : ((int)time.TotalSeconds, "second");
        return $"{count} {unit}{(count == 1 ? "" : "s")}";
    }
}

/// <summary>
/// When each session was last active, across the pages it has open, and which sessions have ended. Held in this
/// instance's memory: with several instances a page on another one counts only the activity that instance saw, so it
/// can end early but never late.
/// </summary>
public sealed class SessionActivity(IMemoryCache cache, IOptions<PortalSessionOptions> options, TimeProvider clock)
{
    private sealed record Active(string Id);
    private sealed record Ended(string Id);

    private readonly Lock _ending = new();

    public void Touch(ClaimsPrincipal principal)
    {
        if (principal.FindFirst(PortalSession.IdClaimType)?.Value is { } id)
            cache.Set(new Active(id), clock.GetUtcNow(), options.Value.IdleTimeout + TimeSpan.FromMinutes(5));
    }

    public DateTimeOffset? LastActive(ClaimsPrincipal principal) =>
        principal.FindFirst(PortalSession.IdClaimType)?.Value is { } id && cache.TryGetValue(new Active(id), out DateTimeOffset at) ? at : null;

    /// <summary>Marks the session ended; false when it already was, so its end is recorded once.</summary>
    internal bool TryEnd(ClaimsPrincipal principal)
    {
        if (principal.FindFirst(PortalSession.IdClaimType)?.Value is not { } id)
            return true;
        lock (_ending)
        {
            if (cache.TryGetValue(new Ended(id), out _))
                return false;
            cache.Set(new Ended(id), true, TimeSpan.FromHours(1));
            return true;
        }
    }

    internal void NotEnded(ClaimsPrincipal principal)
    {
        if (principal.FindFirst(PortalSession.IdClaimType)?.Value is { } id)
            cache.Remove(new Ended(id));
    }
}

/// <summary>One open page's session: when the person last did something, on it or on another page of the same session.</summary>
public sealed class CircuitSession(SessionActivity activity, IOptions<PortalSessionOptions> options, TimeProvider clock)
{
    private DateTimeOffset _lastActive = clock.GetUtcNow();

    public void Touch(ClaimsPrincipal principal)
    {
        _lastActive = clock.GetUtcNow();
        activity.Touch(principal);
    }

    /// <summary>Why the session is over, or null while it is within its limits.</summary>
    public SessionEnd? EndOf(ClaimsPrincipal principal)
    {
        var elsewhere = activity.LastActive(principal);
        return PortalSession.EndOf(principal, elsewhere > _lastActive ? elsewhere.Value : _lastActive, clock.GetUtcNow(), options.Value);
    }
}
