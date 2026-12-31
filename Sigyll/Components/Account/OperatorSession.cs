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
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Identity;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Components.Account;

/// <summary>
/// How long an operator stays signed in, and when failed sign-ins lock an account. Configuration section
/// <c>Auth:Session</c>.
/// </summary>
public sealed class OperatorSessionOptions
{
    public const string SectionName = "Auth:Session";

    /// <summary>Signed out after this long without activity.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>Signed out this long after signing in, however active.</summary>
    public TimeSpan MaxSessionLength { get; set; } = TimeSpan.FromHours(8);

    /// <summary>Failed passwords or codes in a row that lock the account.</summary>
    public int LockoutAttempts { get; set; } = 5;

    /// <summary>How long a locked account stays locked.</summary>
    public TimeSpan LockoutDuration { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How often a session is checked against its account. A changed role or password, a reset second factor and a
    /// removed account end the account's sessions within this long.
    /// </summary>
    public TimeSpan AccountCheckInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// What is wrong with these settings, or null. The cookie is renewed once half its idle time has passed, which
    /// starts the interval again: a longer interval would never come round while the operator is active.
    /// </summary>
    public string? Problem() =>
        AccountCheckInterval < TimeSpan.Zero || AccountCheckInterval > IdleTimeout / 2
            ? $"{SectionName}: AccountCheckInterval ({AccountCheckInterval}) must be at most half of IdleTimeout ({IdleTimeout}). Write times as hh:mm:ss."
            : null;
}

/// <summary>
/// Operator session limits. The sign-in cookie expires after the idle timeout and slides only on real requests; the
/// browser pings <see cref="KeepAlivePath"/> while the operator is active (an interactive page makes no requests of its
/// own) and leaves through <see cref="ExpiredPath"/> when idle. The session start is stamped at sign-in and carried
/// through cookie renewal, so the absolute limit holds however active the operator is. Open circuits are checked by
/// <see cref="IdentityRevalidatingAuthenticationStateProvider"/>, so a page left open without the script still ends.
/// Every request's cookie is checked against its account once per
/// <see cref="OperatorSessionOptions.AccountCheckInterval"/>: the interval has to be shorter than the idle timeout,
/// because a cookie that slides is never older than that.
/// </summary>
public static class OperatorSession
{
    public const string StartClaimType = "sigyll:session_start";
    public const string KeepAlivePath = "/Account/KeepAlive";
    public const string ExpiredPath = "/Account/SessionExpired";
    private const string StartItem = ".sigyll.session_start";

    // What a session says about itself and not about its account: rebuilt from the account, it would lose these.
    private static readonly string[] SessionClaims = [StartClaimType, RecentVerification.ClaimType, "amr"];

    public static IServiceCollection AddOperatorSession(this IServiceCollection services, IConfiguration configuration)
    {
        var options = configuration.GetSection(OperatorSessionOptions.SectionName).Get<OperatorSessionOptions>()
                      ?? new OperatorSessionOptions();
        if (options.Problem() is { } problem)
            throw new InvalidOperationException(problem);
        services.AddSingleton(options);
        services.AddScoped<CircuitActivity>();
        services.AddScoped<CircuitHandler, CircuitActivityHandler>();

        services.Configure<IdentityOptions>(identity =>
        {
            identity.Lockout.AllowedForNewUsers = true;
            identity.Lockout.MaxFailedAccessAttempts = options.LockoutAttempts;
            identity.Lockout.DefaultLockoutTimeSpan = options.LockoutDuration;
        });

        services.Configure<SecurityStampValidatorOptions>(stamp =>
        {
            stamp.ValidationInterval = options.AccountCheckInterval;
            // The check rebuilds the session from the account (its roles as they are now); what belongs to this
            // session is carried over.
            stamp.OnRefreshingPrincipal = refresh =>
            {
                if (refresh.NewPrincipal?.Identity is ClaimsIdentity renewed && refresh.CurrentPrincipal is { } current)
                {
                    foreach (var kept in current.Claims.Where(c => SessionClaims.Contains(c.Type)))
                    {
                        if (!renewed.HasClaim(kept.Type, kept.Value))
                            renewed.AddClaim(new Claim(kept.Type, kept.Value));
                    }
                }
                return Task.CompletedTask;
            };
        });

        services.ConfigureApplicationCookie(cookie =>
        {
            cookie.ExpireTimeSpan = options.IdleTimeout;
            cookie.SlidingExpiration = true;
            cookie.Events.OnSigningIn = context =>
            {
                // Keep the original start through renewals and refreshed sign-ins; stamp it on the first.
                var items = context.Properties.Items;
                if (!items.TryGetValue(StartItem, out var start) || start is null)
                    items[StartItem] = start = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
                if (context.Principal?.Identity is ClaimsIdentity identity && !identity.HasClaim(c => c.Type == StartClaimType))
                    identity.AddClaim(new Claim(StartClaimType, start));
                context.Properties.IsPersistent = false;
                return Task.CompletedTask;
            };
            var validateStamp = cookie.Events.OnValidatePrincipal;
            cookie.Events.OnValidatePrincipal = async context =>
            {
                if (IsPastMaxLength(context.Principal, options))
                {
                    var principal = context.Principal;   // RejectPrincipal clears it
                    context.RejectPrincipal();
                    await context.HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
                    await RecordEndAsync(context.HttpContext, principal, "Session reached its time limit");
                    return;
                }
                await validateStamp(context);
            };
        });
        return services;
    }

    /// <summary>Whether the session that issued this principal began longer ago than the maximum.</summary>
    public static bool IsPastMaxLength(ClaimsPrincipal? principal, OperatorSessionOptions options)
    {
        var value = principal?.FindFirst(StartClaimType)?.Value;
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
            return principal?.Identity?.IsAuthenticated == true;   // a session without a start predates this check
        return DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(seconds) > options.MaxSessionLength;
    }

    /// <summary>Records the end of a session the operator didn't sign out of; one already over left nothing to end.</summary>
    private static async Task RecordEndAsync(HttpContext http, ClaimsPrincipal? principal, string reason)
    {
        if (principal?.Identity is { IsAuthenticated: true, Name: { } account }
            && http.RequestServices.GetService<AuditTrail>() is { } audit)
            await OperatorSignInManager.RecordSessionEndAsync(audit, http, account, reason);
    }

    /// <summary>The keep-alive and expiry endpoints the browser's idle tracker uses.</summary>
    public static void MapOperatorSessionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // An authenticated request: the cookie handler slides the expiry, and refuses a session past its maximum.
        endpoints.MapPost(KeepAlivePath, () => Results.NoContent()).RequireAuthorization();

        endpoints.MapGet(ExpiredPath, async (HttpContext http) =>
        {
            await http.SignOutAsync(IdentityConstants.ApplicationScheme);
            await RecordEndAsync(http, http.User, "Signed out after a period of inactivity");
            return Results.LocalRedirect("~/Account/Login?expired=1");
        });
    }
}

/// <summary>When the operator last did something in this circuit.</summary>
public sealed class CircuitActivity
{
    public DateTimeOffset LastActivity { get; private set; } = DateTimeOffset.UtcNow;
    public void Touch() => LastActivity = DateTimeOffset.UtcNow;
}

/// <summary>
/// Records every inbound circuit event (clicks, input, navigation) as activity, and checks the session behind a page
/// as it opens: the cookie it opened with may have last been checked a whole interval ago.
/// </summary>
internal sealed class CircuitActivityHandler(CircuitActivity activity, AuthenticationStateProvider? authentication = null) : CircuitHandler
{
    public override Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken) =>
        authentication is IdentityRevalidatingAuthenticationStateProvider session
            ? session.CheckNowAsync(cancellationToken)
            : Task.CompletedTask;

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(
        Func<CircuitInboundActivityContext, Task> next) => context =>
    {
        activity.Touch();
        return next(context);
    };
}
