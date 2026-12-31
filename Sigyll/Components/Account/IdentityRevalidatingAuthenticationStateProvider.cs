using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Sigyll.Data;

namespace Sigyll.Components.Account;

/// <summary>
/// Checks the session behind an open page against its limits and its account, as the page opens and then every
/// <see cref="OperatorSessionOptions.AccountCheckInterval"/> (at least once a minute). An open page makes no requests
/// of its own, so the cookie's checks don't reach it. The page stops acting for the operator when the account is gone,
/// its security stamp has changed, or its roles are not the ones the page was opened with.
/// </summary>
public sealed class IdentityRevalidatingAuthenticationStateProvider(
        ILoggerFactory loggerFactory,
        IServiceScopeFactory scopeFactory,
        IOptions<IdentityOptions> options,
        OperatorSessionOptions session,
        CircuitActivity activity)
    : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    private static readonly TimeSpan Shortest = TimeSpan.FromSeconds(1);

    // Often enough that an idle or over-long session ends within a minute of its limit.
    private static readonly TimeSpan Longest = TimeSpan.FromMinutes(1);

    protected override TimeSpan RevalidationInterval =>
        session.AccountCheckInterval < Shortest ? Shortest
        : session.AccountCheckInterval > Longest ? Longest
        : session.AccountCheckInterval;

    /// <summary>Checks the session now, and signs the page out if it no longer stands.</summary>
    public async Task CheckNowAsync(CancellationToken cancellationToken)
    {
        var state = await GetAuthenticationStateAsync();
        if (state.User.Identity?.IsAuthenticated == true && !await ValidateAuthenticationStateAsync(state, cancellationToken))
            SetAuthenticationState(Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()))));
    }

    protected override async Task<bool> ValidateAuthenticationStateAsync(
        AuthenticationState authenticationState, CancellationToken cancellationToken)
    {
        // An open page keeps its circuit without making requests, so the cookie's limits don't reach it.
        if (DateTimeOffset.UtcNow - activity.LastActivity > session.IdleTimeout
            || OperatorSession.IsPastMaxLength(authenticationState.User, session))
            return false;

        // Get the user manager from a new scope to ensure it fetches fresh data
        await using var scope = scopeFactory.CreateAsyncScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        return await MatchesAccountAsync(userManager, authenticationState.User);
    }

    private async Task<bool> MatchesAccountAsync(UserManager<SigyllUser> userManager, ClaimsPrincipal principal)
    {
        if (await userManager.GetUserAsync(principal) is not { } user)
            return false;

        var claims = options.Value.ClaimsIdentity;
        if (principal.FindFirstValue(claims.SecurityStampClaimType) != await userManager.GetSecurityStampAsync(user))
            return false;

        // A role can change without the stamp: the page's permissions come from the roles it was opened with.
        return principal.FindAll(claims.RoleClaimType).Select(c => c.Value).ToHashSet()
            .SetEquals(await userManager.GetRolesAsync(user));
    }
}
