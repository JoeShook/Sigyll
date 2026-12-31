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
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sigyll.Common.Security;
using Sigyll.Components.Account;

namespace Sigyll.Auth.Tests;

/// <summary>
/// A session is checked against its account every <see cref="OperatorSessionOptions.AccountCheckInterval"/>: a role
/// taken away stops counting and a removed account is signed out, on requests and on a page already open.
/// </summary>
public class SessionAccountCheckTests
{
    private const string Email = "session@sigyll.test";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PastInterval = TimeSpan.FromSeconds(2.1);   // the cookie's time is in whole seconds

    [Fact]
    public void ByDefault_TheAccountIsCheckedEveryMinute_FarMoreOftenThanASessionGoesIdle()
    {
        var defaults = new OperatorSessionOptions();

        defaults.AccountCheckInterval.ShouldBe(TimeSpan.FromMinutes(1));
        defaults.AccountCheckInterval.ShouldBeLessThan(defaults.IdleTimeout / 2);
    }

    [Theory]
    [InlineData("00:30:00")]
    [InlineData("00:16:00")]
    [InlineData("1")]           // read as a day
    [InlineData("-00:01:00")]
    public void AnIntervalThatWouldNeverComeRound_IsRefusedAtStartUp(string interval)
    {
        Should.Throw<InvalidOperationException>(() => new TestIdentity(settings: new() { ["Auth:Session:AccountCheckInterval"] = interval }))
            .Message.ShouldContain("Auth:Session");
    }

    [Fact]
    public async Task ARoleTakenAway_IsGoneFromTheNextRequestAfterTheInterval_AndTheSessionKeepsItsStart()
    {
        await using var identity = Identity();
        await CreateAdminAsync(identity);
        using var signedIn = identity.Request();
        await signedIn.SignIn.SignInAsync(await signedIn.UserAsync(Email), isPersistent: false);
        var before = (await PrincipalAsync(identity, signedIn)).ShouldNotBeNull();
        before.IsInRole(SigyllRoles.Admin).ShouldBeTrue();

        // Only the role: nothing else about the account changes.
        await TakeRoleAsync(identity);
        await Task.Delay(PastInterval);

        var after = (await PrincipalAsync(identity, signedIn)).ShouldNotBeNull();
        after.IsInRole(SigyllRoles.Admin).ShouldBeFalse();
        OperatorIdentity.FromPrincipal(after).Permissions.ShouldNotContain(Permission.Administer);
        after.FindFirst(OperatorSession.StartClaimType)!.Value.ShouldBe(before.FindFirst(OperatorSession.StartClaimType)!.Value);
    }

    [Fact]
    public async Task ARemovedAccount_IsSignedOutAtTheNextRequestAfterTheInterval()
    {
        await using var identity = Identity();
        await CreateAdminAsync(identity);
        using var signedIn = identity.Request();
        await signedIn.SignIn.SignInAsync(await signedIn.UserAsync(Email), isPersistent: false);

        await DeleteAsync(identity);
        await Task.Delay(PastInterval);

        (await PrincipalAsync(identity, signedIn)).ShouldBeNull();
    }

    [Theory]
    [InlineData("role")]
    [InlineData("deleted")]
    [InlineData("stamp")]
    public async Task AnOpenPage_StopsActingForTheOperator_WithinTheInterval(string change)
    {
        await using var identity = Identity();
        await CreateAdminAsync(identity);
        var principal = await SignedInPrincipalAsync(identity);
        using var circuit = identity.Request();
        using var state = Provider(circuit);
        var signedOut = SignedOut(state);
        state.SetAuthenticationState(Task.FromResult(new AuthenticationState(principal)));

        await Task.Delay(Interval * 2);
        (await state.GetAuthenticationStateAsync()).User.IsInRole(SigyllRoles.Admin).ShouldBeTrue();   // unchanged: stays

        await OnceTheDatabaseIsFreeAsync(() => ChangeAsync(identity, change));

        await signedOut.WaitAsync(TimeSpan.FromSeconds(10));
        (await state.GetAuthenticationStateAsync()).User.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task APageOpenedWithAnOldSession_IsCheckedAsItOpens()
    {
        await using var identity = Identity();
        await CreateAdminAsync(identity);
        var principal = await SignedInPrincipalAsync(identity);
        using var circuit = identity.Request();
        using var state = Provider(circuit);
        state.SetAuthenticationState(Task.FromResult(new AuthenticationState(principal)));

        await state.CheckNowAsync(CancellationToken.None);
        (await state.GetAuthenticationStateAsync()).User.IsInRole(SigyllRoles.Admin).ShouldBeTrue();

        await TakeRoleAsync(identity);
        await state.CheckNowAsync(CancellationToken.None);
        (await state.GetAuthenticationStateAsync()).User.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    private static TestIdentity Identity() => new(settings: new() { ["Auth:Session:AccountCheckInterval"] = Interval.ToString() });

    private static async Task CreateAdminAsync(TestIdentity identity)
    {
        await identity.CreateOperatorAsync(Email, authenticator: true);
        using var request = identity.Request();
        var roles = request.Http.RequestServices.GetRequiredService<RoleManager<IdentityRole>>();
        (await roles.CreateAsync(new IdentityRole(SigyllRoles.Admin))).Succeeded.ShouldBeTrue();
        (await request.Users.AddToRoleAsync(await request.UserAsync(Email), SigyllRoles.Admin)).Succeeded.ShouldBeTrue();
    }

    private static async Task ChangeAsync(TestIdentity identity, string change)
    {
        if (change == "role") await TakeRoleAsync(identity);
        else if (change == "deleted") await DeleteAsync(identity);
        else
        {
            using var request = identity.Request();
            await request.Users.UpdateSecurityStampAsync(await request.UserAsync(Email));
        }
    }

    /// <summary>
    /// The open page checks on a timer, through the one in-memory connection these tests share. SQLite refuses a
    /// second use of it while the first is under way ("database is locked"), before anything is changed, so the
    /// change is tried again.
    /// </summary>
    private static async Task OnceTheDatabaseIsFreeAsync(Func<Task> change)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await change();
                return;
            }
            catch (SqliteException busy) when (busy.SqliteErrorCode == 5 && attempt < 40)
            {
                await Task.Delay(50);
            }
        }
    }

    private static async Task TakeRoleAsync(TestIdentity identity)
    {
        using var request = identity.Request();
        (await request.Users.RemoveFromRoleAsync(await request.UserAsync(Email), SigyllRoles.Admin)).Succeeded.ShouldBeTrue();
    }

    private static async Task DeleteAsync(TestIdentity identity)
    {
        using var request = identity.Request();
        (await request.Users.DeleteAsync(await request.UserAsync(Email))).Succeeded.ShouldBeTrue();
    }

    private static async Task<ClaimsPrincipal> SignedInPrincipalAsync(TestIdentity identity)
    {
        using var signedIn = identity.Request();
        await signedIn.SignIn.SignInAsync(await signedIn.UserAsync(Email), isPersistent: false);
        return (await PrincipalAsync(identity, signedIn))!;
    }

    /// <summary>Who the session cookie of <paramref name="previous"/> stands for now, or null when it is refused.</summary>
    private static async Task<ClaimsPrincipal?> PrincipalAsync(TestIdentity identity, TestRequest previous)
    {
        using var request = identity.Request(previous);
        return (await request.Http.AuthenticateAsync(IdentityConstants.ApplicationScheme)).Principal;
    }

    private static IdentityRevalidatingAuthenticationStateProvider Provider(TestRequest circuit)
    {
        var services = circuit.Http.RequestServices;
        return new IdentityRevalidatingAuthenticationStateProvider(NullLoggerFactory.Instance,
            services.GetRequiredService<IServiceScopeFactory>(), services.GetRequiredService<IOptions<IdentityOptions>>(),
            services.GetRequiredService<OperatorSessionOptions>(), services.GetRequiredService<CircuitActivity>());
    }

    private static Task SignedOut(AuthenticationStateProvider provider)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        provider.AuthenticationStateChanged += async state =>
        {
            if ((await state).User.Identity?.IsAuthenticated != true) done.TrySetResult();
        };
        return done.Task;
    }
}
