#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion


using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Sigyll.Common.Data;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;
using Sigyll.Components.Account;
using Sigyll.Services;

namespace Sigyll.Auth.Tests;

/// <summary>
/// KeyCustodian takes two independent Admins: whoever can sign in as an account can't grant it key export, whether
/// they set its sign-in themselves or act through another Admin account they made.
/// </summary>
public class KeyCustodianGrantTests : IAsyncLifetime
{
    private const string NewPassword = "Another-horse-battery-2";
    private const string Alice = "alice@sigyll.test";
    private const string Bob = "bob@sigyll.test";
    private const string Carol = "carol@sigyll.test";
    private const string Puppet = "puppet@sigyll.test";

    private readonly TestIdentity _identity = new();
    private readonly DbContextOptions<SigyllDbContext> _auditDb = TestIdentity.AuditDb();

    // Two Admins nobody else set up, neither holding KeyCustodian.
    public async Task InitializeAsync()
    {
        await _identity.CreateAdminAsync(Alice);
        await _identity.CreateAdminAsync(Bob);
    }

    public async Task DisposeAsync() => await _identity.DisposeAsync();

    [Fact]
    public async Task AnAccount_IsNotCreatedWithKeyCustodian()
    {
        (await CreateAsync(Alice, Carol, SigyllRoles.CaOperator, SigyllRoles.KeyCustodian)).Succeeded.ShouldBeFalse();

        using var check = _identity.Request();
        (await check.Users.FindByEmailAsync(Carol)).ShouldBeNull();
    }

    [Fact]
    public async Task Create_GivesTheRoles_AndIsAudited()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator, SigyllRoles.Auditor));

        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.Auditor, SigyllRoles.CaOperator]);
        var created = (await AuditAsync()).ShouldHaveSingleItem();
        (created.Action, created.Actor, created.EntityName, created.Detail)
            .ShouldBe((AuditActions.OperatorCreated, Alice, Carol, "Roles: Auditor, CaOperator."));
    }

    [Fact]
    public async Task ARefusedCreation_LeavesNothingBehind()
    {
        (await CreateAsAsync(Alice, Carol, "short", SigyllRoles.Auditor)).Succeeded.ShouldBeFalse();
        (await CreateAsync(Alice, Carol, "Superuser")).Succeeded.ShouldBeFalse();

        using var check = _identity.Request();
        (await check.Users.FindByEmailAsync(Carol)).ShouldBeNull();
        (await check.Db.OperatorCredentialSetters.AnyAsync()).ShouldBeFalse();
        (await AuditAsync()).ShouldBeEmpty();
    }

    [Fact]
    public async Task NobodyChangesTheirOwnRoles()
    {
        (await SetRolesAsync(Alice, Alice, SigyllRoles.Admin, SigyllRoles.KeyCustodian)).Succeeded.ShouldBeFalse();
        (await RolesAsync(Alice)).ShouldBe([SigyllRoles.Admin]);
    }

    [Fact]
    public async Task TheAdminWhoCreatedAnAccount_CannotGrantItKeyCustodian_AnotherCan()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator));

        var refused = await GrantAsync(Alice, Carol);
        refused.Succeeded.ShouldBeFalse();
        refused.Errors.Single().Description.ShouldContain("another Admin");
        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.CaOperator]);
        var attempt = (await AuditAsync()).Last();
        attempt.Action.ShouldBe(AuditActions.OperatorRolesChanged);
        attempt.Succeeded.ShouldBeFalse();

        Ok(await GrantAsync(Bob, Carol));
        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.CaOperator, SigyllRoles.KeyCustodian]);
    }

    [Fact]
    public async Task TheAdminWhoCreatedAnAccount_CanStillGiveItOtherRoles()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator));
        Ok(await SetRolesAsync(Alice, Carol, SigyllRoles.Auditor));
        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.Auditor]);
        // And change them while it holds KeyCustodian: keeping the role is not granting it.
        Ok(await GrantAsync(Bob, Carol));
        Ok(await SetRolesAsync(Alice, Carol, SigyllRoles.CaOperator, SigyllRoles.KeyCustodian));
        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.CaOperator, SigyllRoles.KeyCustodian]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ResettingACustodiansSignIn_TakesKeyCustodianAway_UntilAnotherAdminGrantsIt(bool password)
    {
        await _identity.CreateAdminAsync(Carol, SigyllRoles.KeyCustodian);

        Ok(password ? await SetPasswordAsync(Alice, Carol) : await ResetFactorAsync(Alice, Carol));

        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.Admin]);
        var reset = (await AuditAsync()).ShouldHaveSingleItem();
        reset.Action.ShouldBe(password ? AuditActions.OperatorPasswordSet : AuditActions.OperatorSecondFactorReset);
        reset.Detail.ShouldNotBeNull().ShouldContain("KeyCustodian removed");

        (await GrantAsync(Alice, Carol)).Succeeded.ShouldBeFalse();
        Ok(await GrantAsync(Bob, Carol));
        (await RolesAsync(Carol)).ShouldContain(SigyllRoles.KeyCustodian);
    }

    [Fact]
    public async Task SavingRolesShownBeforeAReset_DoesNotGrantKeyCustodianBack()
    {
        await _identity.CreateAdminAsync(Carol, SigyllRoles.KeyCustodian);
        var shown = await RolesAsync(Carol);
        Ok(await ResetFactorAsync(Alice, Carol));

        using (var request = _identity.Request())
            (await Service(request, await _identity.ActorAsync(Bob)).SetRolesAsync(await IdAsync(Carol), [.. shown, SigyllRoles.Auditor], shown))
                .Succeeded.ShouldBeFalse();
        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.Admin]);
    }

    [Fact]
    public async Task ARefusedPassword_LeavesKeyCustodianInPlace()
    {
        await _identity.CreateAdminAsync(Carol, SigyllRoles.KeyCustodian);
        using (var request = _identity.Request())
            (await Service(request, await _identity.ActorAsync(Alice)).SetPasswordAsync(await IdAsync(Carol), "short"))
                .Succeeded.ShouldBeFalse();
        (await RolesAsync(Carol)).ShouldContain(SigyllRoles.KeyCustodian);
        (await AuditAsync()).ShouldBeEmpty();
    }

    [Fact]
    public async Task ACustodianChangingTheirOwnSignIn_KeepsTheRole()
    {
        await _identity.CreateAdminAsync(Carol, SigyllRoles.KeyCustodian);

        Ok(await SetPasswordAsync(Carol, Carol));
        using (var request = _identity.Request())
        {
            var carol = await request.UserAsync(Carol);
            Ok(await request.Users.ChangePasswordAsync(carol, NewPassword, TestIdentity.Password));
            Ok(await request.Users.ResetAuthenticatorKeyAsync(carol));
        }

        (await RolesAsync(Carol)).ShouldContain(SigyllRoles.KeyCustodian);
    }

    [Fact]
    public async Task ChangingYourOwnPassword_DoesNotFreeTheAdminWhoCreatedYou()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.Admin));
        Ok(await SetPasswordAsync(Carol, Carol));
        (await GrantAsync(Alice, Carol)).Succeeded.ShouldBeFalse();
    }

    [Fact]
    public async Task AnAdmin_CannotGrantItToThemselves_ThroughAnAdminTheyMade()
    {
        Ok(await CreateAsync(Alice, Puppet, SigyllRoles.Admin));
        var refused = await GrantAsync(Puppet, Alice);
        refused.Succeeded.ShouldBeFalse();
        refused.Errors.Single().Description.ShouldContain(Alice);

        // Nor through one they took over, or one made by one they made.
        Ok(await SetPasswordAsync(Alice, Bob));
        (await GrantAsync(Bob, Alice)).Succeeded.ShouldBeFalse();
        Ok(await CreateAsync(Puppet, Carol, SigyllRoles.Admin));
        (await GrantAsync(Carol, Alice)).Succeeded.ShouldBeFalse();
        (await RolesAsync(Alice)).ShouldBe([SigyllRoles.Admin]);
    }

    [Fact]
    public async Task OneAdminBehindBothAccounts_IsRefused_HoweverTheyCoverIt()
    {
        Ok(await CreateAsync(Alice, Puppet, SigyllRoles.Admin));
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator));
        (await GrantAsync(Puppet, Carol)).Succeeded.ShouldBeFalse();

        // Resetting the other account's sign-in from the puppet adds to who is behind it.
        Ok(await SetPasswordAsync(Puppet, Carol));
        (await GrantAsync(Alice, Carol)).Succeeded.ShouldBeFalse();

        // Deleting the Admin does not erase that they made both.
        using (var request = _identity.Request())
            Ok(await request.Users.DeleteAsync(await request.UserAsync(Alice)));
        (await GrantAsync(Puppet, Carol)).Succeeded.ShouldBeFalse();

        Ok(await GrantAsync(Bob, Carol));
    }

    [Fact]
    public async Task AResetByAnotherAdmin_DoesNotFreeTheOneWhoStillKnowsThePassword()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator));
        Ok(await ResetFactorAsync(Bob, Carol));
        (await GrantAsync(Alice, Carol)).Succeeded.ShouldBeFalse();
        (await GrantAsync(Bob, Carol)).Succeeded.ShouldBeFalse();

        // A new password shuts Alice out: there is no passkey she could have left.
        Ok(await SetPasswordAsync(Bob, Carol));
        Ok(await GrantAsync(Alice, Carol));
    }

    [Fact]
    public async Task ANewPassword_DoesNotFreeAnAdminWhoCouldHaveLeftAPasskey()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator));
        using (var request = _identity.Request())
            Ok(await request.Users.AddOrUpdatePasskeyAsync(await request.UserAsync(Carol), TestIdentity.Passkey()));
        Ok(await SetPasswordAsync(Bob, Carol));
        (await GrantAsync(Alice, Carol)).Succeeded.ShouldBeFalse();
    }

    [Fact]
    public async Task TheFirstOperator_CanSetUpTheAdminWhoGrantsIt()
    {
        // On a new install the first operator holds Admin and KeyCustodian and creates everyone else.
        const string first = "first@sigyll.test";
        await _identity.CreateAdminAsync(first, SigyllRoles.KeyCustodian);
        Ok(await CreateAsync(first, Puppet, SigyllRoles.Admin));
        Ok(await CreateAsync(first, Carol, SigyllRoles.Admin));

        (await GrantAsync(first, Carol)).Succeeded.ShouldBeFalse();
        Ok(await GrantAsync(Puppet, Carol));

        // One of them resets the first operator's lost factor; the other gives the role back.
        Ok(await ResetFactorAsync(Puppet, first));
        (await GrantAsync(Puppet, first)).Succeeded.ShouldBeFalse();
        Ok(await GrantAsync(Carol, first));
    }

    [Fact]
    public async Task OnlyAnAdminWithAnAccount_ManagesOperators()
    {
        Ok(await CreateAsync(Alice, Carol, SigyllRoles.CaOperator));
        var carol = await IdAsync(Carol);
        OperatorIdentity[] refused =
        [
            await _identity.ActorAsync(Carol),
            OperatorIdentity.System("scheduler", Permission.Administer),
            // Still signed in as an Admin, with the role since taken away.
            (await _identity.ActorAsync(Alice)),
        ];
        Ok(await SetRolesAsync(Bob, Alice, SigyllRoles.Auditor));

        foreach (var actor in refused)
        {
            using var request = _identity.Request();
            var service = Service(request, actor);
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.CreateAsync(Puppet, null, NewPassword, [SigyllRoles.Auditor]));
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.SetRolesAsync(carol, [SigyllRoles.Admin], [SigyllRoles.CaOperator]));
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.SetPasswordAsync(carol, NewPassword));
            await Should.ThrowAsync<OperatorAccessDeniedException>(() => service.ResetSecondFactorAsync(carol));
        }
        (await RolesAsync(Carol)).ShouldBe([SigyllRoles.CaOperator]);
    }

    [Fact]
    public async Task TheSetupAccount_TakesNoRolesOrPassword()
    {
        const string setup = "setup@sigyll.test";
        using (var request = _identity.Request())
            Ok(await BootstrapSetup.CreateSetupAccountAsync(request.Users, setup, TestIdentity.Password));

        (await SetRolesAsync(Alice, setup, SigyllRoles.Admin)).Succeeded.ShouldBeFalse();
        (await SetPasswordAsync(Alice, setup)).Succeeded.ShouldBeFalse();
        (await RolesAsync(setup)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Recovery_GrantsTheNamedAdmin_OnlyWhileNobodyHoldsTheRole()
    {
        await RecoverAsync(null);
        await RecoverAsync("nobody@sigyll.test");
        (await RolesAsync(Alice)).ShouldBe([SigyllRoles.Admin]);

        await RecoverAsync(Alice);
        (await RolesAsync(Alice)).ShouldBe([SigyllRoles.Admin, SigyllRoles.KeyCustodian]);
        (await AuditAsync()).ShouldHaveSingleItem().Detail.ShouldNotBeNull().ShouldContain(KeyCustodianRecovery.EmailSetting);

        await RecoverAsync(Bob);
        (await RolesAsync(Bob)).ShouldBe([SigyllRoles.Admin]);
    }

    private async Task RecoverAsync(string? email)
    {
        using var request = _identity.Request();
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [KeyCustodianRecovery.EmailSetting] = email,
                ["Auth:BootstrapAdmin:Email"] = Bob,   // grants nothing
            }).Build();
        await KeyCustodianRecovery.RunAsync(request.Users, Audit(new OperatorContext()), configuration, NullLogger.Instance);
    }

    private Task<IdentityResult> CreateAsync(string admin, string email, params string[] roles) =>
        CreateAsAsync(admin, email, TestIdentity.Password, roles);

    private async Task<IdentityResult> CreateAsAsync(string admin, string email, string password, params string[] roles)
    {
        using var request = _identity.Request();
        return await Service(request, await _identity.ActorAsync(admin)).CreateAsync(email, null, password, roles);
    }

    private async Task<IdentityResult> SetRolesAsync(string admin, string email, params string[] roles)
    {
        using var request = _identity.Request();
        return await Service(request, await _identity.ActorAsync(admin)).SetRolesAsync(await IdAsync(email), roles, await RolesAsync(email));
    }

    private async Task<IdentityResult> GrantAsync(string admin, string email) =>
        await SetRolesAsync(admin, email, [.. await RolesAsync(email), SigyllRoles.KeyCustodian]);

    private async Task<IdentityResult> SetPasswordAsync(string admin, string email)
    {
        using var request = _identity.Request();
        return await Service(request, await _identity.ActorAsync(admin)).SetPasswordAsync(await IdAsync(email), NewPassword);
    }

    private async Task<IdentityResult> ResetFactorAsync(string admin, string email)
    {
        using var request = _identity.Request();
        return await Service(request, await _identity.ActorAsync(admin)).ResetSecondFactorAsync(await IdAsync(email));
    }

    private async Task<string> IdAsync(string email)
    {
        using var request = _identity.Request();
        return (await request.UserAsync(email)).Id;
    }

    private async Task<string[]> RolesAsync(string email)
    {
        using var request = _identity.Request();
        return [.. (await request.Users.GetRolesAsync(await request.UserAsync(email))).Order()];
    }

    private static void Ok(IdentityResult result) =>
        result.Succeeded.ShouldBeTrue(string.Join("; ", result.Errors.Select(e => e.Description)));

    private OperatorAccountService Service(TestRequest request, OperatorIdentity actor)
    {
        var context = new OperatorContext();
        context.RunAs(actor);
        return new OperatorAccountService(request.Users, request.Db, Audit(context), context);
    }

    private AuditTrail Audit(OperatorContext context) => new(new TestIdentity.AuditDbFactory(_auditDb), context);

    private async Task<List<Sigyll.Common.Data.Entities.AuditEvent>> AuditAsync()
    {
        await using var db = new SigyllDbContext(_auditDb);
        return await db.AuditEvents.OrderBy(e => e.Id).ToListAsync();
    }
}
