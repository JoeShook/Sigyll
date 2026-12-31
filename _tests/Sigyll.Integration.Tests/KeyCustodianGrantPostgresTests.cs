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
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Services;

namespace Sigyll.Integration.Tests;

/// <summary>The two-Admin rule for KeyCustodian over PostgreSQL and the Flyway schema.</summary>
[Collection(SigyllAppCollection.Name)]
public class KeyCustodianGrantPostgresTests(SigyllApp app)
{
    [Fact]
    public async Task TheAdminWhoCreatesAnOperator_NeedsAnotherAdminForKeyCustodian()
    {
        var (alice, bob, carol) = (Email("alice"), Email("bob"), Email("carol"));
        await app.CreateOperatorAsync(alice, role: SigyllRoles.Admin);
        await app.CreateOperatorAsync(bob, role: SigyllRoles.Admin);

        Ok(await AsAsync(alice, s => s.CreateAsync(carol, "Carol", SigyllApp.Password, [SigyllRoles.CaOperator])));
        var id = await IdAsync(carol);
        (await AsAsync(alice, s => s.SetRolesAsync(id, [SigyllRoles.KeyCustodian], [SigyllRoles.CaOperator]))).Succeeded.ShouldBeFalse();
        Ok(await AsAsync(bob, s => s.SetRolesAsync(id, [SigyllRoles.KeyCustodian], [SigyllRoles.CaOperator])));
        (await app.RolesAsync(carol)).ShouldBe([SigyllRoles.KeyCustodian]);

        Ok(await AsAsync(bob, s => s.ResetSecondFactorAsync(id)));
        (await app.RolesAsync(carol)).ShouldBeEmpty();
        (await AsAsync(bob, s => s.SetRolesAsync(id, [SigyllRoles.KeyCustodian], []))).Succeeded.ShouldBeFalse();

        // What an account's Admins were goes with the account, and outlives the Admin.
        await DeleteAsync(alice);
        (await SettersAsync(id)).ShouldBe(2);
        await DeleteAsync(carol);
        (await SettersAsync(id)).ShouldBe(0);
    }

    [Fact]
    public async Task APasswordSetWhileAnotherAdminGrantsKeyCustodian_IsAlwaysOnRecord()
    {
        var (alice, bob, carol) = (Email("alice"), Email("bob"), Email("carol"));
        await app.CreateOperatorAsync(alice, role: SigyllRoles.Admin);
        await app.CreateOperatorAsync(bob, role: SigyllRoles.Admin);
        await app.CreateOperatorAsync(carol);
        var id = await IdAsync(carol);

        for (var i = 0; i < 10; i++)
        {
            var before = await SettersAsync(id);
            var set = Task.Run(() => AsAsync(alice, s => s.SetPasswordAsync(id, SigyllApp.Password)));
            var grant = Task.Run(() => AsAsync(bob, s => s.SetRolesAsync(id, [SigyllRoles.Auditor, SigyllRoles.KeyCustodian], [SigyllRoles.Auditor])));
            await Task.WhenAll(set, grant);

            // One waits for the other or is refused. Granted first and then set: the role is gone. Set first and then
            // granted: Bob granted it to an account he could see Alice had set. Either way Alice's part is on record.
            (set.Result.Succeeded || grant.Result.Succeeded).ShouldBeTrue();
            if (set.Result.Succeeded)
                (await SettersAsync(id)).ShouldBe(1);
            else
                (await SettersAsync(id)).ShouldBe(before);
            var held = await app.RolesAsync(carol);
            Ok(await AsAsync(bob, s => s.SetRolesAsync(id, [SigyllRoles.Auditor], [.. held])));
        }
    }

    private static string Email(string name) => $"{name}-{Guid.NewGuid():N}@sigyll.test";

    private static void Ok(IdentityResult result) =>
        result.Succeeded.ShouldBeTrue(string.Join("; ", result.Errors.Select(e => e.Description)));

    private Task<IdentityResult> AsAsync(string admin, Func<OperatorAccountService, Task<IdentityResult>> act) =>
        app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            var principal = await services.GetRequiredService<IUserClaimsPrincipalFactory<SigyllUser>>()
                .CreateAsync((await users.FindByEmailAsync(admin))!);
            services.GetRequiredService<OperatorContext>().RunAs(OperatorIdentity.FromPrincipal(principal));
            return await act(services.GetRequiredService<OperatorAccountService>());
        });

    private Task<string> IdAsync(string email) => app.WithServicesAsync(async services =>
        (await services.GetRequiredService<UserManager<SigyllUser>>().FindByEmailAsync(email))!.Id);

    private Task<int> SettersAsync(string userId) => app.WithServicesAsync(services =>
        services.GetRequiredService<SigyllAuthDbContext>().OperatorCredentialSetters.CountAsync(s => s.UserId == userId));

    private Task<bool> DeleteAsync(string email) => app.WithServicesAsync(async services =>
    {
        var users = services.GetRequiredService<UserManager<SigyllUser>>();
        Ok(await users.DeleteAsync((await users.FindByEmailAsync(email))!));
        return true;
    });
}
