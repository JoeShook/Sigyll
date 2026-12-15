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
using Microsoft.Extensions.DependencyInjection;
using Sigyll.Components.Account;
using Sigyll.Data;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// An authenticator need not say how it can be reached. Identity then hands over a passkey with no transports
/// list. Stored as a JSON null, PostgreSQL's provider could not read it back, and every page failed for that
/// operator.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class PasskeyWithoutTransportsTests(SigyllApp app)
{
    [Fact]
    public async Task APasskeyWithoutTransports_IsStoredAndReadBack()
    {
        const string email = "no-transports@sigyll.test";
        await app.CreateOperatorAsync(email, authenticator: false);

        await app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            var user = (await users.FindByEmailAsync(email)).ShouldNotBeNull();
            (await users.AddOrUpdatePasskeyAsync(user, new UserPasskeyInfo(
                Guid.NewGuid().ToByteArray(), publicKey: [1, 2, 3], DateTimeOffset.UtcNow, signCount: 0,
                transports: null, isUserVerified: true, isBackupEligible: true, isBackedUp: true,
                attestationObject: [4], clientDataJson: [5]))).Succeeded.ShouldBeTrue();
            return true;
        });

        await app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            var user = (await users.FindByEmailAsync(email)).ShouldNotBeNull();
            var passkeys = await users.GetPasskeysAsync(user);
            passkeys.Count.ShouldBe(1);
            passkeys[0].Transports.ShouldNotBeNull().ShouldBeEmpty();
            (await OperatorMfa.HasSecondFactorAsync(users, user)).ShouldBeTrue();
            return true;
        });
    }

    [Fact]
    public async Task APasskeyAlreadyStoredWithoutTransports_IsRepairedByTheMigration()
    {
        const string email = "stored-without-transports@sigyll.test";
        await app.CreateOperatorAsync(email, authenticator: false);
        await app.WithServicesAsync(async services =>
        {
            var users = services.GetRequiredService<UserManager<SigyllUser>>();
            var user = (await users.FindByEmailAsync(email)).ShouldNotBeNull();
            (await users.AddOrUpdatePasskeyAsync(user, new UserPasskeyInfo(
                Guid.NewGuid().ToByteArray(), publicKey: [1, 2, 3], DateTimeOffset.UtcNow, signCount: 0,
                transports: ["internal"], isUserVerified: true, isBackupEligible: true, isBackedUp: true,
                attestationObject: [4], clientDataJson: [5]) { Name = "Laptop" })).Succeeded.ShouldBeTrue();
            return true;
        });

        // As the row was written before the fix.
        await app.ExecuteSqlAsync("""
            UPDATE sigil."AspNetUserPasskeys" p SET "Data" = jsonb_set(p."Data", '{Transports}', 'null'::jsonb)
            FROM sigil."AspNetUsers" u WHERE u."Id" = p."UserId" AND u."Email" = 'stored-without-transports@sigyll.test'
            """);
        await Should.ThrowAsync<InvalidOperationException>(() => PasskeysAsync(email));

        var migration = await FlywaySchema.ReadScriptAsync("sigil", "V14__passkeys_without_transports.sql");
        await app.ExecuteSqlAsync($"SET search_path TO sigil;\n{migration}");

        var passkeys = await PasskeysAsync(email);
        passkeys.Count.ShouldBe(1);
        passkeys[0].Name.ShouldBe("Laptop");
        passkeys[0].Transports.ShouldNotBeNull().ShouldBeEmpty();
    }

    private Task<IList<UserPasskeyInfo>> PasskeysAsync(string email) => app.WithServicesAsync(async services =>
    {
        var users = services.GetRequiredService<UserManager<SigyllUser>>();
        return await users.GetPasskeysAsync((await users.FindByEmailAsync(email)).ShouldNotBeNull());
    });
}
