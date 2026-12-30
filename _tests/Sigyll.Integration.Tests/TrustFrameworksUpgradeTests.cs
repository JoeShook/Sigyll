#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Services.Frameworks;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The upgrade that turns the exchange purposes switch every trust domain had into the TEFCA framework, over a
/// database that has trust domains: one with the switch on follows TEFCA from then on, one with it off follows no
/// framework, and one made afterwards starts with none.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class TrustFrameworksUpgradeTests(SigyllApp app)
{
    [Fact]
    public async Task TrustDomainsWithTheExchangePurposesSwitchOn_AdoptTefca_AndTheOthersAndANewOneAdoptNothing()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = await app.WithServicesAsync(async services =>
        {
            await using var db = await services.GetRequiredService<IDbContextFactory<SigyllDbContext>>().CreateDbContextAsync();
            return db.Database.GetConnectionString()!;
        });
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "sigil", to: 36);
            // As the Sigyll before trust frameworks writes a row, with the switch on and off.
            const string insert =
                """
                INSERT INTO sigil."TrustDomains" ("PublicId", "Name", "Enabled", "CreatedAt", "CrlValidityDays", "UsesExchangePurposes")
                VALUES ('{0}', '{1}', TRUE, now(), 7, {2});
                """;
            await FlywaySchema.ExecuteAsync(before, string.Format(insert, "td_on", "On", "TRUE") + string.Format(insert, "td_off", "Off", "FALSE"));

            await FlywaySchema.ApplyAsync(before, "sigil", from: 37);

            await using var after = new SigyllDbContext(new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(before).Options);
            var adopted = await after.TrustDomainFrameworks.Include(f => f.TrustDomain).ToListAsync();
            var upgraded = adopted.ShouldHaveSingleItem();
            (upgraded.TrustDomain.PublicId, upgraded.FrameworkId, upgraded.AdoptedBy).ShouldBe(("td_on", "tefca", "upgrade"));
            // No setting was carried over: there was none to carry.
            var tefca = (await AdoptedFrameworks.LoadAsync(after, upgraded.TrustDomainId)).SettingsOf<Sigyll.Contracts.TefcaFrameworkSettings>("tefca");
            tefca.ShouldNotBeNull().ExchangePurposeQueryParameter.ShouldBeNull();
            (await AdoptedFrameworks.LoadAsync(after, (await after.TrustDomains.SingleAsync(t => t.PublicId == "td_off")).Id)).Known.ShouldBeEmpty();

            // A trust domain made afterwards follows no framework, and one that goes takes its rows with it.
            var made = new TrustDomain { Name = "Made by this Sigyll" };
            after.TrustDomains.Add(made);
            await after.SaveChangesAsync();
            (await after.TrustDomainFrameworks.CountAsync(f => f.TrustDomainId == made.Id)).ShouldBe(0);
            await FlywaySchema.ExecuteAsync(before, """DELETE FROM sigil."TrustDomains" WHERE "PublicId" = 'td_on';""");
            (await after.TrustDomainFrameworks.AsNoTracking().CountAsync()).ShouldBe(0);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
