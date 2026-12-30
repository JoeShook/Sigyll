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
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The upgrade that lets a trust domain say whether its names may carry an exchange purpose, over a database that
/// has trust domains: those go on as they were, and one made afterwards starts with it off.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class ExchangePurposeSettingUpgradeTests(SigyllApp app)
{
    [Fact]
    public async Task TrustDomainsFromBeforeTheSetting_HaveItOn_AndANewOneStartsWithItOff()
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
            await FlywaySchema.ApplyAsync(before, "sigil", to: 34);
            // Without the column, as a Sigyll from before the setting writes a row.
            const string insert =
                """
                INSERT INTO sigil."TrustDomains" ("PublicId", "Name", "Enabled", "CreatedAt", "CrlValidityDays")
                VALUES ('{0}', '{1}', {2}, now(), 7);
                """;
            await FlywaySchema.ExecuteAsync(before, string.Format(insert, "td_first", "First", "TRUE") + string.Format(insert, "td_second", "Second", "FALSE"));

            await FlywaySchema.ApplyAsync(before, "sigil", from: 35);

            await using var after = new SigyllDbContext(new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(before).Options);
            (await after.TrustDomains.OrderBy(t => t.Id).Select(t => t.UsesExchangePurposes).ToListAsync()).ShouldBe([true, true]);

            await FlywaySchema.ExecuteAsync(before, string.Format(insert, "td_later", "Later", "TRUE"));
            after.TrustDomains.Add(new TrustDomain { Name = "Made by this Sigyll" });
            await after.SaveChangesAsync();
            (await after.TrustDomains.Where(t => t.PublicId == "td_later" || t.Name == "Made by this Sigyll").Select(t => t.UsesExchangePurposes).ToListAsync())
                .ShouldBe([false, false]);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
