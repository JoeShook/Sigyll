#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The upgrade that gives each organization the id the CA knows it by, over a database as it was before.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class OrganizationIdsUpgradeTests(PortalApp app)
{
    [Fact]
    public async Task EachOrganizationFromBefore_GetsAnIdOfItsOwn_ThatNoChangeToItChanges()
    {
        await WithUpgradedAsync(
            """
            INSERT INTO portal."Organizations" ("Name", "Enabled", "CreatedAt") VALUES
                ('Clinic', TRUE, '2026-01-02T03:04:05Z'), ('Hospital', FALSE, '2026-01-02T03:04:05Z');
            """,
            async (db, connection) =>
            {
                // A portal from before the ids can still add one.
                await FlywaySchema.ExecuteAsync(connection,
                    """INSERT INTO portal."Organizations" ("Name", "Enabled", "CreatedAt") VALUES ('Later', TRUE, '2026-01-02T03:04:05Z');""");
                var organizations = await db.Organizations.OrderBy(o => o.Id).ToListAsync();
                organizations.Select(o => o.Name).ShouldBe(["Clinic", "Hospital", "Later"]);
                organizations.ShouldAllBe(o => System.Text.RegularExpressions.Regex.IsMatch(o.PublicId, "^org_[0-9a-f]{32}$"));
                organizations.Select(o => o.PublicId).ShouldBeUnique();

                var clinic = organizations[0];
                var id = clinic.PublicId;
                (clinic.Name, clinic.PublicId) = ("Clinic, renamed", "org_another");
                await db.SaveChangesAsync();
                db.ChangeTracker.Clear();
                clinic = await db.Organizations.SingleAsync(o => o.Id == clinic.Id);
                (clinic.Name, clinic.PublicId).ShouldBe(("Clinic, renamed", id));
            });
    }

    /// <summary>A database of its own beside the shared one: <paramref name="before"/> goes in before the upgrade.</summary>
    private async Task WithUpgradedAsync(string before, Func<PortalDbContext, string, Task> check)
    {
        var shared = app.Factory.Services.GetRequiredService<IConfiguration>().GetConnectionString("PortalDb")!;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var connection = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(connection, "portal", to: 27);
            await FlywaySchema.ExecuteAsync(connection, before);
            await FlywaySchema.ApplyAsync(connection, "portal", from: 28);
            await using var db = new PortalDbContext(new DbContextOptionsBuilder<PortalDbContext>().UseNpgsql(connection).Options);
            await check(db, connection);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
