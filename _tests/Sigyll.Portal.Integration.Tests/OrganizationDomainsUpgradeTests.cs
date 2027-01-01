#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sigyll.Portal.Data;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The upgrade that gave organizations a row for each domain in place of one list, over a database as it was
/// before it: what each list becomes.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class OrganizationDomainsUpgradeTests(PortalApp app)
{
    [Fact]
    public async Task EachDomainInAnOrganizationsOldList_BecomesARow_InTheFormItWasComparedIn()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.OwnerConnectionString;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "portal", to: 28);
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO portal."Organizations" ("Name", "ValidatedDomains", "Enabled", "CreatedAt") VALUES
                    ('Listed', 'Scoped.Example.org; *.second.example.net ;;scoped.example.org.', TRUE, '2026-01-02T03:04:05Z'),
                    ('One', 'only.example.org', TRUE, '2026-01-02T03:04:05Z'),
                    ('Blank', ' ; *. ;', TRUE, '2026-01-02T03:04:05Z'),
                    ('Empty', '', TRUE, '2026-01-02T03:04:05Z'),
                    ('None', NULL, TRUE, '2026-01-02T03:04:05Z');
                """);

            await FlywaySchema.ApplyAsync(before, "portal", from: 29);

            await using var db = new PortalDbContext(new DbContextOptionsBuilder<PortalDbContext>().UseNpgsql(before).Options);
            var rows = await db.OrganizationDomains.AsNoTracking()
                .Select(d => new { Organization = d.Organization.Name, d.Domain, d.AddedBy, d.AddedAt }).ToListAsync();
            rows.Select(r => (r.Organization, r.Domain)).ShouldBe(
                [("Listed", "scoped.example.org"), ("Listed", "second.example.net"), ("One", "only.example.org")], ignoreOrder: true);
            rows.ShouldAllBe(r => r.AddedBy == null && r.AddedAt == new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc));
            // Every organization is still there, list or no list.
            (await db.Organizations.CountAsync()).ShouldBe(5);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
