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
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The upgrade that gave organizations a row for each trust domain in place of one list of names, over a database
/// as it was before it: what each list becomes, and what the portal makes of the rows when it next starts.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class OrganizationTrustDomainUpgradeTests(PortalApp app)
{
    [Fact]
    public async Task EachNameInAnOrganizationsOldList_BecomesARow_ThatThenGetsItsId()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.Factory.Services.GetRequiredService<IConfiguration>().GetConnectionString("PortalDb")!;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "portal", to: 21);
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO portal."Organizations" ("Name", "AuthorizedTrustDomains", "Enabled", "CreatedAt") VALUES
                    ('Listed', 'A; b ;;A', TRUE, '2026-01-02T03:04:05Z'),
                    ('One', 'Only one', TRUE, '2026-01-02T03:04:05Z'),
                    ('Blank', ' ; ;', TRUE, '2026-01-02T03:04:05Z'),
                    ('Empty', '', TRUE, '2026-01-02T03:04:05Z'),
                    ('None', NULL, TRUE, '2026-01-02T03:04:05Z');
                """);

            await FlywaySchema.ApplyAsync(before, "portal", from: 22);

            await using var db = new PortalDbContext(new DbContextOptionsBuilder<PortalDbContext>().UseNpgsql(before).Options);
            (await RowsAsync(db)).ShouldBe([("Listed", "A", null), ("Listed", "b", null), ("One", "Only one", null)], ignoreOrder: true);
            (await db.OrganizationTrustDomains.Select(t => t.CreatedAt).Distinct().SingleAsync())
                .ShouldBe(new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc));
            // Every organization is still there, list or no list.
            (await db.Organizations.CountAsync()).ShouldBe(5);

            (await ReferenceIds.FillAsync(db, new CatalogResponse
            {
                TrustDomains =
                [
                    new CatalogTrustDomain { Id = "td_a", Name = "A", Enabled = true },
                    new CatalogTrustDomain { Id = "td_b", Name = "B", Enabled = true },
                ],
            })).ShouldBe((2, 1));
            (await RowsAsync(db)).ShouldBe([("Listed", "A", "td_a"), ("Listed", "b", "td_b"), ("One", "Only one", null)], ignoreOrder: true);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }

    private static async Task<List<(string Organization, string Name, string? TrustDomainId)>> RowsAsync(PortalDbContext db) =>
        [.. (await db.OrganizationTrustDomains.AsNoTracking()
            .Select(t => new { Organization = t.Organization.Name, t.TrustDomainName, t.TrustDomainId }).ToListAsync())
            .Select(t => (t.Organization, t.TrustDomainName, t.TrustDomainId))];
}
