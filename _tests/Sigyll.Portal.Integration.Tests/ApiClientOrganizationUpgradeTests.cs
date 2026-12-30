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
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The upgrade that lets an app act for an organization, over a database as it was before it: the apps there act
/// for none, and one that is given an organization outlives it.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class ApiClientOrganizationUpgradeTests(PortalApp app)
{
    [Fact]
    public async Task AnAppFromBefore_ActsForNoOrganization_AndStaysWhenTheOneItIsGivenIsDeleted()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.Factory.Services.GetRequiredService<IConfiguration>().GetConnectionString("PortalDb")!;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "portal", to: 22);
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO portal."AspNetUsers" ("Id", "ProofingStatus", "EmailConfirmed", "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled", "AccessFailedCount")
                    VALUES ('owner', 0, TRUE, FALSE, FALSE, FALSE, 0);
                INSERT INTO portal."Organizations" ("Name", "Enabled", "CreatedAt") VALUES ('Clinic', TRUE, '2026-01-02T03:04:05Z');
                INSERT INTO portal."OrganizationExchangePurposes" ("OrganizationId", "Code", "ApprovedBy", "ApprovedAt")
                    SELECT "Id", 'T-TRTMNT', 'ra', '2026-01-02T03:04:05Z' FROM portal."Organizations";
                INSERT INTO portal."ApiClients" ("ClientId", "Name", "OwnerUserId", "Status", "CreatedAt", "UpdatedAt") VALUES
                    ('api-one', 'One', 'owner', 1, '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z'),
                    ('api-two', 'Two', 'owner', 0, '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z');
                """);

            await FlywaySchema.ApplyAsync(before, "portal", from: 23);

            await using var db = new PortalDbContext(new DbContextOptionsBuilder<PortalDbContext>().UseNpgsql(before).Options);
            (await AppsAsync(db)).ShouldBe([("api-one", null), ("api-two", null)]);

            var clinic = await db.Organizations.SingleAsync();
            await db.ApiClients.Where(c => c.ClientId == "api-one").ExecuteUpdateAsync(set => set.SetProperty(c => c.OrganizationId, clinic.Id));
            (await AppsAsync(db)).ShouldBe([("api-one", clinic.Id), ("api-two", null)]);
            (await ApiClientService.AuthorizedExchangePurposesAsync(db, clinic.Id)).ShouldBe(["T-TRTMNT"]);
            // The database holds it to an organization there is.
            await Should.ThrowAsync<PostgresException>(() => db.ApiClients.ExecuteUpdateAsync(set => set.SetProperty(c => c.OrganizationId, clinic.Id + 1)));

            await db.Organizations.Where(o => o.Id == clinic.Id).ExecuteDeleteAsync();
            (await AppsAsync(db)).ShouldBe([("api-one", null), ("api-two", null)]);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }

    private static async Task<List<(string ClientId, int? OrganizationId)>> AppsAsync(PortalDbContext db) =>
        [.. (await db.ApiClients.AsNoTracking().OrderBy(c => c.ClientId).Select(c => new { c.ClientId, c.OrganizationId }).ToListAsync())
            .Select(c => (c.ClientId, c.OrganizationId))];
}
