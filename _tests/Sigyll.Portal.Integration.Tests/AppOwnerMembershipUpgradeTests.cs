#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The upgrade since which an app is given certificates only while its owner is a member of its organization, over a
/// database as it was before it: each app that already acts for one keeps doing so, because its owner is made a member.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class AppOwnerMembershipUpgradeTests(PortalApp app)
{
    [Fact]
    public async Task TheOwnerOfEachAppWithAnOrganization_IsAMemberOfItOnce_AndNobodyElseIsAdded()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.OwnerConnectionString;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "portal", to: 29);
            // 'outside' owns two apps of the clinic and one of the laboratory and is in neither; 'member' is in the
            // clinic already, as an admin of it; 'alone' owns an app that acts for none.
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO portal."AspNetUsers" ("Id", "ProofingStatus", "EmailConfirmed", "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled", "AccessFailedCount")
                    SELECT id, 0, TRUE, FALSE, FALSE, FALSE, 0 FROM unnest(ARRAY['outside', 'member', 'alone']) AS id;
                INSERT INTO portal."Organizations" ("Name", "Enabled", "CreatedAt") VALUES
                    ('Clinic', TRUE, '2026-01-02T03:04:05Z'), ('Laboratory', FALSE, '2026-01-02T03:04:05Z');
                INSERT INTO portal."OrganizationMemberships" ("OrganizationId", "UserId", "Role", "CreatedAt")
                    SELECT "Id", 'member', 1, '2026-01-02T03:04:05Z' FROM portal."Organizations" WHERE "Name" = 'Clinic';
                INSERT INTO portal."ApiClients" ("ClientId", "Name", "OwnerUserId", "Status", "CreatedAt", "UpdatedAt", "OrganizationId")
                    SELECT a.client, a.client, a.owner, 1, '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z', o."Id"
                    FROM (VALUES ('api-one', 'outside', 'Clinic'), ('api-two', 'outside', 'Clinic'), ('api-three', 'outside', 'Laboratory'),
                                 ('api-four', 'member', 'Clinic'), ('api-five', 'alone', NULL)) AS a (client, owner, organization)
                    LEFT JOIN portal."Organizations" AS o ON o."Name" = a.organization;
                """);

            await FlywaySchema.ApplyAsync(before, "portal", from: 30, to: 30);

            await using var db = new PortalDbContext(new DbContextOptionsBuilder<PortalDbContext>().UseNpgsql(before).Options);
            var members = await db.OrganizationMemberships.AsNoTracking()
                .Select(m => new { Organization = m.Organization.Name, m.UserId, m.Role, m.CreatedAt }).ToListAsync();
            members.Select(m => (m.Organization, m.UserId, m.Role)).ShouldBe(
            [
                ("Clinic", "member", MembershipRole.Admin),
                ("Clinic", "outside", MembershipRole.Member),
                ("Laboratory", "outside", MembershipRole.Member),
            ], ignoreOrder: true);
            // The membership there was is the one there is.
            members.Single(m => m.UserId == "member").CreatedAt.ShouldBe(new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc));

            // No app changed what it acts for.
            (await db.ApiClients.AsNoTracking().Select(c => new { c.ClientId, Organization = c.Organization == null ? null : c.Organization.Name }).ToListAsync())
                .Select(c => (c.ClientId, c.Organization)).ShouldBe(
                [
                    ("api-one", "Clinic"), ("api-two", "Clinic"), ("api-three", "Laboratory"), ("api-four", "Clinic"), ("api-five", null),
                ], ignoreOrder: true);
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
