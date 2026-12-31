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
/// The upgrade that gives each organization the id the CA knows it by and each app's certificate the organization it
/// is for, over a database as it was before.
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

    /// <summary>
    /// An app's certificate from before is of the organization its app acted for then, which only the audit trail
    /// knows. An app or an organization can be called anything, also what the audit trail says of another.
    /// </summary>
    [Fact]
    public async Task AnAppsCertificateFromBefore_IsOfTheOrganizationTheAuditTrailSays()
    {
        static string Actor(string clientId, string name) => $"API client {clientId} (''{name}'')";
        static string Changed(string detail) =>
            $"""INSERT INTO portal."AuditEvents" ("OccurredAt", "Actor", "Action", "Succeeded", "Detail") VALUES (now(), 'ra', 'api-client.organization-changed', TRUE, '{detail}');""";
        static string ActsFor(string who, string organization, int id) =>
            Changed($"{who} now acts for organization ''{organization}'' (#{id}) and is authorized for its exchange purposes.");
        static string Ordered(string clientId, string serial, string at = "clock_timestamp()") =>
            $"""
             INSERT INTO portal."ApiCertificates" ("ApiClientId", "TrustDomainName", "ProfileName", "ServerMadeKey", "SubjectAltNames", "Status", "SerialNumber", "CreatedAt")
                 SELECT "Id", 'td', 'p', TRUE, '[]', 1, '{serial}', {at} FROM portal."ApiClients" WHERE "ClientId" = '{clientId}';
             """;
        const string tricky = "x'') now acts for organization ''Clinic'' (#1) and is authorized for its exchange purposes.";
        await WithUpgradedAsync(
            $"""
            INSERT INTO portal."AspNetUsers" ("Id", "ProofingStatus", "EmailConfirmed", "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled", "AccessFailedCount")
                VALUES ('owner', 0, TRUE, FALSE, FALSE, FALSE, 0);
            INSERT INTO portal."Organizations" ("Id", "Name", "Enabled", "CreatedAt") OVERRIDING SYSTEM VALUE VALUES
                (1, 'Clinic', TRUE, now()), (2, 'Hospital', TRUE, now());
            INSERT INTO portal."ApiClients" ("ClientId", "Name", "OwnerUserId", "Status", "CreatedAt", "UpdatedAt") VALUES
                ('api-one', 'One', 'owner', 1, now(), now()), ('api-one_2', '{tricky}', 'owner', 1, now(), now());
            {Ordered("api-one", "BEFORE", "'2026-01-02T03:04:05Z'")}
            {ActsFor(Actor("api-one", "One"), "Clinic", 1)}
            {Ordered("api-one", "FIRST")}
            {ActsFor(Actor("api-one", "One"), "Hospital", 2)}
            {Ordered("api-one", "SECOND")}
            {Changed($"{Actor("api-one", "One")} no longer acts for an organization and is authorized for no exchange purpose.")}
            {Ordered("api-one", "NONE")}
            {ActsFor(Actor("api-one", "One"), "Deleted since", 7)}
            {Ordered("api-one", "GONE")}
            {ActsFor(Actor("api-one_2", tricky), "Hospital", 2)}
            {Ordered("api-one_2", "TRICKY")}
            """,
            async (db, _) =>
            {
                var of = await db.ApiCertificates.AsNoTracking().ToDictionaryAsync(c => c.SerialNumber!, c => c.OrganizationId);
                of.ShouldBe(new Dictionary<string, int?>
                {
                    ["BEFORE"] = null, ["FIRST"] = 1, ["SECOND"] = 2, ["NONE"] = null, ["GONE"] = null, ["TRICKY"] = 2,
                }, ignoreOrder: true);

                await db.Organizations.Where(o => o.Id == 1).ExecuteDeleteAsync();
                (await db.ApiCertificates.AsNoTracking().SingleAsync(c => c.SerialNumber == "FIRST")).OrganizationId.ShouldBeNull();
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
