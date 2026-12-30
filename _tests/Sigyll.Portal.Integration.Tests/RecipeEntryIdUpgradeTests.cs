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
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The upgrade that lets a certificate say which entry of a recipe it was made from by id, over a database as it
/// was before it: the certificates there keep their label and have no id, for a recipe's and for one on its own.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class RecipeEntryIdUpgradeTests(PortalApp app)
{
    [Fact]
    public async Task ACertificateFromBefore_KeepsItsLabel_AndHasNoEntryId()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.Factory.Services.GetRequiredService<IConfiguration>().GetConnectionString("PortalDb")!;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "portal", to: 23);
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO portal."AspNetUsers" ("Id", "ProofingStatus", "EmailConfirmed", "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled", "AccessFailedCount")
                    VALUES ('owner', 0, TRUE, FALSE, FALSE, FALSE, 0);
                INSERT INTO portal."ApiClients" ("ClientId", "Name", "OwnerUserId", "Status", "CreatedAt", "UpdatedAt")
                    VALUES ('api-one', 'One', 'owner', 1, '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z');
                INSERT INTO portal."ApiRecipeRuns" ("ApiClientId", "TrustDomainName", "RecipeName", "Status", "Asked", "Made", "CreatedAt")
                    SELECT "Id", 'Labs', 'Client suite', 1, 1, 1, '2026-01-02T03:04:05Z' FROM portal."ApiClients";
                INSERT INTO portal."ApiCertificates" ("ApiClientId", "TrustDomainName", "ProfileName", "ServerMadeKey", "SubjectAltNames", "Status", "CreatedAt", "RecipeRunId", "RecipeLabel")
                    SELECT "ApiClientId", 'Labs', 'Client', TRUE, '[]', 1, now(), "Id", 'good-ec' FROM portal."ApiRecipeRuns"
                    UNION ALL
                    SELECT "Id", 'Labs', 'Client', TRUE, '[]', 1, now(), NULL, NULL FROM portal."ApiClients";
                """);

            await FlywaySchema.ApplyAsync(before, "portal", from: 24);

            await using var db = new PortalDbContext(new DbContextOptionsBuilder<PortalDbContext>().UseNpgsql(before).Options);
            var certificates = await db.ApiCertificates.OrderBy(c => c.Id).ToListAsync();
            certificates.Select(c => (c.RecipeLabel, c.RecipeEntryId)).ShouldBe([("good-ec", null), (null, null)], ignoreOrder: true);

            // One made from here on has room for the id the CA gives.
            certificates[0].RecipeEntryId = "rce_" + new string('a', 32);
            await db.SaveChangesAsync();
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
