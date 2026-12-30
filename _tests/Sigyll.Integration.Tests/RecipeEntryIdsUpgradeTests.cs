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
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The upgrade that gives each entry of a recipe an id, over a database that has recipes: every entry there gets
/// one of its own, nothing else about it changes, and from then on the database holds every entry to having one.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class RecipeEntryIdsUpgradeTests(SigyllApp app)
{
    [Fact]
    public async Task EntriesFromBefore_EachGetAnIdOfTheirOwn_AndAreOtherwiseAsTheyWere()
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
            await FlywaySchema.ApplyAsync(before, "sigil", to: 35);
            await using (var db = Context(before))
            {
                db.AddRange(new CertificateRecipe { Name = "Client suite" }, new CertificateRecipe { Name = "Server suite" },
                    new CertificateProfile { Name = "Client", CertificateType = CertificateType.EndEntityClient });
                await db.SaveChangesAsync();
            }
            // In SQL: the model has the id already, and this database does not. The two recipes use the same labels.
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO sigil."CertificateRecipeEntries" ("CertificateRecipeId", "Position", "Label", "CertificateProfileId", "KeyAlgorithm")
                    SELECT r."Id", n, 'entry-' || n, p."Id", 'ECDSA-P256'
                    FROM sigil."CertificateRecipes" r, sigil."CertificateProfiles" p, generate_series(0, 2) n WHERE p."Name" = 'Client';
                """);

            await FlywaySchema.ApplyAsync(before, "sigil", from: 36);

            await using var after = Context(before);
            var entries = await after.CertificateRecipeEntries.OrderBy(e => e.CertificateRecipe.Name).ThenBy(e => e.Position).ToListAsync();
            entries.Select(e => e.Label).ShouldBe(["entry-0", "entry-1", "entry-2", "entry-0", "entry-1", "entry-2"]);
            entries.Select(e => e.PublicId).ShouldBeUnique();
            foreach (var entry in entries)
                entry.PublicId.ShouldMatch("^rce_[0-9a-f]{32}$");

            // No entry without an id, and no id twice, not even in another recipe.
            await Should.ThrowAsync<PostgresException>(() => FlywaySchema.ExecuteAsync(before,
                "UPDATE sigil.\"CertificateRecipeEntries\" SET \"PublicId\" = NULL"));
            entries[0].PublicId = entries[3].PublicId;
            await Should.ThrowAsync<DbUpdateException>(() => after.SaveChangesAsync());
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }

    private static SigyllDbContext Context(string connectionString) =>
        new(new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(connectionString).Options);
}
