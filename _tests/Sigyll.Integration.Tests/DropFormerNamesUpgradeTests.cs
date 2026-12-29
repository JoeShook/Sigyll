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
using Sigyll.Common.Services;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The upgrade that drops the lists of names renamed trust domains and recipes had, over a database that has some:
/// the things themselves and their ids stay, and a merged profile's id still leads to the profile that stayed.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class DropFormerNamesUpgradeTests(SigyllApp app)
{
    [Fact]
    public async Task ADatabaseWithNamesThingsHad_LosesTheLists_AndKeepsTheThingsAndTheirIds()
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
            await FlywaySchema.ApplyAsync(before, "sigil", to: 33);
            // In SQL: the model has columns of later versions, which this database does not have yet.
            const string trustDomainId = "td_labs";
            await FlywaySchema.ExecuteAsync(before,
                $"""
                INSERT INTO sigil."TrustDomains" ("PublicId", "Name", "Enabled", "CreatedAt", "CrlValidityDays")
                    VALUES ('{trustDomainId}', 'Labs', TRUE, now(), 7);
                """);
            string recipeId, profileId;
            await using (var db = Context(before))
            {
                var recipe = new CertificateRecipe { Name = "Client suite" };
                var profile = new CertificateProfile { Name = "Client", CertificateType = CertificateType.EndEntityClient };
                db.AddRange(recipe, profile);
                await db.SaveChangesAsync();
                (recipeId, profileId) = (recipe.PublicId, profile.PublicId);
            }
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO sigil."TrustDomainFormerNames" ("Name", "TrustDomainId", "RenamedAt")
                    SELECT 'Labs (old)', "Id", now() FROM sigil."TrustDomains";
                INSERT INTO sigil."CertificateRecipeFormerNames" ("Name", "CertificateRecipeId", "RenamedAt")
                    SELECT 'Client set', "Id", now() FROM sigil."CertificateRecipes";
                INSERT INTO sigil."CertificateProfileFormerNames" ("Name", "PublicId", "CertificateProfileId", "MergedAt")
                    SELECT 'Client (old)', 'prof_merged', "Id", now() FROM sigil."CertificateProfiles" WHERE "Name" = 'Client';
                """);

            await FlywaySchema.ApplyAsync(before, "sigil", from: 34);

            await using var after = Context(before);
            (await after.Database.SqlQuery<string>(
                    $"SELECT table_name::TEXT AS \"Value\" FROM information_schema.tables WHERE table_schema = 'sigil' AND table_name LIKE '%FormerNames'").ToListAsync())
                .ShouldBe(["CertificateProfileFormerNames"]);
            (await after.TrustDomains.SingleAsync()).PublicId.ShouldBe(trustDomainId);
            (await after.CertificateRecipes.SingleAsync()).PublicId.ShouldBe(recipeId);
            (await CertificateProfileNames.FindAsync(after, "prof_merged")).ShouldNotBeNull().PublicId.ShouldBe(profileId);

            // A second profile of the merged one's name can be merged away too; an id still leads to one place only.
            var stayed = await after.CertificateProfiles.SingleAsync(p => p.PublicId == profileId);
            after.CertificateProfileFormerNames.Add(new CertificateProfileFormerName { Name = "Client (old)", PublicId = "prof_merged-later", CertificateProfileId = stayed.Id });
            await after.SaveChangesAsync();
            after.CertificateProfileFormerNames.Add(new CertificateProfileFormerName { Name = "Another", PublicId = "prof_merged", CertificateProfileId = stayed.Id });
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
