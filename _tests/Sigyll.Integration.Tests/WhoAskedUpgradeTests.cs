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
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Tests;

namespace Sigyll.Integration.Tests;

/// <summary>
/// The upgrade that has the CA keep who asked for a certificate, over a database whose certificates were issued
/// before: each keeps what it had and names no person, and is found and shown by what the portal says afterwards.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class WhoAskedUpgradeTests(SigyllApp app)
{
    [Fact]
    public async Task CertificatesFromBefore_KeepWhatTheyHad_AndNameNoPerson()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.OwnerConnectionString;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "sigil", to: 44);
            await using (var db = new SigyllDbContext(new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(before).Options))
            {
                db.TrustDomains.Add(new TrustDomain { Name = "Lab" });
                await db.SaveChangesAsync();
            }
            // In SQL: the model has the new columns already, and this database does not.
            await FlywaySchema.ExecuteAsync(before,
                """
                INSERT INTO sigil."CaCertificates" ("TrustDomainId", "Name", "Subject", "X509CertificatePem", "Thumbprint", "SerialNumber",
                        "KeyAlgorithm", "KeySize", "NotBefore", "NotAfter", "CertSecurityLevel", "IsRevoked", "RevocationReason", "Version", "Enabled", "AutoRenew", "IsArchived", "CreatedAt")
                    SELECT t."Id", 'CA', 'CN=CA', 'pem', 'CA', '01', 'RSA', 2048, now(), now() + INTERVAL '900 days', 0, false, 0, 1, true, true, false, now()
                    FROM sigil."TrustDomains" t;
                INSERT INTO sigil."IssuedCertificates" ("IssuingCaCertificateId", "Name", "Subject", "X509CertificatePem", "Thumbprint", "SerialNumber",
                        "KeyAlgorithm", "KeySize", "NotBefore", "NotAfter", "CertSecurityLevel", "IsRevoked", "RevocationReason", "Version", "Enabled", "AutoRenew", "IsArchived", "CreatedAt",
                        "IssuedThroughRa", "ApiClientId", "RaOrganizationId")
                    SELECT c."Id", v.name, 'CN=x', 'pem', v.name, v.name, 'RSA', 2048, now(), now() + INTERVAL '200 days', 0, false, 0, 1, true, true, false, now(),
                        v.portal, v.client, v.organization
                    FROM sigil."CaCertificates" c, (VALUES
                        ('app', true, 'api-1', 'org_1'), ('person', true, NULL, NULL), ('operator', false, NULL, NULL)) v (name, portal, client, organization);
                """);

            await FlywaySchema.ApplyAsync(before, "sigil", from: 45);

            var options = new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(before).Options;
            await using (var after = new SigyllDbContext(options))
            {
                var kept = await after.IssuedCertificates.ToDictionaryAsync(c => c.Name,
                    c => (c.IssuedThroughRa, c.ApiClientId, c.RaOrganizationId, c.RaRequesterId, c.RaRequestedFor));
                kept["app"].ShouldBe((true, "api-1", "org_1", null, null));
                kept["person"].ShouldBe((true, null, null, null, null));
                kept["operator"].ShouldBe((false, null, null, null, null));
                (await after.RaParties.AnyAsync()).ShouldBeFalse();

                // The portal then names what it has: one row for each id of a kind.
                after.RaParties.AddRange(Party(RaPartyKind.ApiClient, "api-1", "App", "user-1"), Party(RaPartyKind.Person, "user-1", "ada@example.test"),
                    Party(RaPartyKind.Organization, "user-1", "Another kind"));
                await after.SaveChangesAsync();
                after.RaParties.Add(Party(RaPartyKind.Person, "user-1", "twice@example.test"));
                await Should.ThrowAsync<DbUpdateException>(() => after.SaveChangesAsync());
            }

            var viewer = new OperatorContext();
            viewer.RunAs(OperatorIdentity.System("test", Permission.View));
            var search = new CertificateSearchService(new Databases(options), viewer);
            var origins = (await search.SearchAsync(new CertificateSearchQuery())).Rows.ToDictionary(r => r.Name, r => r.Origin);
            origins["app"].ShouldBe(new CertificateOrigin(true, new("user-1", "ada@example.test"), true, new("api-1", "App"), new("org_1", null), null));
            origins["person"].ShouldBe(new CertificateOrigin(true, null, false, null, null, null));
            origins["operator"].ShouldBe(CertificateOrigin.Operator);
            (await search.SearchAsync(new CertificateSearchQuery { PersonId = "user-1" })).Rows.ShouldHaveSingleItem().Name.ShouldBe("app");
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }

    private static RaParty Party(RaPartyKind kind, string id, string name, string? owner = null) =>
        new() { Kind = kind, PartyId = id, Name = name, OwnerPartyId = owner, UpdatedAt = DateTime.UtcNow };

    private sealed class Databases(DbContextOptions<SigyllDbContext> options) : IDbContextFactory<SigyllDbContext>
    {
        public SigyllDbContext CreateDbContext() => new(options);
    }
}
