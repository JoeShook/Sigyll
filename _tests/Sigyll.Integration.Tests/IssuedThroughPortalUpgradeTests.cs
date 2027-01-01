#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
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
/// The upgrade that records on a certificate whether the portal asked for it and for which API client, over a
/// database whose certificates were issued before: what the audit trail says of each decides.
/// </summary>
[Collection(SigyllAppCollection.Name)]
public class IssuedThroughPortalUpgradeTests(SigyllApp app)
{
    [Fact]
    public async Task CertificatesFromBefore_AreMarkedAsTheAuditTrailSays()
    {
        // A database of its own beside the shared one, which has every upgrade already.
        var shared = app.OwnerConnectionString;
        var name = $"upgrade_{Guid.NewGuid():N}";
        await FlywaySchema.ExecuteAsync(shared, $"CREATE DATABASE {name}");
        var before = new NpgsqlConnectionStringBuilder(shared) { Database = name, Pooling = false }.ConnectionString;
        try
        {
            await FlywaySchema.ApplyAsync(before, "sigil", to: 38);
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
                    SELECT t."Id", 'CA', 'CN=CA', 'pem', 'CA', '01', 'RSA', 2048, now(), now(), 0, false, 0, 1, true, true, false, now()
                    FROM sigil."TrustDomains" t;
                INSERT INTO sigil."IssuedCertificates" ("IssuingCaCertificateId", "Name", "Subject", "X509CertificatePem", "Thumbprint", "SerialNumber",
                        "KeyAlgorithm", "KeySize", "NotBefore", "NotAfter", "CertSecurityLevel", "IsRevoked", "RevocationReason", "Version", "Enabled", "AutoRenew", "IsArchived", "CreatedAt")
                    SELECT c."Id", n, 'CN=x', 'pem', n, n, 'RSA', 2048, now(), now(), 0, false, 0, 1, true, true, false, now()
                    FROM sigil."CaCertificates" c, unnest(ARRAY['client', 'recipe', 'person', 'operator', 'imported', 'other']) n;
                INSERT INTO sigil."AuditEvents" ("OccurredAt", "Actor", "ActorIsSystem", "Action", "Succeeded", "EntityType", "EntityId", "Thumbprint", "Detail")
                    SELECT now(), a.actor, a.actor = 'ra-client', 'certificate.issued', true, 'IssuedCertificate', i."Id", a.thumbprint, a.detail
                    FROM (VALUES
                        ('client', 'ra-client', 'client', 'Issued from a CSR by CA #1 for API client api-Ab_1 (''for API client api-Zz'') (route api-order)'),
                        ('recipe', 'ra-client', 'recipe', 'Issued from a CSR by CA #12 for API client api-Cd-2, recipe ''Suite'', ''good'' (route recipe)'),
                        ('person', 'ra-client', 'person', 'Issued from a CSR by CA #1 (route portal-request; asked by for API client api-Zz )'),
                        ('operator', 'someone@example.test', 'operator', 'Issued from a CSR by CA #1 (route operator)'),
                        ('other', 'ra-client', 'one deleted since', 'Issued from a CSR by CA #1 for API client api-Ab_1 (''x'')')
                    ) a (certificate, actor, thumbprint, detail)
                    JOIN sigil."IssuedCertificates" i ON i."Name" = a.certificate;
                """);

            await FlywaySchema.ApplyAsync(before, "sigil", from: 39);

            await using var after = new SigyllDbContext(new DbContextOptionsBuilder<SigyllDbContext>().UseNpgsql(before).Options);
            var marked = await after.IssuedCertificates.ToDictionaryAsync(c => c.Name, c => (c.IssuedThroughRa, c.ApiClientId));
            marked["client"].ShouldBe((true, "api-Ab_1"));
            marked["recipe"].ShouldBe((true, "api-Cd-2"));
            marked["person"].ShouldBe((true, null));
            marked["operator"].ShouldBe((false, null));
            marked["imported"].ShouldBe((false, null));
            marked["other"].ShouldBe((false, null));
        }
        finally
        {
            await FlywaySchema.ExecuteAsync(shared, $"DROP DATABASE {name} WITH (FORCE)");
        }
    }
}
