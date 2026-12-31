#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Npgsql;
using Sigyll.Tests;

namespace Sigyll.Portal.Integration.Tests;

/// <summary>
/// The portal keeps an audit trail of its own, and holds to the same rule as the CA: the role it signs in to
/// PostgreSQL as can't switch off what keeps the trail append-only.
/// </summary>
[Collection(PortalAppCollection.Name)]
public class AuditTrailRoleTests(PortalApp app)
{
    private static string AppConnectionString => Environment.GetEnvironmentVariable("ConnectionStrings__PortalDb")!;

    [Theory]
    [InlineData("""ALTER TABLE portal."AuditEvents" DISABLE TRIGGER audit_events_append_only""")]
    [InlineData("""DROP TABLE portal."AuditEvents" """)]
    [InlineData("""UPDATE portal."AuditEvents" SET "Detail" = 'changed' """)]
    [InlineData("""DELETE FROM portal."AuditEvents" """)]
    [InlineData("""TRUNCATE portal."AuditEvents" """)]
    public async Task ThePortalsRole_CanNotSwitchTheProtectionOff_NorChangeARow(string sql)
    {
        await using var connection = new NpgsqlConnection(AppConnectionString);
        await connection.OpenAsync();
        await using var transaction = await connection.BeginTransactionAsync();   // never committed, should one get through

        var refused = await Should.ThrowAsync<PostgresException>(() => new NpgsqlCommand(sql, connection, transaction).ExecuteNonQueryAsync());

        refused.SqlState.ShouldBe(PostgresErrorCodes.InsufficientPrivilege);
        refused.MessageText.ShouldNotStartWith("The audit trail is append-only");   // stopped by its privileges, not only the trigger
    }

    [Fact]
    public async Task ARow_GetsItsNumberFromTheDatabase_AndNotFromWhoeverWritesIt()
    {
        var refused = await Should.ThrowAsync<PostgresException>(() => FlywaySchema.ExecuteAsync(AppConnectionString,
            """
            INSERT INTO portal."AuditEvents" ("Id", "OccurredAt", "Actor", "Action", "Succeeded")
            VALUES (-1, now(), 'test', 'test.role', true)
            """));

        refused.SqlState.ShouldBe("428C9");   // generated_always
    }

    [Fact]
    public async Task AsTheOwner_ThePortalDoesNotStart_AndSaysWhy()
    {
        await using var portal = LinuxContainer.Create(LinuxContainer.OpenSsl35, "Sigyll.Portal.dll", "PortalDb", app.OwnerConnectionString,
            ("KeyProtection__MasterKey", PortalApp.MasterKey), ("Portal__PublicUrl", "https://localhost"));

        var log = await LinuxContainer.RunAsync(portal);

        log.ShouldContain("is a superuser, so it could change or erase the audit trail");
        log.ShouldNotContain("Application started.");
    }
}
