#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Aspire.Hosting.ApplicationModel;
using Npgsql;

namespace Sigyll.AppHost;

/// <summary>
/// Gives an app a PostgreSQL role of its own. Flyway signs in as <c>postgres</c> and owns the tables; the app signs
/// in as a role that can read and write rows and owns nothing, so it can't switch off what keeps the audit trail
/// append-only.
/// </summary>
/// <remarks>
/// The role is made in the running server, each time the database becomes ready and before Flyway starts, so the
/// description of the PostgreSQL container, which other AppHosts may share, stays as it was. Its password is made by
/// Aspire on the first run and kept in this AppHost's user secrets, as the <c>postgres</c> one is, and is set
/// again on each start.
/// </remarks>
internal static class AppDatabaseRole
{
    /// <summary>Makes sure <paramref name="role"/> exists for <paramref name="database"/> and returns the app's connection string.</summary>
    public static ReferenceExpression Add(
        IDistributedApplicationBuilder builder, IResourceBuilder<PostgresDatabaseResource> database, string role)
    {
        var password = builder.AddParameter($"{role.Replace('_', '-')}-password",
            new GenerateParameterDefault { MinLength = 22, Special = false }, secret: true, persist: true);
        var scriptPath = Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..", "dist", "AlloyDB", "app_role.sql"));

        // What waits for the database (Flyway, and through it the app) waits for this too.
        builder.Eventing.Subscribe<ResourceReadyEvent>(database.Resource, async (_, ct) =>
        {
            var owner = await database.Resource.ConnectionStringExpression.GetValueAsync(ct);
            await EnsureAsync(owner!, role, (await password.Resource.GetValueAsync(ct))!, await File.ReadAllTextAsync(scriptPath, ct), ct);
        });

        var server = database.Resource.Parent;
        return ReferenceExpression.Create(
            $"Host={server.Host};Port={server.Port};Username={role};Password={password.Resource};Database={database.Resource.DatabaseName}");
    }

    /// <summary>
    /// Creates the login role or sets its password again, and runs dist/AlloyDB/app_role.sql, which grants it what
    /// it needs, in a database migrated long ago as in a new one.
    /// </summary>
    internal static async Task EnsureAsync(string ownerConnectionString, string role, string password, string script, CancellationToken ct)
    {
        await using var connection = new NpgsqlConnection(ownerConnectionString);
        await connection.OpenAsync(ct);

        // CREATE ROLE takes no parameters, so the server quotes the name and the password itself.
        string statement;
        await using (var quote = new NpgsqlCommand(
            """
            SELECT format(CASE WHEN EXISTS (SELECT FROM pg_roles WHERE rolname = $1)
                               THEN 'ALTER ROLE %I LOGIN PASSWORD %L' ELSE 'CREATE ROLE %I LOGIN PASSWORD %L' END, $1, $2)
            """, connection))
        {
            quote.Parameters.Add(new NpgsqlParameter<string> { TypedValue = role });
            quote.Parameters.Add(new NpgsqlParameter<string> { TypedValue = password });
            statement = (string)(await quote.ExecuteScalarAsync(ct))!;
        }
        await using (var create = new NpgsqlCommand(statement, connection))
            await create.ExecuteNonQueryAsync(ct);

        await using (var name = new NpgsqlCommand("SELECT set_config('sigyll.app_role', $1, false)", connection))
        {
            name.Parameters.Add(new NpgsqlParameter<string> { TypedValue = role });
            await name.ExecuteNonQueryAsync(ct);
        }
        await using var grant = new NpgsqlCommand(script, connection);
        await grant.ExecuteNonQueryAsync(ct);
    }
}
