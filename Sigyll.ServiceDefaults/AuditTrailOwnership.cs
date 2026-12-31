#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Data;
using System.Data.Common;
using Microsoft.Extensions.Logging;

namespace Sigyll.ServiceDefaults;

/// <summary>
/// Whether the role an app signs in to PostgreSQL as could switch off what keeps its audit trail append-only. The
/// triggers on <c>AuditEvents</c> stop everyone except the table's owner and a superuser, who can disable or
/// replace them, so the app has to sign in as neither (dist/AlloyDB/README.md, "The app's database role").
/// </summary>
public static class AuditTrailOwnership
{
    // session_user is the role that signed in: SET ROLE to a lesser one can be undone, so it does not count.
    // A schema's owner can drop any table in it, and the trigger function's owner can replace what it does.
    private const string Sql =
        """
        SELECT session_user::TEXT,
               (SELECT rolsuper FROM pg_roles WHERE rolname = session_user),
               pg_has_role(session_user, c.relowner, 'MEMBER'),
               pg_has_role(session_user, n.nspowner, 'MEMBER'),
               COALESCE((SELECT bool_or(pg_has_role(session_user, p.proowner, 'MEMBER')) FROM pg_trigger t
                         JOIN pg_proc p ON p.oid = t.tgfoid WHERE t.tgrelid = c.oid AND NOT t.tgisinternal), FALSE)
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = @schema AND c.relname = 'AuditEvents' AND c.relkind IN ('r', 'p')
        """;

    /// <summary>
    /// Refuses to start when the app's role could switch the audit trail's protection off; in Development it logs
    /// a warning and goes on.
    /// </summary>
    public static async Task EnforceAsync(DbConnection connection, string schema, bool isDevelopment, ILogger logger)
    {
        if (await ProblemAsync(connection, schema) is not { } problem)
            return;
        if (!isDevelopment)
            throw new InvalidOperationException(problem);
        logger.LogWarning("{Problem} Outside Development this stops the start.", problem);
    }

    /// <summary>What is wrong with the role, or null when it can only add to the audit trail and read it.</summary>
    public static async Task<string?> ProblemAsync(DbConnection connection, string schema)
    {
        var wasClosed = connection.State == ConnectionState.Closed;
        if (wasClosed)
            await connection.OpenAsync();
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = Sql;
            var parameter = command.CreateParameter();
            parameter.ParameterName = "schema";
            parameter.Value = schema;
            command.Parameters.Add(parameter);

            await using var reader = await command.ExecuteReaderAsync();
            if (!await reader.ReadAsync())
                return $"The audit trail's table, {schema}.\"AuditEvents\", is not in the database. Run the Flyway migrations first.";

            var why = reader.GetBoolean(1) ? "is a superuser"
                : reader.GetBoolean(2) ? "owns the audit trail's table"
                : reader.GetBoolean(3) ? $"owns the schema {schema}, which holds the audit trail"
                : reader.GetBoolean(4) ? "owns the function that protects the audit trail"
                : null;
            return why is null ? null
                : $"The database role '{reader.GetString(0)}' {why}, so it could change or erase the audit trail. " +
                  "Run Flyway as the owner and this app as a role that owns nothing: dist/AlloyDB/README.md, \"The app's database role\".";
        }
        finally
        {
            if (wasClosed)
                await connection.CloseAsync();
        }
    }
}
