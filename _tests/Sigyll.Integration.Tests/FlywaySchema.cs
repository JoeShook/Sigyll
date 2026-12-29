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

namespace Sigyll.Tests;

/// <summary>Builds a database's schema from its Flyway scripts in dist/AlloyDB, as the AppHost's flyway resources do.</summary>
public static class FlywaySchema
{
    /// <summary>
    /// Runs dist/AlloyDB/<paramref name="schema"/>/<paramref name="schema"/>/tables/V*.sql in version order: all of
    /// them, or those from version <paramref name="from"/> to version <paramref name="to"/>, both included, for a
    /// test that needs the database as it was before one of them.
    /// </summary>
    public static async Task ApplyAsync(string connectionString, string schema, int from = 0, int to = int.MaxValue)
    {
        var scripts = Directory.GetFiles(FindTables(schema), "V*__*.sql")
            .Select(path => (Path: path, Version: int.Parse(Path.GetFileName(path)[1..Path.GetFileName(path).IndexOf("__", StringComparison.Ordinal)])))
            .Where(script => script.Version >= from && script.Version <= to)
            .OrderBy(script => script.Version)
            .Select(script => script.Path);

        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await ExecuteAsync(connection, $"CREATE SCHEMA IF NOT EXISTS {schema}");
        foreach (var script in scripts)
        {
            var sql = (await File.ReadAllTextAsync(script)).Replace("${flyway:defaultSchema}", schema);
            await ExecuteAsync(connection, $"SET search_path TO {schema};\n{sql}");
        }
    }

    /// <summary>The text of one migration, such as <c>V14__passkeys_without_transports.sql</c>.</summary>
    public static Task<string> ReadScriptAsync(string schema, string fileName) =>
        File.ReadAllTextAsync(Path.Combine(FindTables(schema), fileName));

    /// <summary>Runs SQL against the database directly, as someone with database access could.</summary>
    public static async Task ExecuteAsync(string connectionString, string sql)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await ExecuteAsync(connection, sql);
    }

    private static async Task ExecuteAsync(NpgsqlConnection connection, string sql)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    private static string FindTables(string schema)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "dist", "AlloyDB", schema, schema, "tables");
            if (Directory.Exists(candidate))
                return candidate;
        }
        throw new DirectoryNotFoundException($"dist/AlloyDB/{schema}/{schema}/tables not found above the test output.");
    }
}
