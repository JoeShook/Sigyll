#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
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

    /// <summary>
    /// Makes the role an app signs in as with dist/AlloyDB/app_role.sql, as the AppHost does, and returns
    /// <paramref name="ownerConnectionString"/> for that role. The migrations run as the owner; the app must not.
    /// </summary>
    public static async Task<string> CreateAppRoleAsync(string ownerConnectionString, string schema, string role = "app_under_test")
    {
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        await ExecuteAsync(ownerConnectionString, $"CREATE ROLE {role} LOGIN PASSWORD '{password}'");
        await GrantAppRoleAsync(ownerConnectionString, schema, role);
        return new NpgsqlConnectionStringBuilder(ownerConnectionString) { Username = role, Password = password }.ConnectionString;
    }

    /// <summary>Runs dist/AlloyDB/app_role.sql for a role that exists.</summary>
    public static async Task GrantAppRoleAsync(string ownerConnectionString, string schema, string role)
    {
        var script = await File.ReadAllTextAsync(Path.Combine(FindTables(schema), "..", "..", "..", "app_role.sql"));
        await ExecuteAsync(ownerConnectionString, $"SET sigyll.app_role = '{role}'; SET sigyll.schema = '{schema}';\n{script}");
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
