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

namespace Sigyll.Common.Data;

public static class PostgresConnectionString
{
    /// <summary>
    /// The connection string with GSS (Kerberos) encryption turned off, unless it sets that itself. The driver
    /// otherwise asks for it on every new connection; Sigyll never uses Kerberos, and on a Linux image without
    /// the Kerberos library each attempt writes "libgssapi_krb5.so.2: cannot open shared object file" to the log.
    /// TLS to the database is a different setting (SSL Mode) and is not touched.
    /// </summary>
    public static string? WithoutGssEncryption(string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString)) return connectionString;

        if (SetsGssEncryption(connectionString)) return connectionString;

        var builder = new NpgsqlConnectionStringBuilder(connectionString);
        builder.GssEncryptionMode = GssEncryptionMode.Disable;
        return builder.ConnectionString;
    }

    /// <summary>
    /// Whether the text itself names the setting, spelled "GSS Encryption Mode" or "GssEncryptionMode". The driver's
    /// own builder can't say: it answers yes for every keyword it knows, set or not.
    /// </summary>
    private static bool SetsGssEncryption(string connectionString)
    {
        var asWritten = new System.Data.Common.DbConnectionStringBuilder { ConnectionString = connectionString };
        return asWritten.Keys.Cast<string>()
            .Any(key => key.Replace(" ", "").Equals("GssEncryptionMode", StringComparison.OrdinalIgnoreCase));
    }
}
