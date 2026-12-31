#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Sigyll.ServiceDefaults;

/// <summary>
/// Checks an app's database connection string before the app starts. None is shipped with the apps: a run on its own
/// takes it from user secrets, the AppHost hands it over, and a deployment supplies its own.
/// </summary>
public static class DatabaseConnection
{
    /// <summary>
    /// SHA-256 of the default password earlier releases shipped in their settings files. It is public, so outside
    /// Development a database that still has it is as good as open.
    /// </summary>
    private const string OldDefaultPasswordHash = "E8E53EACD6FF671BFC08391BC78BF364CCAD3EE376ACC8F78715F59A90240F65";

    private static readonly string[] HostKeys = ["host", "server"];
    private static readonly string[] PasswordKeys = ["password", "psw", "pwd"];
    private static readonly string[] OtherSignInKeys = ["passfile", "sslcertificate"];

    /// <summary>
    /// What is wrong with <c>ConnectionStrings:<paramref name="name"/></c>, or null. The answer goes to the log, so it
    /// never repeats any part of the connection string.
    /// <para>
    /// Outside Development it needs a way to sign in: a password, a <c>Passfile</c> or an <c>SSL Certificate</c>. A
    /// server on this machine is excepted: that is how a database proxy beside the app is reached, which signs in as
    /// the app's own service account, and there is no password to give.
    /// </para>
    /// </summary>
    public static string? Problem(string? connectionString, string name, bool development) =>
        Problem(connectionString, name, development, OldDefaultPasswordHash);

    internal static string? Problem(string? connectionString, string name, bool development, string refusedPasswordHash)
    {
        var setting = $"ConnectionStrings:{name}";
        if (string.IsNullOrWhiteSpace(connectionString))
            return $"{setting} is not set. " + HowToSet(name);

        if (Read(connectionString) is not { } values || Value(values, HostKeys) is not { } hosts)
            return $"{setting} is not a connection string that names a server (Host=...). " + HowToSet(name);

        if (development) return null;

        if (Value(values, PasswordKeys) is { } password)
        {
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password)));
            return hash.Equals(refusedPasswordHash, StringComparison.OrdinalIgnoreCase)
                ? $"{setting} still has the default password of earlier releases, which is public. Give the database user a new " +
                  $"password, then set it in the deployment's secret store (ConnectionStrings__{name})."
                : null;
        }

        return Value(values, OtherSignInKeys) is not null || hosts.Split(',').All(IsThisMachine)
            ? null
            : $"{setting} has no password, and its server is on another machine. Supply the whole connection string from the " +
              $"deployment's secret store (ConnectionStrings__{name}), or name a Passfile or an SSL Certificate in it.";
    }

    private static string HowToSet(string name) =>
        $"For a run on its own, set it once in user secrets, in the app's project folder: " +
        $"dotnet user-secrets set \"ConnectionStrings:{name}\" \"Host=<server>;Database=<database>;Username=<user>;Password=<your password>\". " +
        $"A deployment supplies it as ConnectionStrings__{name}. The AppHost sets it by itself.";

    /// <summary>The settings by name, without the spaces a name may be written with; null when it does not read.</summary>
    private static Dictionary<string, string>? Read(string connectionString)
    {
        try
        {
            var written = new DbConnectionStringBuilder { ConnectionString = connectionString };
            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in written.Keys)
                values[key.Replace(" ", "")] = written[key].ToString() ?? "";
            return values;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string? Value(Dictionary<string, string> values, string[] keys) =>
        keys.Select(key => values.GetValueOrDefault(key)).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    /// <summary>Whether one entry of Host, with or without a port, is this machine: loopback, or a socket.</summary>
    private static bool IsThisMachine(string entry)
    {
        var host = entry.Trim();
        if (host.StartsWith('/') || host.StartsWith('@')) return true;
        if (!IPAddress.TryParse(host, out var address) && host.LastIndexOf(':') is > 0 and var port)
        {
            host = host[..port];
            IPAddress.TryParse(host, out address);
        }
        return address is not null ? IPAddress.IsLoopback(address) : host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
    }
}
