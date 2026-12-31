#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Sockets;
using Microsoft.Extensions.Configuration;

namespace Sigyll.AppHost;

/// <summary>
/// An accounts server (an OpenID Connect provider) on the developer's machine, which the portal signs people in
/// through. One for the whole machine: other AppHosts follow the same rule.
/// </summary>
/// <remarks>
/// <para>
/// The rule: when something already accepts a connection on the accounts port, no second accounts server is
/// started and the portal uses that one. Otherwise, when the accounts server's source is beside this repository,
/// it runs here as a project, from source, with its accounts in the <c>accounts</c> database of the shared
/// PostgreSQL. With neither, the portal signs people in itself.
/// </para>
/// <para>
/// A project stops with the AppHost that started it. An AppHost that was using it then has no sign-in until it
/// is restarted, at which point it starts its own.
/// </para>
/// </remarks>
internal static class LocalAccounts
{
    /// <summary>The <c>acr</c> value this accounts server gives a sign-in that used a second step.</summary>
    private const string SecondStepAcr = "urn:securedcontrols:acr:mfa";

    public static void Add<TPortal>(
        IDistributedApplicationBuilder builder,
        IResourceBuilder<PostgresServerResource> postgres,
        IResourceBuilder<TPortal> portal,
        IResourceBuilder<ContainerResource>? mailServer)
        where TPortal : IResourceWithEnvironment, IResourceWithWaitSupport
    {
        var settings = builder.Configuration.GetSection("LocalAccounts");
        var mode = settings["Mode"]?.Trim().ToLowerInvariant() is { Length: > 0 } set ? set : "auto";
        if (mode == "none" || builder.ExecutionContext.IsPublishMode)
            return;

        // The accounts server's own launch profile and development settings use this address.
        var origin = settings["Origin"] ?? "https://accounts.dev.localhost:7300";
        var port = new Uri(origin).Port;

        if (IsAnswering(port))
        {
            Console.WriteLine($"[sigyll] An accounts service already answers on port {port}; the portal signs in through it and none is started here.");
            if (settings["RateLimits"] is { Length: > 0 })
                Console.WriteLine("[sigyll] LocalAccounts:RateLimits has no effect on it: whatever started that accounts service set its limits.");
            PointPortalAt(portal, settings, origin);
            return;
        }

        var repository = Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..",
            settings["Repository"] ?? Path.Combine("..", "securedcontrols-accounts")));
        var project = Path.Combine(repository, "src", "Accounts.Server", "Accounts.Server.csproj");
        if (!File.Exists(project))
        {
            if (mode != "auto")
                throw new InvalidOperationException($"LocalAccounts: nothing answers on port {port} and there is no accounts server source at {repository}.");
            // No accounts server on this machine: the portal signs people in itself, as before.
            return;
        }

        var database = postgres.AddDatabase("accounts-db", databaseName: "accounts");

        // The accounts server's own schema scripts, with the settings its other AppHosts use, so they all keep one
        // history. A database that is up to date is left alone.
        var flyway = builder.AddContainer("accounts-flyway", "flyway/flyway", "11")
            .WithParentRelationship(database)
            .WithBindMount(Path.Combine(repository, "db", "migration"), "/flyway/sql", isReadOnly: true)
            .WithEnvironment("FLYWAY_URL", $"jdbc:postgresql://{postgres.Resource.Name}:5432/accounts")
            .WithEnvironment("FLYWAY_USER", "postgres")
            .WithEnvironment(context => context.EnvironmentVariables["FLYWAY_PASSWORD"] = postgres.Resource.PasswordParameter)
            .WithEnvironment("FLYWAY_LOCATIONS", "filesystem:/flyway/sql")
            .WithEnvironment("FLYWAY_DEFAULT_SCHEMA", "flyway")
            .WithEnvironment("FLYWAY_CONNECT_RETRIES", "10")
            .WithArgs("migrate")
            .WaitFor(database);

        // The first account on a machine that has none, an administrator. Its setup password is made by Aspire on
        // the first run, kept in this AppHost's user secrets and shown under Parameters in the dashboard; the
        // first sign-in replaces it. An account that already exists is left exactly as it is.
        var setupPassword = builder.AddParameter("accounts-setup-password",
            new GenerateParameterDefault { MinLength = 20, Special = false }, secret: true, persist: true);

        var accounts = builder.AddDotnetProject("accounts", project)
            .WithReference(database, connectionName: "Accounts")
            .WithEnvironment("Accounts__BootstrapAdmin__Email", settings["AdminEmail"] ?? "admin@sigyll.dev.localhost")
            .WithEnvironment("Accounts__BootstrapAdmin__Password", setupPassword)
            // On a developer's machine everything comes from one address, so the accounts server's limits on how
            // often an address may sign in, sign up or reset a password would stop ordinary work and repeated
            // test runs. They are off unless a run is there to prove them. The lock after wrong passwords
            // belongs to the account, not the address, and stays on either way.
            .WithEnvironment("RateLimits__Enabled", RateLimitsAreOn(settings) ? "true" : "false")
            .WaitForCompletion(flyway);

        if (mailServer is not null)
        {
            accounts
                .WithEnvironment("Smtp__Host", "localhost")
                .WithEnvironment("Smtp__Port", settings["MailPort"] ?? "1025")
                .WithEnvironment("Smtp__UseTls", "false")
                .WithEnvironment("Smtp__From", settings["MailFrom"] ?? "accounts@accounts.dev.localhost")
                .WaitFor(mailServer);
        }

        PointPortalAt(portal, settings, origin).WaitFor(accounts);
    }

    /// <summary>
    /// The portal's Auth:Provider settings for this accounts server, which knows the portal as a public client at
    /// these redirect addresses. The emergency sign-in for portal administrators is open on a developer's
    /// machine unless switched off, so the account from before the accounts server can be connected to it.
    /// </summary>
    private static IResourceBuilder<TPortal> PointPortalAt<TPortal>(
        IResourceBuilder<TPortal> portal, IConfigurationSection settings, string origin)
        where TPortal : IResourceWithEnvironment, IResourceWithWaitSupport
    {
        var issuer = settings["Issuer"] ?? origin.TrimEnd('/') + "/";
        // The accounts server is on this machine, and the portal connects to no such address unless its host is
        // listed. The names after AllowedHosts are words, not numbers, so these are added to whatever the portal's
        // own settings list and take the place of none.
        portal.WithEnvironment("OutboundFetch__AllowedHosts__LocalAccounts", new Uri(issuer).IdnHost)
            .WithEnvironment("OutboundFetch__AllowedHosts__LocalAccountsOrigin", new Uri(origin).IdnHost);
        return portal
            // The issuer exactly as the accounts server names itself in its tokens: its origin and a slash. The
            // portal takes a sign-in from that issuer and no other spelling of it.
            .WithEnvironment("Auth__Provider__Issuer", issuer)
            .WithEnvironment("Auth__Provider__ClientId", settings["ClientId"] ?? "sigyll-portal-local")
            .WithEnvironment("Auth__Provider__PublicClient", "true")
            .WithEnvironment("Auth__Provider__CallbackPath", settings["CallbackPath"] ?? "/signin-oidc")
            .WithEnvironment("Auth__Provider__SignedOutCallbackPath", settings["SignedOutCallbackPath"] ?? "/signout-callback-oidc")
            .WithEnvironment("Auth__Provider__DisplayName", settings["DisplayName"] ?? "Local accounts")
            .WithEnvironment("Auth__Provider__SecondFactor__Amr__0", "mfa")
            .WithEnvironment("Auth__Provider__SecondFactor__Acr__0", SecondStepAcr)
            .WithEnvironment("Auth__Provider__EmergencyAdminSignIn",
                string.Equals(settings["EmergencyAdminSignIn"], "false", StringComparison.OrdinalIgnoreCase) ? "false" : "true");
    }

    /// <summary>
    /// Whether the accounts server started here keeps its limits per address: only when <c>RateLimits</c> is "on".
    /// </summary>
    private static bool RateLimitsAreOn(IConfigurationSection settings) =>
        settings["RateLimits"]?.Trim().ToLowerInvariant() switch
        {
            null or "" or "off" => false,
            "on" => true,
            var other => throw new InvalidOperationException($"LocalAccounts:RateLimits is \"{other}\"; use \"off\" or \"on\"."),
        };

    private static bool IsAnswering(int port)
    {
        try
        {
            using var client = new TcpClient();
            return client.ConnectAsync("localhost", port).Wait(TimeSpan.FromSeconds(1)) && client.Connected;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
