#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Net.Sockets;
using Microsoft.Extensions.Configuration;

namespace Sigyll.AppHost;

/// <summary>
/// An accounts server (an OpenID Connect provider) on the developer's machine, which the portal signs people in
/// through. One for the whole machine: other AppHosts use the same one.
/// </summary>
/// <remarks>
/// <para>
/// It is a persistent container with a fixed name, like PostgreSQL: the first AppHost to start creates it, it
/// keeps running when that AppHost stops, and any AppHost that describes it the same way reuses it. The
/// description must match exactly or Aspire recreates the container: resource name <c>accounts</c>, the container
/// name, the image and tag, the HTTPS endpoint on the same port and not proxied, the same environment (including
/// the connection string, so the same PostgreSQL resource name and password, and the mail server's name), and
/// nothing else. That is why it carries no first-account settings: a setup password would differ between
/// AppHosts. Its accounts live in the <c>accounts</c> database of the shared PostgreSQL.
/// </para>
/// <para>
/// When an accounts service this AppHost did not start already answers on the port (another AppHost running it
/// as a project, say), none is started here and the portal uses that one.
/// </para>
/// <para>
/// The image is built from the accounts server's source when that is on this machine and no image is there
/// yet. To pick up newer source: remove the container and the image, then start an AppHost.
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

        var containerName = settings["ContainerName"] ?? "dev-accounts";
        var image = settings["Image"] ?? "accounts-server";
        var tag = settings["ImageTag"] ?? "dev";
        var port = int.TryParse(settings["Port"], out var p) ? p : 7300;
        var origin = settings["Origin"] ?? $"https://accounts.dev.localhost:{port}";
        var repository = Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..",
            settings["Repository"] ?? Path.Combine("..", "securedcontrols-accounts")));
        var hasSource = File.Exists(Path.Combine(repository, "Dockerfile"));

        var ours = Docker("container", "inspect", containerName) == 0;
        if (!ours && IsAnswering(port))
        {
            Console.WriteLine($"[sigyll] An accounts service already answers on port {port}; the portal signs in through it and none is started here.");
            PointPortalAt(portal, settings, origin);
            return;
        }

        if (Docker("image", "inspect", $"{image}:{tag}") != 0)
        {
            if (!hasSource)
            {
                if (mode != "auto")
                    throw new InvalidOperationException(
                        $"LocalAccounts: there is no image {image}:{tag} and no accounts server source at {repository} to build it from.");
                // No accounts server on this machine: the portal signs people in itself, as before.
                return;
            }

            Console.WriteLine($"[sigyll] Building {image}:{tag} from {repository} (once; a few minutes).");
            if (Docker(quiet: false, "build", "-t", $"{image}:{tag}", repository) != 0)
                throw new InvalidOperationException($"LocalAccounts: building {image}:{tag} from {repository} failed.");
        }

        var database = postgres.AddDatabase("accounts-db", databaseName: "accounts");

        var accounts = builder.AddContainer("accounts", image, tag)
            .WithContainerName(containerName)
            .WithLifetime(ContainerLifetime.Persistent)
            .WithHttpsEndpoint(port: port, targetPort: port, isProxied: false)
            .WithHttpsCertificateConfiguration(context =>
            {
                // Aspire hands over the machine's development certificate; Kestrel is told where it is.
                if (context.Password is null)
                {
                    context.EnvironmentVariables["Kestrel__Certificates__Default__Path"] = context.CertificatePath;
                    context.EnvironmentVariables["Kestrel__Certificates__Default__KeyPath"] = context.KeyPath;
                }
                else
                {
                    context.EnvironmentVariables["Kestrel__Certificates__Default__Path"] = context.PfxPath;
                    context.EnvironmentVariables["Kestrel__Certificates__Default__Password"] = context.Password;
                }
                return Task.CompletedTask;
            })
            .WithEnvironment("ASPNETCORE_URLS", "https://+:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture))
            // Always its development settings, whatever this AppHost runs as: they hold the apps it knows on
            // this machine, and the description has to be the same from every AppHost.
            .WithEnvironment("ASPNETCORE_ENVIRONMENT", "Development")
            .WithEnvironment("DOTNET_ENVIRONMENT", "Development")
            .WithReference(database, connectionName: "Accounts");

        if (mailServer is not null)
        {
            // The mail server answers to its resource name on the network Aspire puts both containers on.
            accounts
                .WithEnvironment("Smtp__Host", mailServer.Resource.Name)
                .WithEnvironment("Smtp__Port", "1025")
                .WithEnvironment("Smtp__UseTls", "false")
                .WithEnvironment("Smtp__From", settings["MailFrom"] ?? "accounts@accounts.dev.localhost")
                .WaitFor(mailServer);
        }

        if (hasSource)
        {
            // The accounts server's own schema scripts, with the settings its other AppHosts use, so they all
            // keep one history. Each AppHost runs them at its start; a database that is up to date is left alone.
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
            accounts.WaitForCompletion(flyway);
        }
        else
        {
            accounts.WaitFor(database);
        }

        accounts.WithUrls(context =>
        {
            foreach (var url in context.Urls)
                url.Url = origin;
        });

        PointPortalAt(portal, settings, origin).WaitFor(accounts);
    }

    /// <summary>
    /// The portal's Auth:Provider settings for this accounts server, which knows the portal as a public client at
    /// these redirect addresses. The emergency sign-in for portal administrators is open on a developer's
    /// machine unless switched off, so the account from before the accounts server can be connected to it.
    /// </summary>
    private static IResourceBuilder<TPortal> PointPortalAt<TPortal>(
        IResourceBuilder<TPortal> portal, IConfigurationSection settings, string origin)
        where TPortal : IResourceWithEnvironment, IResourceWithWaitSupport =>
        portal
            .WithEnvironment("Auth__Provider__Issuer", origin)
            .WithEnvironment("Auth__Provider__ClientId", settings["ClientId"] ?? "sigyll-portal-local")
            .WithEnvironment("Auth__Provider__PublicClient", "true")
            .WithEnvironment("Auth__Provider__CallbackPath", settings["CallbackPath"] ?? "/signin-oidc")
            .WithEnvironment("Auth__Provider__SignedOutCallbackPath", settings["SignedOutCallbackPath"] ?? "/signout-callback-oidc")
            .WithEnvironment("Auth__Provider__DisplayName", settings["DisplayName"] ?? "Local accounts")
            .WithEnvironment("Auth__Provider__SecondFactor__Amr__0", "mfa")
            .WithEnvironment("Auth__Provider__SecondFactor__Acr__0", SecondStepAcr)
            .WithEnvironment("Auth__Provider__EmergencyAdminSignIn",
                string.Equals(settings["EmergencyAdminSignIn"], "false", StringComparison.OrdinalIgnoreCase) ? "false" : "true");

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

    private static int Docker(params string[] arguments) => Docker(quiet: true, arguments);

    /// <summary>Runs the container runtime; -1 when it can't be run at all.</summary>
    private static int Docker(bool quiet, params string[] arguments)
    {
        var runtime = Environment.GetEnvironmentVariable("ASPIRE_CONTAINER_RUNTIME") is { Length: > 0 } r ? r : "docker";
        var start = new ProcessStartInfo(runtime) { UseShellExecute = false, RedirectStandardOutput = quiet, RedirectStandardError = quiet };
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        try
        {
            using var process = Process.Start(start);
            if (process is null)
                return -1;
            if (quiet)
            {
                // Read both to the end so a full pipe never holds the runtime up.
                var error = process.StandardError.ReadToEndAsync();
                process.StandardOutput.ReadToEnd();
                error.Wait();
            }
            process.WaitForExit();
            return process.ExitCode;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return -1;
        }
    }
}
