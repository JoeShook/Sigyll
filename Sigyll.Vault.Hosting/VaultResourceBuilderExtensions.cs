#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Aspire.Hosting;
using Aspire.Hosting.ApplicationModel;
using Aspire.Hosting.Eventing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;

namespace Sigyll.Vault.Hosting;

public static class VaultResourceBuilderExtensions
{
    // Vault answers over TLS only, with the certificate Aspire hands the container (the development certificate,
    // which this machine and the other containers of the run already trust).
    // Server mode keeps its data on a volume. Dev mode keeps everything in memory; its own listener has no TLS, so
    // it is moved to a port only the container itself can reach, and the listener the endpoint maps to is this one.
    private const string PersistentConfigStart =
        """{ "storage": { "file": { "path": "/vault/file" } }, "ui": true, "disable_mlock": true, "api_addr": "https://0.0.0.0:8200", """;
    private const string DevConfigStart = "{ ";
    private const string TlsListenerStart = """ "listener": { "tcp": { "address": "0.0.0.0:8200", "tls_min_version": "tls13", "tls_cert_file": " """;
    private const string TlsListenerKey = """ ", "tls_key_file": " """;
    private const string TlsListenerEnd = """ " } } }""";
    private const string DevLoopbackListener = "127.0.0.1:8210";

    /// <summary>
    /// Adds a HashiCorp Vault container.
    /// </summary>
    /// <param name="builder">The Aspire app host builder.</param>
    /// <param name="name">Resource name.</param>
    /// <param name="rootToken">
    /// In dev mode, Vault's root token.
    /// In persistent mode, the fixed token earlier versions made beside the random one Vault generates: it is no
    /// longer made or used, and is revoked where one is left.
    /// </param>
    /// <param name="port">Optional host port override; defaults to 8200.</param>
    /// <param name="persistent">
    /// false (default) = dev mode: in-memory storage, all keys lost on every restart.
    /// true = server mode: file-backed storage in a Docker volume, auto-init + auto-unseal,
    /// signing keys survive container restarts, and the container keeps running between AppHost runs.
    /// Init state (root token + unseal keys) stored
    /// on the host filesystem at %LOCALAPPDATA%/Sigyll/vault-{name}-init.json.
    /// </param>
    public static IResourceBuilder<VaultResource> AddVaultDev(
        this IDistributedApplicationBuilder builder,
        string name,
        string rootToken = "root-token",
        int? port = null,
        bool persistent = false)
    {
        var resource = new VaultResource(name)
        {
            RootToken = rootToken,
            FormerRootTokenAlias = rootToken,
            IsPersistent = persistent,
            HostInitStatePath = persistent ? VaultInitStateStore.GetDefaultPath(name) : null
        };

        var health = builder.Services.AddHealthChecks();

        var resourceBuilder = builder.AddResource(resource)
            .WithContainerName($"vault-{name}")
            .WithAnnotation(new ContainerImageAnnotation
            {
                Image = VaultContainerImageTags.Image,
                Tag = VaultContainerImageTags.Tag,
                Registry = VaultContainerImageTags.Registry
            })
            .WithContainerRuntimeArgs("--cap-add", "IPC_LOCK")
            .WithEndpoint(
                port ?? VaultResource.DefaultPort,
                VaultResource.DefaultPort,
                name: VaultResource.HttpsEndpointName,
                scheme: "https")
            .WithHttpsCertificateConfiguration(ctx =>
            {
                // The entrypoint of the Vault image writes this variable to /vault/config/local.json. Without a
                // development certificate this is never called, and Vault does not start listening to the outside:
                // there is no plain listener to fall back to.
                var config = new ReferenceExpressionBuilder();
                config.AppendLiteral(persistent ? PersistentConfigStart : DevConfigStart);
                config.AppendLiteral(TlsListenerStart.Trim());
                config.AppendFormatted(ctx.CertificatePath);
                config.AppendLiteral(TlsListenerKey.Trim());
                config.AppendFormatted(ctx.KeyPath);
                config.AppendLiteral(TlsListenerEnd.Trim());
                ctx.EnvironmentVariables["VAULT_LOCAL_CONFIG"] = config.Build();
                return Task.CompletedTask;
            });

        if (persistent)
        {
            // Server mode: file-backed storage, auto-init + auto-unseal handled by VaultServerConfigurator.
            // VAULT_LOCAL_CONFIG is read by the Vault entrypoint and written to /vault/config/local.json.
            // The container outlives the AppHost and is reused by the next run, like the PostgreSQL container. A
            // container removed with each run is left behind when the AppHost stops uncleanly, and the next run
            // then can't create one with the same name until it is started by hand.
            resourceBuilder
                .WithArgs("server")
                .WithVolume($"vault-{name}-data", "/vault/file")
                .WithLifetime(ContainerLifetime.Persistent);
        }
        else
        {
            resourceBuilder
                .WithEnvironment("VAULT_DEV_ROOT_TOKEN_ID", rootToken)
                .WithEnvironment("VAULT_DEV_LISTEN_ADDRESS", DevLoopbackListener);
        }

        return resourceBuilder.WithHealthCheck(health, name, port ?? VaultResource.DefaultPort, persistent);
    }

    /// <summary>
    /// Mounts the Transit secrets engine, with any signing keys to create up front (an application that makes
    /// its own keys needs none).
    /// In dev mode, keys are recreated on every Vault start (Vault dev mode is in-memory).
    /// In persistent mode, also runs init + unseal before
    /// configuring Transit so the engine + keys are always available after a restart.
    /// </summary>
    public static IResourceBuilder<VaultResource> WithTransitEngine(
        this IResourceBuilder<VaultResource> builder,
        params TransitKeySpec[] keys)
    {
        builder.Resource.TransitEnabled = true;
        builder.Resource.TransitKeys.AddRange(keys);
        return builder.WithConfigurationWatcher();
    }

    /// <summary>
    /// Sets where the Transit engine is mounted (Vault's default is "transit"). Apps given this Vault with
    /// WithVaultAppRole are told the path (Vault__MountPath) and the AppRole policy is scoped to it.
    /// </summary>
    /// <param name="mountPath">Mount path of the Transit engine.</param>
    /// <param name="moveFrom">
    /// Earlier mount paths. When nothing is mounted at <paramref name="mountPath"/> yet, the first of these that
    /// holds a Transit engine is moved there by Vault, with every key and key version; the key material never
    /// leaves Vault. Everything on that mount moves, so only name mounts this application owns.
    /// </param>
    public static IResourceBuilder<VaultResource> WithTransitMount(
        this IResourceBuilder<VaultResource> builder,
        string mountPath,
        params string[] moveFrom)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPath.Trim('/'), nameof(mountPath));
        builder.Resource.TransitMountPath = mountPath.Trim('/');
        builder.Resource.TransitMoveFrom = [.. moveFrom.Select(path => path.Trim('/'))];
        return builder;
    }

    /// <summary>
    /// Limits the application's AppRole to Transit keys whose names start with <paramref name="prefix"/>, so
    /// several applications can share one Transit engine, each seeing only its own keys.
    /// </summary>
    public static IResourceBuilder<VaultResource> WithTransitKeyPrefix(
        this IResourceBuilder<VaultResource> builder,
        string prefix)
    {
        builder.Resource.TransitKeyPrefix = prefix;
        return builder;
    }

    /// <summary>
    /// Configures this Vault (init + unseal in persistent mode, Transit keys, AppRole) each time it becomes ready.
    /// Runs inside Vault's ResourceReadyEvent, which resources that WaitFor(vault) wait on, so they start only once
    /// Vault is unsealed and configured. Subscribed once per resource, whichever of WithTransitEngine / WithAppRole
    /// is called first.
    /// </summary>
    internal static IResourceBuilder<VaultResource> WithConfigurationWatcher(this IResourceBuilder<VaultResource> builder)
    {
        if (builder.Resource.Annotations.OfType<VaultConfigurationWatcherAnnotation>().Any())
            return builder;

        builder.WithAnnotation(new VaultConfigurationWatcherAnnotation());
        builder.ApplicationBuilder.Eventing.Subscribe<ResourceReadyEvent>(builder.Resource,
            (@event, ct) => ConfigureAsync(builder.Resource, @event.Services, ct));

        return builder;
    }

    private sealed class VaultConfigurationWatcherAnnotation : IResourceAnnotation;

    private static async Task ConfigureAsync(VaultResource vault, IServiceProvider services, CancellationToken ct)
    {
        var logger = services.GetRequiredService<ILogger<VaultResource>>();
        // A failed earlier attempt (e.g. before a Vault restart) must not fail apps started after this one succeeds.
        if (vault.Configured.Task.IsFaulted)
            vault.Configured = new(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            var endpoint = vault.GetEndpoint(VaultResource.HttpsEndpointName);
            var vaultAddress = $"https://localhost:{endpoint.Port}";

            if (vault.IsPersistent && vault.HostInitStatePath != null)
            {
                logger.LogInformation(
                    "Vault '{Name}' is reachable — ensuring init + unseal (persistent mode)",
                    vault.Name);
                vault.RootToken = await VaultServerConfigurator.EnsureVaultUsableAsync(
                    vaultAddress, vault.HostInitStatePath, vault.FormerRootTokenAlias, logger, ct);
            }

            if (vault.TransitEnabled)
            {
                logger.LogInformation(
                    "Vault '{Name}' is healthy — (re)configuring Transit engine",
                    vault.Name);
                await VaultTransitConfigurator.ConfigureTransitAsync(
                    vaultAddress, vault.RootToken, vault.TransitMountPath, vault.TransitMoveFrom, vault.TransitKeys,
                    logger, ct);
            }

            if (vault.AppRole is not null)
            {
                await VaultAppRoleConfigurator.EnsureAsync(
                    vaultAddress, vault.RootToken, vault.Name, vault.AppRole, vault.TransitMountPath, vault.TransitKeyPrefix,
                    logger, ct);
            }

            vault.HostAddress = vaultAddress;
            vault.Configured.TrySetResult();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Failed to configure Vault for resource '{Name}'", vault.Name);
            vault.Configured.TrySetException(
                new InvalidOperationException($"Vault '{vault.Name}' could not be configured: {ex.Message}", ex));
        }
    }

    private static IResourceBuilder<VaultResource> WithHealthCheck(
        this IResourceBuilder<VaultResource> builder,
        IHealthChecksBuilder health,
        string name,
        int hostPort,
        bool persistent)
    {
        // In persistent mode, Vault starts uninitialized (501) then sealed (503). We pass
        // uninitcode=200&sealedcode=200 so the health endpoint reports 200 in those states,
        // letting Aspire mark the resource healthy while VaultServerConfigurator handles
        // init + unseal in the background.
        var healthQuery = persistent
            ? "?uninitcode=200&sealedcode=200&standbyok=true"
            : string.Empty;

        health.AddUrlGroup(
            _ => new Uri($"https://localhost:{hostPort}/v1/sys/health{healthQuery}"),
            $"{name}-vault-health",
            HealthStatus.Unhealthy);

        return builder.WithHealthCheck($"{name}-vault-health");
    }
}
