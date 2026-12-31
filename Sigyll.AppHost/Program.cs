#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.AppHost;
using Sigyll.Vault.Hosting;

var builder = DistributedApplication.CreateBuilder(args);
OmarchyDockerNotice.Register(builder);
DevLocalhostDns.Ensure(builder);

// ── Vault ───────────────────────────────────────────────────────────────────
// Sigyll logs in to Vault with AppRole and reads its key-password master key from a KV v2 secret. Vault:Mode picks
// which Vault (appsettings.json; override in user secrets):
//   local    — this AppHost runs Vault (persistent: init state at %LOCALAPPDATA%/Sigyll/vault-vault-init.json, data
//              in the Docker volume vault-vault-data), creates the AppRole, policy and master key, and issues Sigyll
//              a new secret id on each start. Transit signing is available.
//   external — Sigyll logs in to an existing Vault: Vault:Address, plus the role id and secret id in the
//              Parameters:vault-role-id / Parameters:vault-secret-id user secrets. That Vault's AppRole needs read on
//              secret/data/<Vault:KeyProtectionPath>, and the master key (field "master-key", base64 of 32 random
//              bytes) is written there by its owner. Signing is local or GCP KMS; Transit is not offered.
var vaultConfig = builder.Configuration.GetSection("Vault");
var externalVault = string.Equals(vaultConfig["Mode"], "external", StringComparison.OrdinalIgnoreCase);
var keyProtectionPath = vaultConfig["KeyProtectionPath"] ?? "sigyll/key-protection";

IResourceBuilder<VaultResource>? vault = null;
if (!externalVault)
{
    // One Transit engine at "transit", shared by whatever uses this Vault. Sigyll's keys are the entries named
    // "sigyll-..." (Sigyll creates one per certificate it holds a Vault key for, named after it), and its AppRole
    // may use only those. A Vault that had the engine at "transit/sigyll" or "sigyll/transit" (used briefly) has
    // it moved back once, keys included, the first time this runs.
    vault = builder.AddVaultDev("vault", persistent: true)
        .WithTransitMount(vaultConfig["TransitMountPath"] ?? "transit", "transit/sigyll", "sigyll/transit")
        .WithTransitKeyPrefix("sigyll-")
        .WithTransitEngine()
        .WithAppRole(vaultConfig["RoleName"] ?? "sigyll", keyProtectionPath);
}

var vaultRoleId = externalVault ? builder.AddParameter("vault-role-id", secret: true) : null;
var vaultSecretId = externalVault ? builder.AddParameter("vault-secret-id", secret: true) : null;

IResourceBuilder<T> WithSigyllVault<T>(IResourceBuilder<T> app, string signingProvider)
    where T : IResourceWithEnvironment, IResourceWithWaitSupport
{
    if (vault is not null)
    {
        return app.WithReference(vault)
            .WithVaultAppRole(vault)
            .WithEnvironment("Signing__Provider", signingProvider)
            .WithEnvironment("Signing__AvailableProviders__0", "local")
            .WithEnvironment("Signing__AvailableProviders__1", "vault-transit");
    }

    return app
        .WithEnvironment("Vault__Address", vaultConfig["Address"] ?? "")
        .WithEnvironment("Vault__RoleId", vaultRoleId!)
        .WithEnvironment("Vault__SecretId", vaultSecretId!)
        .WithEnvironment("Vault__KeyProtectionPath", keyProtectionPath)
        .WithEnvironment("Signing__Provider", signingProvider == "vault-transit" ? "local" : signingProvider)
        .WithEnvironment("Signing__AvailableProviders__0", "local");
}

// Certificate server (static file host for CRLs and certs — always runs as a project)
var certServer = builder.AddDotnetProject("certificate-server", "../Sigyll.Certificate.Server/Sigyll.Certificate.Server.csproj");

// ── PostgreSQL ──────────────────────────────────────────────────────────────
// A persistent container, created on first run or reused when one with the same name and spec is running.
// Name, volume, image tag and the shared-container version stamp come from appsettings.json and can be
// overridden in user secrets to share a Postgres other projects already run (dist/AlloyDB/README.md).
// The password parameter (Parameters:postgres-password) is generated on first run and kept in user secrets;
// to share an existing container, set it to that container's password.
// The volume is named for the major version; after a major version change, the first start copies the data over
// from the earlier version's volume (PostgresMajorUpgrade.cs).
var pg = builder.Configuration.GetSection("Postgres");
var pgContainer = pg["ContainerName"] ?? "sigyll-postgres";
var postgres = builder.AddPostgres("postgres")
    .WithImageTag(pg["ImageTag"] ?? "18.7")
    .WithContainerName(pgContainer)
    .WithDataVolume(pg["DataVolume"] ?? "sigyll-postgres-data-18")
    .WithLifetime(ContainerLifetime.Persistent)
    .WithSharedAspireVersion(pgContainer, pg["AspireVersionVariable"])
    .WithMajorVersionUpgrade();

var sigilDb = postgres.AddDatabase("sigil-db", databaseName: "sigil");
var portalDb = postgres.AddDatabase("portal-db", databaseName: "portal");

// Flyway signs in as postgres and owns the tables; each app signs in as a role of its own that owns nothing, so it
// can't switch off what keeps its audit trail append-only (AppDatabaseRole.cs). WithReference(db) would hand an app
// the postgres password, so the apps get only their own connection string.
var sigilAppDb = AppDatabaseRole.Add(builder, sigilDb, "sigyll_app");
var portalAppDb = AppDatabaseRole.Add(builder, portalDb, "sigyll_portal_app");

// ── Schemas (Flyway) ────────────────────────────────────────────────────────
// dist/AlloyDB/<db>/<schema>. Each runs once per AppHost start, before its app; after adding a V file,
// restart the flyway resource, then rebuild the app (a rebuild alone does not run new migrations).
IResourceBuilder<ContainerResource> AddFlyway(string database, IResourceBuilder<PostgresDatabaseResource> db) =>
    builder.AddContainer($"{database}-flyway", "flyway/flyway", "10")
        .WithParentRelationship(db)
        .WithBindMount(Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..", "dist", "AlloyDB", database, database)),
            "/flyway/sql", isReadOnly: true)
        // The Postgres container answers to its resource name on the network Aspire puts both containers on.
        .WithEnvironment("FLYWAY_URL", $"jdbc:postgresql://{postgres.Resource.Name}:5432/{database}")
        .WithEnvironment("FLYWAY_USER", "postgres")
        .WithEnvironment(ctx => ctx.EnvironmentVariables["FLYWAY_PASSWORD"] = postgres.Resource.PasswordParameter)
        .WithEnvironment("FLYWAY_SCHEMAS", database)
        .WithEnvironment("FLYWAY_DEFAULT_SCHEMA", database)
        .WithEnvironment("FLYWAY_LOCATIONS", "filesystem:/flyway/sql")
        // A database created by EF migrations (before Flyway) is adopted at V1 instead of recreated.
        .WithEnvironment("FLYWAY_BASELINE_ON_MIGRATE", "true")
        .WithEnvironment("FLYWAY_BASELINE_VERSION", "1")
        .WithEnvironment("FLYWAY_VALIDATE_ON_MIGRATE", "false")
        .WithEnvironment("FLYWAY_OUT_OF_ORDER", "true")
        // Rides out PostgreSQL still starting when the AppHost comes up.
        .WithEnvironment("FLYWAY_CONNECT_RETRIES", "10")
        .WithArgs("migrate")
        .WaitFor(db);
var sigilFlyway = AddFlyway("sigil", sigilDb);
var portalFlyway = AddFlyway("portal", portalDb);

// Sigyll hosting mode: "docker" (default), "docker-gcp", or "project".
// The default is the Linux container because it has every algorithm Sigyll offers (OpenSSL 3.5); a process on
// Windows or macOS does not. "project" runs Sigyll directly on this machine, for a debugger and hot reload.
// Set via env var Sigyll__HostMode in a launch profile (https-native sets "project").
var hostMode = builder.Configuration["Sigyll:HostMode"]?.Trim().ToLowerInvariant() is { Length: > 0 } mode
    ? mode
    : "docker";

// Signing provider: "vault-transit" (default) or "gcp-kms"
// When "gcp-kms", Vault is still started (may be used for other keys) but Sigyll signs via GCP Cloud KMS.
var signingProvider = builder.Configuration["Sigyll:SigningProvider"]?.ToLowerInvariant() ?? "vault-transit";

// The portal signs its calls to the CA with its own key, as it does when deployed. Here a pair is made for each
// run and handed to both sides through their settings: the private half to the portal, the public half to the CA.
// Nothing is written down, and the shared key of earlier releases is switched off on both sides.
using var portalCallKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
var portalCallPublicKey = Convert.ToBase64String(portalCallKey.ExportSubjectPublicKeyInfo());
var portalCallPrivateKey = builder.AddParameter("portal-ca-call-key",
    Convert.ToBase64String(portalCallKey.ExportPkcs8PrivateKey()), secret: true);

IResourceBuilder<T> WithPortalCallKey<T>(IResourceBuilder<T> ca) where T : IResourceWithEnvironment => ca
    .WithEnvironment("Ra__CallerKeys__0__Name", "Sigyll portal (this AppHost run)")
    .WithEnvironment("Ra__CallerKeys__0__PublicKey", portalCallPublicKey)
    .WithEnvironment("Ra__SignedCallsOnly", "true");

IResourceBuilder<IResourceWithEndpoints> sigil;

switch (hostMode)
{
    case "docker-gcp":
    case "docker":
    {
        var dockerfile = hostMode == "docker-gcp" ? "Sigyll/Dockerfile.gcp" : "Sigyll/Dockerfile";

        var dockerResource = builder.AddDockerfile("Sigyll", "..", dockerfile)
            .WithHttpsEndpoint(port: 7200, targetPort: 7200)
            .WithHttpsCertificateConfiguration(ctx =>
            {
                // Aspire injects its trusted dev cert — Kestrel picks it up via these env vars
                if (ctx.Password is null)
                {
                    ctx.EnvironmentVariables["Kestrel__Certificates__Default__Path"] = ctx.CertificatePath;
                    ctx.EnvironmentVariables["Kestrel__Certificates__Default__KeyPath"] = ctx.KeyPath;
                }
                else
                {
                    ctx.EnvironmentVariables["Kestrel__Certificates__Default__Path"] = ctx.PfxPath;
                    ctx.EnvironmentVariables["Kestrel__Certificates__Default__Password"] = ctx.Password;
                }
                return Task.CompletedTask;
            })
            .WithEnvironment("ASPNETCORE_URLS", "https://+:7200")
            // A project gets these from its launch profile; a container has to be told. Without them Sigyll runs
            // as Production: the passkey site name is not the dev hostname, and the portal's development key is refused.
            .WithEnvironment("ASPNETCORE_ENVIRONMENT", builder.Environment.EnvironmentName)
            .WithEnvironment("DOTNET_ENVIRONMENT", builder.Environment.EnvironmentName)
            .WithEnvironment("ConnectionStrings__SigyllDb", sigilAppDb)
            .WithReferenceRelationship(sigilDb);
        WithSigyllVault(dockerResource, signingProvider);
        WithPortalCallKey(dockerResource);
        ContainerDevSettings.Apply(dockerResource, builder.Configuration,
            Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..", "Sigyll")));

        if (hostMode == "docker-gcp")
            dockerResource.WithVolume("sigil-gcloud-config", "/home/app/.config/gcloud");

        // GCP KMS configuration — project/location/keyring passed via env vars
        if (signingProvider == "gcp-kms")
        {
            var gcpProject = builder.Configuration["GcpKms:ProjectId"] ?? "";
            var gcpLocation = builder.Configuration["GcpKms:LocationId"] ?? "us-central1";
            var gcpKeyRing = builder.Configuration["GcpKms:KeyRingId"] ?? "sigil";
            var gcpProtection = builder.Configuration["GcpKms:ProtectionLevel"] ?? "HSM";

            dockerResource
                .WithEnvironment("GcpKms__ProjectId", gcpProject)
                .WithEnvironment("GcpKms__LocationId", gcpLocation)
                .WithEnvironment("GcpKms__KeyRingId", gcpKeyRing)
                .WithEnvironment("GcpKms__ProtectionLevel", gcpProtection);
        }

        sigil = dockerResource.WaitForCompletion(sigilFlyway);
        WithDevHostName(dockerResource, DevLocalhostDns.SigyllHost);
        break;
    }

    case "project":
        var projectResource = builder.AddDotnetProject("Sigyll", "../Sigyll/Sigyll.csproj")
            .WithEnvironment("ConnectionStrings__SigyllDb", sigilAppDb)
            .WithReferenceRelationship(sigilDb);
        WithSigyllVault(projectResource, signingProvider);
        WithPortalCallKey(projectResource);
        if (ContainerDevSettings.ImportFolder(builder.Configuration) is { } importFolder)
            projectResource.WithEnvironment("Import__Folder", importFolder);

        // GCP KMS configuration for project mode
        if (signingProvider == "gcp-kms")
        {
            var gcpProject = builder.Configuration["GcpKms:ProjectId"] ?? "";
            var gcpLocation = builder.Configuration["GcpKms:LocationId"] ?? "us-central1";
            var gcpKeyRing = builder.Configuration["GcpKms:KeyRingId"] ?? "sigil";
            var gcpProtection = builder.Configuration["GcpKms:ProtectionLevel"] ?? "HSM";

            projectResource
                .WithEnvironment("GcpKms__ProjectId", gcpProject)
                .WithEnvironment("GcpKms__LocationId", gcpLocation)
                .WithEnvironment("GcpKms__KeyRingId", gcpKeyRing)
                .WithEnvironment("GcpKms__ProtectionLevel", gcpProtection);
        }

        sigil = projectResource.WaitForCompletion(sigilFlyway);
        WithDevHostName(projectResource, DevLocalhostDns.SigyllHost);
        break;

    default:
        throw new InvalidOperationException(
            $"Sigyll:HostMode '{hostMode}' is not one of: docker, docker-gcp, project.");
}

// Certificate request portal (isolated RA). True RA/CA split: the portal holds no CA keys and
// reaches the CA only via the internal RA API. CaBaseUrl is wired to the running CA endpoint;
// each call is signed with the key made above. The portal uses its own 'portal' database.
var portal = builder.AddDotnetProject("Sigyll-Portal", "../Sigyll.Portal/Sigyll.Portal.csproj")
    .WithEnvironment("ConnectionStrings__PortalDb", portalAppDb)
    .WithReferenceRelationship(portalDb)
    .WithEnvironment("Portal__CaBaseUrl", sigil.GetEndpoint("https"))
    .WithEnvironment("Portal__UseMtls", "false")
    .WithEnvironment("Portal__CaCall__PrivateKey", portalCallPrivateKey)
    .WithEnvironment("Portal__CaCall__SignedOnly", "true")
    .WaitForCompletion(portalFlyway)
    .WaitFor(sigil);
WithDevHostName(portal, DevLocalhostDns.PortalHost);

// Mail on this machine: Mailpit takes what the portal sends and shows it in a web inbox; nothing leaves the
// machine. A persistent container on fixed ports, so it keeps running after this AppHost stops, and another
// AppHost that describes it the same way (resource "mailpit", the same name, image and ports) reuses it.
// Mail:Mode "none" in user secrets leaves the portal's own Portal:Email settings alone.
var mail = builder.Configuration.GetSection("Mail");
IResourceBuilder<ContainerResource>? mailServer = null;
if (!string.Equals(mail["Mode"], "none", StringComparison.OrdinalIgnoreCase))
{
    var smtpPort = int.TryParse(mail["SmtpPort"], out var smtp) ? smtp : 1025;
    var mailpit = builder.AddContainer("mailpit", "axllent/mailpit", mail["ImageTag"] ?? "v1.35.1")
        .WithContainerName(mail["ContainerName"] ?? "dev-mailpit")
        .WithLifetime(ContainerLifetime.Persistent)
        .WithEndpoint(port: smtpPort, targetPort: 1025, name: "smtp", scheme: "tcp", isProxied: false)
        .WithHttpEndpoint(port: int.TryParse(mail["InboxPort"], out var inbox) ? inbox : 8025, targetPort: 8025, name: "inbox", isProxied: false);

    portal
        .WithEnvironment("Portal__Email__Host", "localhost")
        .WithEnvironment("Portal__Email__Port", smtpPort.ToString(System.Globalization.CultureInfo.InvariantCulture))
        .WithEnvironment("Portal__Email__Security", "None")
        .WithEnvironment("Portal__Email__FromAddress", mail["FromAddress"] ?? "portal@sigyll.dev.localhost")
        .WaitFor(mailpit);
    mailServer = mailpit;
}

// Sign-in on this machine: an accounts server the portal signs people in through (LocalAccounts.cs).
LocalAccounts.Add(builder, postgres, portal, mailServer);

builder.Build().Run();

// Dashboard links use the app's dev hostname instead of localhost. The development certificate covers
// *.dev.localhost. Each app pins its passkey Relying Party ID to that hostname
// (Auth:Passkey:ServerDomain and Portal:Passkey:ServerDomain in appsettings.Development.json).
// On macOS, DevLocalhostDns sends *.localhost to 127.0.0.1 at startup when these names are unresolved.
static void WithDevHostName<T>(IResourceBuilder<T> resource, string hostName) where T : IResourceWithEndpoints =>
    resource.WithUrls(context =>
    {
        foreach (var url in context.Urls)
        {
            if (Uri.TryCreate(url.Url, UriKind.Absolute, out var uri) && uri.Host == "localhost")
                url.Url = new UriBuilder(uri) { Host = hostName }.Uri.ToString().TrimEnd('/');
        }
    });
