#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.DataProtection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.FluentUI.AspNetCore.Components;
using Serilog;
using Sigyll.Components;
using Sigyll.Components.Account;
using Sigyll.Data;
using Microsoft.Extensions.Options;
using Sigyll.Common.Data;
using Sigyll.ServiceDefaults;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Common.Services;
using Sigyll.Common.Services.Audit;
using Sigyll.Common.Services.Export;
using Sigyll.Common.Services.Issuance;
using Sigyll.Common.Services.Jobs;
using Sigyll.Common.Services.Signing;
using Sigyll.Common.Validators;
using Sigyll.Common.ViewModels;
using Sigyll.Contracts;
using Sigyll.Did.Services;
using Sigyll.Gcp;
using Sigyll.Services;
using Sigyll.UI.Security;
using Sigyll.Vault;
using Sigyll.Vc.Services;

Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

try
{
    var builder = WebApplication.CreateBuilder(args);

    // Tls:PostQuantumOnly: before anything opens a connection, so every one of them follows it.
    PostQuantumTls.Apply(builder.Configuration.GetValue<bool>(PostQuantumTls.SettingName));

    // Aspire service defaults (active when running under Aspire AppHost)
    var useServiceDefaults = builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"] is not null;
    if (useServiceDefaults)
    {
        builder.AddServiceDefaults();
    }

    // Serilog
    builder.Host.UseSerilog((context, config) => config
        .ReadFrom.Configuration(context.Configuration)
        .WriteTo.Console());

    // PostgreSQL. No connection string is shipped; without a usable one Sigyll stops here and says how to set it.
    var databaseConnection = builder.Configuration.GetConnectionString("SigyllDb");
    if (DatabaseConnection.Problem(databaseConnection, "SigyllDb", builder.Environment.IsDevelopment()) is { } databaseProblem)
        throw new InvalidOperationException(databaseProblem);
    databaseConnection = PostgresConnectionString.WithoutGssEncryption(databaseConnection);
    builder.Services.AddDbContextFactory<SigyllDbContext>(options => options.UseNpgsql(databaseConnection));

    // CA operator authentication — deliberately a separate user store from the RA portal's
    // requester accounts (true RA/CA split). Same database and schema.
    builder.Services.AddDbContext<SigyllAuthDbContext>(options => options.UseNpgsql(databaseConnection));

    // The keys behind sign-in cookies and anti-forgery tokens live in the database, so a restart or a second
    // instance doesn't sign everyone out. They are encrypted with the master key when one is configured.
    builder.Services.AddDataProtection()
        .SetApplicationName("Sigyll")
        .PersistKeysToDbContext<SigyllAuthDbContext>();
    builder.Services.Configure<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>(options =>
        options.XmlEncryptor = new Sigyll.ServiceDefaults.SignInKeyXmlEncryptor());

    builder.Services.AddCascadingAuthenticationState();
    builder.Services.AddScoped<IdentityRedirectManager>();
    builder.Services.AddScoped<AuthenticationStateProvider, IdentityRevalidatingAuthenticationStateProvider>();

    // Identity, sign-in cookies, lockout and session limits (Auth:Session), passkeys.
    builder.Services.AddOperatorIdentity(builder.Configuration);

    builder.Services.AddAuthorization(options => options.AddSigyllPolicies());

    // Sign-in for Sigyll's own apps: the operator signs in in the browser and the app gets a token.
    builder.Services.AddAppSignIn(builder.Configuration);

    // Who is acting, for the services' own permission checks: the signed-in operator in a
    // circuit or request, or a system identity (scheduler, RA client) set with RunAs.
    builder.Services.AddHttpContextAccessor();
    builder.Services.AddScoped<IOperatorPrincipalSource, OperatorPrincipalSource>();
    builder.Services.AddScoped<OperatorContext>();
    builder.Services.AddScoped<IOperatorContext>(sp => sp.GetRequiredService<OperatorContext>());
    builder.Services.AddScoped<OperatorAccess>();
    builder.Services.AddScoped<KeyActionConfirmation>();
    builder.Services.AddScoped<OperatorAccountService>();


    // Services
    builder.Services.AddScoped<CertificateImportService>();
    builder.Services.AddScoped<CertificateParsingService>();
    builder.Services.AddScoped<Asn1ParsingService>();
    builder.Services.AddScoped<CrlImportService>();
    builder.Services.AddScoped<ChainValidationService>();
    // CRLs and CA certificates are downloaded only from the safe download URLs an Admin lists.
    builder.Services.AddSingleton<Sigyll.Common.Services.Downloads.SafeDownloader>();
    builder.Services.AddScoped<Sigyll.Common.Services.Downloads.SafeDownloadService>();
    builder.Services.AddSingleton<Sigyll.Common.Services.Tefca.IUrlReachabilityProbe, Sigyll.Common.Services.Tefca.HttpUrlReachabilityProbe>();
    builder.Services.AddScoped<Sigyll.Common.Services.Tefca.TefcaConformanceService>();
    builder.Services.AddScoped<ProfileConformanceReportService>();
    builder.Services.AddScoped<CaAddressService>();
    builder.Services.AddScoped<Sigyll.Common.Services.Signing.CaSignatureHashService>();
    builder.Services.AddScoped<CertificateExportService>();
    builder.Services.AddScoped<Sigyll.Common.Services.Transfer.TreeExportService>();
    builder.Services.AddScoped<Sigyll.Common.Services.Transfer.TreeImportService>();
    builder.Services.AddScoped<DashboardService>();
    builder.Services.AddScoped<StatusReportService>();
    builder.Services.AddScoped<CertificateProfileService>();
    builder.Services.AddScoped<CertificateProfileMergeService>();
    builder.Services.AddScoped<TrustDomainService>();
    builder.Services.AddScoped<CertificateManagementService>();
    builder.Services.AddScoped<CertificateSearchService>();
    builder.Services.AddScoped<Sigyll.Common.Services.Audit.AuditTrail>();
    builder.Services.AddScoped<CertificatePublishingService>();
    // Publishing locations an Admin sets (folders, or gs://bucket/prefix) must sit under the deployment's allowed
    // roots; Development without configured roots allows any of them (warned at startup).
    var publishingRoots = builder.Configuration.GetSection("Publishing:AllowedRoots").Get<string[]>() ?? [];
    // Publishing:FolderMap says where a folder a trust domain names really is for this process: in a Linux
    // container, a Windows host folder is a mount (the AppHost's container mode sets this).
    var publishingFolderMap = builder.Configuration.GetSection("Publishing:FolderMap")
        .Get<Sigyll.Common.Services.Publishing.PublishingFolderMapping[]>() ?? [];
    builder.Services.AddSingleton(new Sigyll.Common.Services.Publishing.PublishingPathPolicy(
        publishingRoots,
        requireAllowedRoot: !(publishingRoots.Length == 0 && builder.Environment.IsDevelopment()),
        publishingFolderMap,
        builder.Configuration["Publishing:FolderMapBase"]));
    builder.Services.AddSingleton<Sigyll.Common.Services.Publishing.IBucketStore, GcsBucketStore>();
    builder.Services.AddSingleton<Sigyll.Common.Services.Publishing.PublishedFiles>();
    builder.Services.AddScoped<Sigyll.Common.Services.Publishing.PublishingLocationService>();
    builder.Services.AddSingleton<IssuanceValidator>();
    builder.Services.AddScoped<SanListService>();
    // A CRL fetch either answers or it doesn't: retrying an unreachable CDP only stalls chain validation.
#pragma warning disable EXTEXP0001
#pragma warning disable EXTEXP0001
    // AIA and CRL URLs come from certificates. The downloader decides about every address and every redirect
    // (Sigyll.Common.Services.Downloads); the outbound fetch policy still checks where each connection goes.
    builder.Services.AddOutboundFetchClient(Sigyll.Common.Services.Downloads.SafeDownloader.ClientName, builder.Configuration, followRedirects: false)
        .RemoveAllResilienceHandlers();
    builder.Services.AddSingleton(new Sigyll.Common.Services.Downloads.SafeDownloadLimits
    {
        MaxBytes = builder.Configuration.GetValue<long?>($"{OutboundFetch.SectionName}:MaxResponseBytes") ?? 20 * 1024 * 1024,
    });
#pragma warning restore EXTEXP0001
#pragma warning restore EXTEXP0001
    builder.Services.AddHttpClient();

    // Signing provider configuration
    builder.Services.Configure<SigningProviderOptions>(
        builder.Configuration.GetSection("Signing"));
    builder.Services.Configure<VaultTransitOptions>(
        builder.Configuration.GetSection("Vault"));
    builder.Services.Configure<GcpKmsOptions>(
        builder.Configuration.GetSection("GcpKms"));
    builder.Services.Configure<Sigyll.Pkcs11.Pkcs11Options>(
        builder.Configuration.GetSection("Pkcs11"));
    builder.Services.AddHttpClient("VaultTransit");
    builder.Services.AddSingleton<VaultTokenSource>();
    builder.Services.AddSingleton<VaultKeyProtectionLoader>();
    builder.Services.AddSingleton<LocalSigningProvider>();
    builder.Services.AddSingleton<VaultTransitSigningProvider>();
    builder.Services.AddSingleton<GcpKmsSigningProvider>();
    builder.Services.AddSingleton<Sigyll.Pkcs11.Pkcs11SigningProvider>();
    // The Admin PKCS #11 terminal: one per circuit, so each operator's session and login are their own.
    builder.Services.AddScoped<Sigyll.Pkcs11.Terminal.Pkcs11Terminal>();
    builder.Services.AddSingleton<ISigningProvider>(sp =>
    {
        var options = sp.GetRequiredService<IOptions<SigningProviderOptions>>().Value;
        return options.Provider switch
        {
            "vault-transit" => sp.GetRequiredService<VaultTransitSigningProvider>(),
            "gcp-kms" => sp.GetRequiredService<GcpKmsSigningProvider>(),
            Sigyll.Pkcs11.Pkcs11SigningProvider.Name => sp.GetRequiredService<Sigyll.Pkcs11.Pkcs11SigningProvider>(),
            _ => sp.GetRequiredService<LocalSigningProvider>()
        };
    });
    builder.Services.AddScoped<CertificateIssuanceService>();
    builder.Services.AddScoped<ClientIssuanceService>();
    builder.Services.AddScoped<Sigyll.Common.Services.Recipes.CertificateRecipeService>();
    builder.Services.AddScoped<Sigyll.Common.Services.Recipes.RecipeRunService>();
    builder.Services.AddSingleton<IRemoteKeyStore, RemoteKeyStore>();

    // Export to Vault KV with the operator's own token (settings in the database, set on the Settings page)
    builder.Services.AddHttpClient(VaultKvClient.HttpClientName);
    builder.Services.AddSingleton<IVaultKvClient, VaultKvClient>();
    builder.Services.AddScoped<VaultExportService>();

    // DID + VC services (Phase A + D)
    builder.Services.AddScoped<DidTemplateService>();
    builder.Services.AddScoped<DidIssuanceService>();
    builder.Services.AddSingleton<IDidMethodProvider, DidKeyMethodProvider>();
    builder.Services.AddScoped<CredentialSchemaService>();
    builder.Services.AddScoped<CredentialIssuanceService>();
    builder.Services.AddScoped<CredentialVerifier>();

    builder.Services.AddScoped<CrlGenerationService>();
    builder.Services.AddScoped<CsrGenerationService>();
    // Folder import reads from this one folder of the server and is off without it.
    builder.Services.AddSingleton(new ImportFolder(builder.Configuration[ImportFolder.SettingName]));
    builder.Services.AddScoped<Pkcs12BundleService>();
    builder.Services.AddScoped<ExternalCertificateRequestService>();
    builder.Services.AddScoped<DirectPqcPairService>();
    builder.Services.AddScoped<CrlAutoRenewalJob>();
    builder.Services.AddScoped<Sigyll.UI.Services.TimeDisplayService>();
    builder.Services.AddScoped<Sigyll.UI.Services.IssuancePasswordCache>();
    builder.Services.AddScoped<Sigyll.UI.Services.VaultTokenCache>();

    // System status — populate from existing options sections
    builder.Services.AddOptions<SystemStatusOptions>().Configure<
        IOptions<SigningProviderOptions>,
        IOptions<VaultTransitOptions>,
        IOptions<GcpKmsOptions>>((status, signing, vault, gcp) =>
    {
        status.DefaultProvider = signing.Value.Provider;
        status.AvailableProviders = signing.Value.AvailableProviders;
        status.VaultAddress = vault.Value.Address;
        status.VaultCredentialsConfigured = vault.Value.HasCredentials;
        status.GcpProjectId = gcp.Value.ProjectId;
    });
    builder.Services.AddSingleton<SystemStatusService>();

    // Recurring jobs: schedules live in the RecurringJobs table; RecurringJobHostedService runs them.
    builder.Services.AddScoped<IRecurringJobDefinition>(sp => sp.GetRequiredService<CrlAutoRenewalJob>());
    builder.Services.AddSingleton<RecurringJobSignal>();
    builder.Services.AddSingleton<RecurringJobRunner>();
    builder.Services.AddScoped<IRecurringJobScheduler, RecurringJobScheduler>();
    builder.Services.AddHostedService<RecurringJobHostedService>();
    // Who may call the job trigger, when a deployment turns it on (the endpoint is mapped below).
    var jobTrigger = builder.Configuration.GetSection("Jobs:Trigger").Get<Sigyll.Services.JobTriggerOptions>()
        ?? new Sigyll.Services.JobTriggerOptions();
    if (jobTrigger.Problem() is { } jobTriggerProblem)
        throw new InvalidOperationException(jobTriggerProblem);
    if (jobTrigger.IsConfigured)
        builder.Services.AddSingleton(new Sigyll.Services.JobTriggerAuth(jobTrigger));
    // Signed calls from the portal to the RA API: the keys an Admin registered, and any the settings name.
    builder.Services.AddScoped<RaCallerKeyService>();
    builder.Services.AddSingleton(RaAuth.CallerSettings(builder.Configuration));
    builder.Services.AddSingleton<RaCallAuthenticator>();

    // Blazor Server + Fluent UI
    builder.Services.AddRazorComponents()
        .AddInteractiveServerComponents();
    builder.Services.AddFluentUIComponents(config =>
    {
        // FluentStack no longer puts a gap between its items by itself; the pages were laid out with 10px.
        config.DefaultValues.For<FluentStack>().Set(p => p.HorizontalGap, "10px");
        config.DefaultValues.For<FluentStack>().Set(p => p.VerticalGap, "10px");
        // A folding section has its mark at the end of its heading, and the heading is as wide as the section.
        config.DefaultValues.For<FluentAccordion>().Set(p => p.MarkerPosition, AccordionItemMarkerPosition.End);
        config.DefaultValues.For<FluentAccordion>().Set(p => p.Block, true);
    });
    builder.Services.AddScoped<Sigyll.UI.Services.IToastService, Sigyll.UI.Services.ToastService>();

    builder.Services.AddHsts(options => options.MaxAge = TimeSpan.FromDays(365));

    var app = builder.Build();

    if (publishingRoots.Length == 0)
    {
        if (app.Environment.IsDevelopment())
            Log.Warning("Publishing:AllowedRoots is empty: publishing may write to any folder or bucket a trust domain names (Development only)");
        else
            Log.Warning("Publishing:AllowedRoots is empty: publishing to trust-domain folders and buckets is refused until it is set");
    }

    await UseKeyPasswordMasterKeyAsync(app.Services, builder.Configuration, app.Environment);

    // Seed data. The schema is Flyway's (dist/AlloyDB/sigil), applied before the app starts.
    using (var scope = app.Services.CreateScope())
    {
        var db = scope.ServiceProvider.GetRequiredService<SigyllDbContext>();
        // Before anything is written: the role Sigyll signs in as must not be able to undo the audit trail.
        await AuditTrailOwnership.EnforceAsync(db.Database.GetDbConnection(), "sigil", app.Environment.IsDevelopment(), app.Logger);
        var encrypted = await KeyPasswordMigration.EncryptStoredPasswordsAsync(db);
        if (encrypted > 0)
            Log.Information("Encrypted {Count} stored key password(s) with the key-password master key", encrypted);
        await SeedProfilesAsync(db);
        await SeedDidTemplatesAsync(db);
        await SeedCredentialSchemasAsync(db);

        await SeedOperatorAuthAsync(scope.ServiceProvider, builder.Configuration);

        // A CA's CRL and certificate addresses belong to the CA; one from before that gets its first here.
        var addressed = await Sigyll.Common.Services.Publishing.CaAddresses.FillAllAsync(db);
        if (addressed > 0)
            Log.Information("Gave {Count} CA(s) their published addresses; each is recorded in the audit trail", addressed);

        // The hash a CA signs with belongs to the CA; one from before that keeps the hash its profiles used.
        var hashed = await Sigyll.Common.Services.Signing.CaSignatureHash.FillAllAsync(db);
        if (hashed > 0)
            Log.Information("Gave {Count} CA(s) their signature hash; each is recorded in the audit trail", hashed);
    }

    app.UseSerilogRequestLogging(options =>
    {
        options.GetLevel = (httpContext, elapsed, ex) =>
        {
            var path = httpContext.Request.Path.Value ?? "";
            if (path.StartsWith("/_blazor") ||
                path.StartsWith("/_framework") ||
                path.StartsWith("/_content") ||
                path.StartsWith("/css") ||
                path == "/favicon.ico")
            {
                return Serilog.Events.LogEventLevel.Debug;
            }

            return Serilog.Events.LogEventLevel.Information;
        };
    });

    if (!app.Environment.IsDevelopment())
    {
        // A generic error page instead of a bare 500; the exception stays in the log.
        app.UseExceptionHandler("/Error", createScopeForErrors: true);
        app.UseHsts();
    }
    app.UseHttpsRedirection();
    app.UseSecurityHeaders();

    app.UseStaticFiles();
    app.MapStaticAssets();
    app.UseAuthentication();
    app.UseBootstrapSetup();
    app.UseOperatorMfaEnrollment();
    app.UseAuthorization();
    app.UseAntiforgery();
    if (useServiceDefaults)
    {
        app.MapDefaultEndpoints(); // Aspire health checks (/health, /alive)
    }

    app.MapRazorComponents<App>()
        // Blazor sends its own frame-ancestors policy ('self' by default); match the app's: never framed.
        .AddInteractiveServerRenderMode(options => options.ContentSecurityFrameAncestorsPolicy = "'none'")
        .AddAdditionalAssemblies(
            typeof(FluentButton).Assembly,
            typeof(Sigyll.UI.Components.Pages.Home).Assembly);

    // Non-component endpoints required by the Identity /Account pages (logout, passkey options)
    app.MapAdditionalIdentityEndpoints();
    app.MapOperatorSessionEndpoints();
    app.MapConfirmInPlaceEndpoints();

    // Download endpoints
    app.MapGet("/api/ca/{id}/download/cer", async (int id, IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        await using var db = await dbFactory.CreateDbContextAsync();
        var ca = await db.CaCertificates.FindAsync(id);
        if (ca == null) return Results.NotFound();

        var cerBytes = Encoding.UTF8.GetBytes(ca.X509CertificatePem);
        return Results.File(cerBytes, "application/x-pem-file", $"{ca.Name}.cer");
    }).RequireAuthorization(SigyllPolicies.View);

    app.MapGet("/api/ca/{id}/download/p12", async (int id, CertificateExportService exportService, bool chain = false) =>
    {
        PfxExportResult result;
        try
        {
            result = await exportService.ExportPfxAsync(id, "CaCertificate", chain);
        }
        catch (OperatorVerificationRequiredException ex)
        {
            return Results.Problem(ex.Message, statusCode: StatusCodes.Status403Forbidden);
        }
        return result.Success
            ? Results.File(result.PfxBytes!, "application/x-pkcs12", result.FileName)
            : Results.NotFound(result.Error);
    }).RequireAuthorization(SigyllPolicies.ExportKeys);

    app.MapGet("/api/issued/{id}/download/cer", async (int id, IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        await using var db = await dbFactory.CreateDbContextAsync();
        var cert = await db.IssuedCertificates.FindAsync(id);
        if (cert == null) return Results.NotFound();

        var cerBytes = Encoding.UTF8.GetBytes(cert.X509CertificatePem);
        return Results.File(cerBytes, "application/x-pem-file", $"{cert.Name}.cer");
    }).RequireAuthorization(SigyllPolicies.View);

    app.MapGet("/api/issued/{id}/download/p12", async (int id, CertificateExportService exportService, bool chain = false) =>
    {
        PfxExportResult result;
        try
        {
            result = await exportService.ExportPfxAsync(id, "IssuedCertificate", chain);
        }
        catch (OperatorVerificationRequiredException ex)
        {
            return Results.Problem(ex.Message, statusCode: StatusCodes.Status403Forbidden);
        }
        return result.Success
            ? Results.File(result.PfxBytes!, "application/x-pkcs12", result.FileName)
            : Results.NotFound(result.Error);
    }).RequireAuthorization(SigyllPolicies.ExportKeys);

    app.MapGet("/api/crl/{id}/download", async (int id, IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        await using var db = await dbFactory.CreateDbContextAsync();
        var crl = await db.Crls.FindAsync(id);
        if (crl == null) return Results.NotFound();

        var fileName = crl.FileName ?? $"crl-{crl.CrlNumber}.crl";
        return Results.File(crl.RawBytes, "application/pkix-crl", fileName);
    }).RequireAuthorization(SigyllPolicies.View);

    // PEM download endpoints
    app.MapGet("/api/ca/{id}/download/pem", async (int id, IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        await using var db = await dbFactory.CreateDbContextAsync();
        var ca = await db.CaCertificates.FindAsync(id);
        if (ca == null) return Results.NotFound();

        var pemBytes = Encoding.UTF8.GetBytes(ca.X509CertificatePem);
        return Results.File(pemBytes, "application/x-pem-file", $"{ca.Name}.pem");
    }).RequireAuthorization(SigyllPolicies.View);

    app.MapGet("/api/issued/{id}/download/pem", async (int id, IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        await using var db = await dbFactory.CreateDbContextAsync();
        var cert = await db.IssuedCertificates.FindAsync(id);
        if (cert == null) return Results.NotFound();

        var pemBytes = Encoding.UTF8.GetBytes(cert.X509CertificatePem);
        return Results.File(pemBytes, "application/x-pem-file", $"{cert.Name}.pem");
    }).RequireAuthorization(SigyllPolicies.View);

    // ── Status API ─────────────────────────────────────────────────────────────────
    // What this Sigyll is doing, for a client that only reads (a status app). Counts, dates and names
    // only: no keys and no certificate bodies. The caller needs the View permission, as the dashboard does.
    // An operator's browser session reads it, and so does an app the operator signed in (AppSignIn).
    app.MapAppSignIn();
    app.MapGet("/api/status", async (
        HttpContext http, OperatorContext operatorContext,
        UserManager<SigyllUser> users, SignInManager<SigyllUser> signIn,
        StatusReportService statusReports, SystemStatusService systemStatus, CancellationToken ct) =>
    {
        if (await AppSignIn.EnterAsync(http, operatorContext, users, signIn) is { } refusal)
            return refusal;

        var report = await statusReports.GetAsync(ct);
        var system = await systemStatus.GetStatusAsync();
        report.DatabaseConnected = system.DatabaseConnected;
        report.SigningProvider = system.DefaultProvider;
        return Results.Ok(report);
    }).RequireAuthorization(AppSignIn.SessionOrTokenPolicy);

    // ── Job trigger ──────────────────────────────────────────────────────────────
    // Off unless Jobs:Trigger is set. An outside scheduler calls it on a timer where the host only runs while it
    // serves a request; the call returns when the due jobs have finished, which keeps the host running that long.
    // The caller can't choose a job or pass anything: it runs what the schedules in the database say is due.
    if (jobTrigger.IsConfigured)
    {
        app.MapPost(Sigyll.Services.JobTriggerAuth.Path, async (
            HttpContext http, Sigyll.Services.JobTriggerAuth jobTriggerAuth, RecurringJobRunner runner,
            CancellationToken ct) =>
        {
            if (!await jobTriggerAuth.IsAuthorizedAsync(http.Request.Headers.Authorization))
            {
                Log.Warning("Job trigger refused a call from {RemoteIp}", http.Connection.RemoteIpAddress);
                return Results.Unauthorized();
            }

            await runner.EnsureRegisteredAsync(ct);
            var ran = await runner.RunDueJobsAsync(ct, waitForOtherRunner: true);
            return Results.Ok(new { ran });
        });
        Log.Information("Job trigger is on at {Path} for {Issuer}", Sigyll.Services.JobTriggerAuth.Path, jobTrigger.Issuer);
    }

    // ── RA portal internal API (true RA/CA split) ────────────────────────────────
    // The isolated request portal calls these endpoints to read the issuance catalog and to
    // submit CSR-based issuance requests. The portal never holds CA keys; only the CA signs.
    // The portal signs each call with its own key (X-RA-Token), checked against the keys an Admin registered or
    // the settings name. The shared key of earlier releases (X-RA-ApiKey) is still taken while Ra:ApiKey is set.
    // See RaAuth/RaOptions below.
    var raOptions = builder.Configuration.GetSection("Ra").Get<RaOptions>() ?? new RaOptions();
    if (!raOptions.UseMtls)
    {
        var raCallers = app.Services.GetRequiredService<RaCallerSettings>();
        if (raCallers.SharedKeyAccepted && RaApiKey.Problem(raOptions.ApiKey, app.Environment.IsDevelopment()) is { } raKeyProblem)
            throw new InvalidOperationException(raKeyProblem);
        Log.Information("RA API takes calls signed with a registered key{Configured}, signed with {Algorithms}",
            raCallers.ConfiguredKeys.Count > 0 ? $", or with one of {raCallers.ConfiguredKeys.Count} from Ra:CallerKeys" : "",
            string.Join(" or ", raCallers.AllowedAlgorithms));
        foreach (var algorithm in raCallers.AllowedAlgorithms)
            if (Sigyll.Contracts.RaCallAlgorithms.Unavailable(algorithm) is { } unavailable)
                Log.Warning("RA API cannot check calls signed with {Algorithm} on this machine: {Why}", algorithm, unavailable);
        if (!raCallers.SharedKeyAccepted)
            Log.Information("RA API takes no shared key");
        else if (raOptions.ApiKey == RaApiKey.DevelopmentPlaceholder)
            Log.Warning("RA API also accepts the development placeholder key; this is refused outside Development");
        else
            Log.Warning("RA API also accepts the shared key (Ra:ApiKey). Remove it once the portal's signed calls are verified");

        // A signed call is checked before its endpoint runs, while the body can still be read as it arrived.
        app.Use(async (http, next) =>
        {
            if (http.Request.Path.StartsWithSegments("/api/ra") && http.Request.Headers.TryGetValue(RaCallToken.Header, out var raToken))
                await RaAuth.CheckTokenAsync(http, raToken.ToString());
            await next(http);
        });
    }

    // The RA can only ask for issuance (from a CSR, or for an API client) and for revocation of end-entity
    // certificates (an exchange purpose it withdrew, or an API client's own); every other service call from its
    // requests is refused.
    var RaClient = OperatorIdentity.System("ra-client", Permission.IssueFromRa, Permission.RevokeFromRa);

    app.MapGet("/api/ra/catalog", async (HttpContext http, IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();

        await using var db = await dbFactory.CreateDbContextAsync();
        var trustDomains = await db.TrustDomains.Where(t => t.Enabled).ToListAsync();
        var profiles = await db.CertificateProfiles.Include(t => t.FormerNames)
            .Where(t => t.CertificateType == CertificateType.EndEntityClient
                     || t.CertificateType == CertificateType.EndEntityServer)
            .ToListAsync();
        // Which of those end-entity profiles each trust domain offers.
        var endEntityIds = profiles.ToDictionary(p => p.Id, p => p.PublicId);
        var trustDomainIds = trustDomains.Select(t => t.Id).ToList();
        var offered = (await db.TrustDomainCertificateProfiles
                .Where(o => trustDomainIds.Contains(o.TrustDomainId))
                .Select(o => new { o.TrustDomainId, o.CertificateProfileId })
                .ToListAsync())
            .ToLookup(o => o.TrustDomainId, o => o.CertificateProfileId);

        // The recipes those trust domains offer, described so the portal can tell a client what each makes.
        var offeredRecipes = (await db.TrustDomainCertificateRecipes
                .Where(o => trustDomainIds.Contains(o.TrustDomainId))
                .Select(o => new { o.TrustDomainId, o.CertificateRecipeId })
                .ToListAsync())
            .ToLookup(o => o.TrustDomainId, o => o.CertificateRecipeId);
        // The frameworks each trust domain adopted, with their settings as each framework writes them. One the CA
        // does not know is still listed, by its id, so the portal is not told the trust domain follows none.
        var adoptedFrameworks = (await db.TrustDomainFrameworks.AsNoTracking()
                .Where(f => trustDomainIds.Contains(f.TrustDomainId))
                .OrderBy(f => f.AdoptedAt).ThenBy(f => f.Id)
                .Select(f => new { f.TrustDomainId, f.FrameworkId, f.Settings })
                .ToListAsync())
            .ToLookup(f => f.TrustDomainId, f => new CatalogFramework
            {
                Id = f.FrameworkId,
                Settings = System.Text.Json.JsonDocument.Parse(
                    Sigyll.Common.Services.Frameworks.TrustFrameworks.Find(f.FrameworkId)?.ReadSettings(f.Settings).Json
                    ?? Sigyll.Common.Services.Frameworks.TrustFramework.NoSettings).RootElement.Clone(),
            });
        var recipeIds = offeredRecipes.SelectMany(g => g).Distinct().ToList();
        var recipes = recipeIds.Count == 0
            ? []
            : await db.CertificateRecipes.AsNoTracking()
                .Where(r => recipeIds.Contains(r.Id))
                .Include(r => r.Entries.OrderBy(e => e.Position)).ThenInclude(e => e.CertificateProfile)
                .OrderBy(r => r.Name).ToListAsync();
        var recipeIdsOf = recipes.ToDictionary(r => r.Id, r => r.PublicId);
        // The CA that signs what is ordered in each trust domain, as issuance itself picks it.
        var issuers = new Dictionary<int, string?>();
        foreach (var trustDomain in trustDomains)
            issuers[trustDomain.Id] = (await OrderIssuer.ChooseAsync(db, trustDomain, http.RequestAborted)).Ca?.Thumbprint;

        var response = new CatalogResponse
        {
            TrustDomains = trustDomains.Select(t => new CatalogTrustDomain
            {
                Id = t.PublicId,
                ProfileIds = offered[t.Id].Select(id => endEntityIds.GetValueOrDefault(id)).OfType<string>()
                    .Order(StringComparer.Ordinal).ToList(),
                RecipeIds = offeredRecipes[t.Id].Select(id => recipeIdsOf.GetValueOrDefault(id)).OfType<string>()
                    .Order(StringComparer.Ordinal).ToList(),
                Name = t.Name,
                Description = t.Description,
                Enabled = t.Enabled,
                ApiSoftwareP12 = t.ApiSoftwareP12,
                ApiP12IncludesRoot = t.ApiP12IncludesRoot,
                Frameworks = adoptedFrameworks[t.Id].ToList(),
                IssuerThumbprint = issuers[t.Id],
            }).ToList(),
            Recipes = recipes.Select(r => new CatalogRecipe
            {
                Id = r.PublicId,
                Name = r.Name,
                Description = r.Description,
                Version = r.Version,
                ChangedAt = DateTime.SpecifyKind(r.UpdatedAt, DateTimeKind.Utc),
                Entries = r.Entries.Select(e => new CatalogRecipeEntry
                {
                    Id = e.PublicId,
                    Label = e.Label,
                    Description = e.Description,
                    ProfileName = e.CertificateProfile.Name,
                    ProfileId = e.CertificateProfile.PublicId,
                    KeyAlgorithm = e.KeyAlgorithm,
                    ValidityDays = e.ValidityDays ?? e.CertificateProfile.ValidityDays,
                    Fault = e.Fault,
                    FaultDescription = Sigyll.Common.Services.Recipes.RecipeFault.Find(e.Fault)?.Description,
                    Fingerprint = Sigyll.Common.Services.Recipes.RecipeFingerprint.Of(e),
                }).ToList(),
            }).ToList(),
            Profiles = profiles.Select(t => new CatalogProfile
            {
                Id = t.PublicId,
                Name = t.Name,
                Description = t.Description,
                CertificateType = t.CertificateType.ToString(),
                AllowedSanTypes = t.SubjectAltNameTypes,
                AllowAutoIssue = t.AllowAutoIssue,
                RequiresRaApproval = t.RequiresRaApproval,
                ValidityDays = t.ValidityDays,
                AllowedKeys = [.. ProfileKeys.AllowedBy(t)],
                DefaultKey = ProfileKeys.DefaultOf(t),
                PolicyOids = [.. Sigyll.Common.Services.CertificatePolicyExtension.Parse(t.CertificatePolicyOids)],
                FormerIds = [.. t.FormerNames.Select(f => f.PublicId).OfType<string>().OrderBy(n => n, StringComparer.Ordinal)],
            }).ToList(),
        };
        return Results.Ok(response);
    });

    app.MapPost("/api/ra/issue", async (
        HttpContext http,
        IssuanceApiRequest apiRequest,
        IDbContextFactory<SigyllDbContext> dbFactory,
        OperatorContext operatorContext,
        CertificateIssuanceService issuanceService) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();
        operatorContext.RunAs(RaClient);

        await using var db = await dbFactory.CreateDbContextAsync();

        var trustDomain = await TrustDomainNames.FindEnabledAsync(db, apiRequest.TrustDomainId);
        if (trustDomain == null)
            return Results.BadRequest(IssuanceApiResult.Failure($"Unknown or disabled trust domain '{apiRequest.TrustDomainId}'."));

        var profile = await CertificateProfileNames.FindAsync(db, apiRequest.ProfileId);
        if (profile == null)
            return Results.BadRequest(IssuanceApiResult.Failure($"Unknown profile '{apiRequest.ProfileId}'."));

        // The endpoint only says what stands behind the order. Whether that is enough is decided by the issuance
        // gate inside the core, which every route passes (Sigyll.Common/Services/Issuance/IssuanceGate.cs).
        IssuanceRoute? route = apiRequest.Route switch
        {
            IssuanceApiRoutes.Request => IssuanceRoute.PortalRequest,
            IssuanceApiRoutes.Acme => IssuanceRoute.Acme,
            _ => null,
        };
        if (route is null)
            return Results.BadRequest(IssuanceApiResult.Failure(
                $"The request does not say how the certificate was asked for (route: '{IssuanceApiRoutes.Request}' or '{IssuanceApiRoutes.Acme}')."));
        if (apiRequest.AuthorizedExchangePurposes is not { } authorizedPurposes)
            return Results.BadRequest(IssuanceApiResult.Failure(
                "The request does not say which exchange purposes the subscriber is authorized for (authorizedExchangePurposes; an empty list for none)."));
        if (RaOrganization.Problem(apiRequest.OrganizationId, authorizedPurposes) is { } organizationProblem)
            return Results.BadRequest(IssuanceApiResult.Failure(organizationProblem));

        if (!string.IsNullOrWhiteSpace(apiRequest.RaApprovalRef) && apiRequest.ApprovedSubject is null)
            return Results.BadRequest(IssuanceApiResult.Failure(
                "The request carries an RA approval and does not say which subject was approved (approvedSubject; empty for none)."));

        var subjectAltNames = new List<SanEntry>();
        foreach (var san in apiRequest.RequestedSans)
        {
            if (ClientIssuanceService.ParseSanType(san.Type) is not { } sanType || string.IsNullOrWhiteSpace(san.Value))
                return Results.BadRequest(IssuanceApiResult.Failure(
                    $"Subject Alternative Name '{san.Type}:{san.Value}' is not understood. Types are uri, dns, email, ip and npi."));
            subjectAltNames.Add(new SanEntry(sanType, san.Value));
        }

        // The CA an operator would have picked on the admin page.
        var (issuingCa, noIssuer) = await OrderIssuer.ChooseAsync(db, trustDomain);
        if (issuingCa == null)
            return Results.BadRequest(IssuanceApiResult.Failure(noIssuer!));

        var csrRequest = new CsrIssuanceRequest
        {
            Evidence = new IssuanceEvidence
            {
                Route = route.Value,
                Requester = apiRequest.RequesterRef ?? string.Empty,
                Names = string.IsNullOrWhiteSpace(apiRequest.RaApprovalRef)
                    ? new NameAuthority.DomainValidation(apiRequest.ValidatedIdentifiers ?? [])
                    : new NameAuthority.StaffApproval(apiRequest.RaApprovalRef, apiRequest.ApprovedSubject),
                Purposes = new PurposeAuthority.Subscriber(authorizedPurposes),
            },
            IssuingCaCertificateId = issuingCa.Id,
            ProfileId = profile.Id,
            TrustDomainId = trustDomain.Id,
            CsrPem = apiRequest.CsrPem,
            SubjectAltNames = subjectAltNames,
            RaOrganizationId = apiRequest.OrganizationId,
            RaRequesterId = apiRequest.Origin?.RequesterId,
        };
        await RaParties.NoteAsync(db, apiRequest.Origin, apiRequest.OrganizationId, clientId: null);

        var result = await issuanceService.IssueCertificateFromCsrAsync(csrRequest);
        if (!result.Success)
            return Results.Json(IssuanceApiResult.Failure(result.Error ?? "Issuance failed.", result.RefusalKind),
                statusCode: result.Refused ? StatusCodes.Status403Forbidden : StatusCodes.Status400BadRequest);

        return Results.Ok(new IssuanceApiResult
        {
            Success = true,
            CertificatePem = result.CertificatePem,
            ChainPem = result.ChainPem,
            SerialNumber = result.SerialNumber,
            Thumbprint = result.Thumbprint,
        });
    });

    // The portal says what its organizations, apps and people are called now; certificates name them by id.
    app.MapPost("/api/ra/parties", async (
        HttpContext http,
        RaPartiesApiRequest apiRequest,
        IDbContextFactory<SigyllDbContext> dbFactory) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();

        await using var db = await dbFactory.CreateDbContextAsync(http.RequestAborted);
        return Results.Ok(new RaPartiesApiResult { Changed = await RaParties.TakeAllAsync(db, apiRequest, http.RequestAborted) });
    });

    // An approved API client of the portal asks for a certificate: with its own CSR, or, where the trust domain
    // allows it, with a key made here and returned once as a P12 under the client's password.
    app.MapPost("/api/ra/issue-for-client", async (
        HttpContext http,
        ClientIssuanceApiRequest apiRequest,
        OperatorContext operatorContext,
        ClientIssuanceService clientIssuance) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();
        operatorContext.RunAs(RaClient);

        var result = await clientIssuance.IssueAsync(apiRequest, http.RequestAborted);
        http.Response.Headers.CacheControl = "no-store";
        return result.Success ? Results.Ok(result)
            : Results.Json(result, statusCode: result.Refused ? StatusCodes.Status403Forbidden : StatusCodes.Status400BadRequest);
    });

    // An approved API client of the portal runs a recipe: every certificate it lists is made with a new key and
    // returned as a P12 under the client's password. Only where the trust domain offers the recipe and makes keys
    // for API clients; this is the one way a certificate with a deliberate fault is made.
    app.MapPost("/api/ra/run-recipe-for-client", async (
        HttpContext http,
        RecipeRunApiRequest apiRequest,
        OperatorContext operatorContext,
        Sigyll.Common.Services.Recipes.RecipeRunService recipes) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();
        operatorContext.RunAs(RaClient);

        var result = await recipes.RunAsync(apiRequest, http.RequestAborted);
        http.Response.Headers.CacheControl = "no-store";
        return result.Success ? Results.Ok(result)
            : Results.Json(result, statusCode: result.Refused ? StatusCodes.Status403Forbidden : StatusCodes.Status400BadRequest);
    });

    // Revokes one end-entity certificate the named API client of the portal was issued, and no other, and publishes a new CRL.
    app.MapPost("/api/ra/revoke-for-client", async (
        HttpContext http,
        ClientRevocationApiRequest apiRequest,
        OperatorContext operatorContext,
        CertificateManagementService management) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();
        operatorContext.RunAs(RaClient);

        var result = await management.RevokeForClientAsync(
            apiRequest.SerialNumber, apiRequest.Reason, apiRequest.ClientId, apiRequest.ClientRef, apiRequest.RequestedBy, http.RequestAborted);
        return result.Success ? Results.Ok(result) : Results.BadRequest(result);
    });

    // Revokes the listed certificates whose exchange purpose authorization the RA withdrew (reason privilegeWithdrawn),
    // each only if it was issued for that organization and a URI SAN carries that exchange purpose, and publishes new
    // CRLs. Audit-logged by the service.
    app.MapPost("/api/ra/revoke-by-exchange-purpose", async (
        HttpContext http,
        RevocationApiRequest apiRequest,
        OperatorContext operatorContext,
        CertificateManagementService management) =>
    {
        if (!RaAuth.IsAuthorized(http, raOptions)) return Results.Unauthorized();
        operatorContext.RunAs(RaClient);

        var result = await management.RevokeByExchangePurposeAsync(
            apiRequest.SerialNumbers, apiRequest.ExchangePurpose, apiRequest.OrganizationId, apiRequest.SubscriberRef,
            apiRequest.RequestedBy, http.RequestAborted);
        return result.Success ? Results.Ok(result) : Results.BadRequest(result);
    });

    app.Run();
}
// A test host stops startup once it has the app (HostAbortedException); that is not a failure.
catch (Exception ex) when (ex is not HostAbortedException)
{
    Log.Fatal(ex, "Application terminated unexpectedly");
    // Whatever started Sigyll must see that it did not start.
    Environment.ExitCode = 1;
}
finally
{
    Log.CloseAndFlush();
}

// Key passwords (PfxPassword, KeyPassword) are encrypted with a master key from Vault KV (Vault:KeyProtectionPath,
// read with the Vault credentials) or, without Vault, from configuration (KeyProtection:MasterKey, base64 of 32
// bytes). With neither, Sigyll does not start; only in Development does it go on, storing them in plain text. A
// configured source that cannot be read stops startup everywhere.
static async Task UseKeyPasswordMasterKeyAsync(IServiceProvider services, IConfiguration config, IHostEnvironment environment)
{
    var masterKey = await services.GetRequiredService<VaultKeyProtectionLoader>().LoadAsync();
    var source = "Vault";
    if (masterKey is null && config["KeyProtection:MasterKey"] is { Length: > 0 } configured)
    {
        masterKey = KeyPasswordProtection.ParseMasterKey(configured);
        source = "configuration";
    }

    if (masterKey is null)
    {
        if (!environment.IsDevelopment())
            throw new InvalidOperationException(
                "No master key is configured, so the passwords of private keys and the keys behind sign-in cookies would be " +
                "stored in plain text. Set KeyProtection__MasterKey from the deployment's secret store (base64 of 32 random " +
                "bytes), or keep the key in Vault and set Vault__KeyProtectionPath. Keep a copy of the key: what it encrypts " +
                "can't be read without it.");
        Log.Warning(
            "No master key is configured, so the passwords of private keys and the keys behind sign-in cookies are stored in " +
            "plain text (Vault:KeyProtectionPath or KeyProtection:MasterKey). Outside Development Sigyll does not start like this");
        return;
    }

    KeyPasswordProtection.UseMasterKey(masterKey);
    Sigyll.ServiceDefaults.SignInKeyProtection.UseMasterKey(masterKey);
    Log.Information("Key passwords and sign-in keys are encrypted with the master key from {Source}", source);
}

// Seeds operator roles and, when no operator accounts exist at all, a bootstrap Admin from
// configuration (Auth:BootstrapAdmin:Email/Password). After bootstrap, accounts are managed
// in-app — there is no self-registration on the CA host.
static async Task SeedOperatorAuthAsync(IServiceProvider services, IConfiguration config)
{
    var roleManager = services.GetRequiredService<RoleManager<IdentityRole>>();
    foreach (var role in SigyllRoles.All)
    {
        if (!await roleManager.RoleExistsAsync(role))
            await roleManager.CreateAsync(new IdentityRole(role));
    }

    var userManager = services.GetRequiredService<UserManager<SigyllUser>>();
    if (await userManager.Users.AnyAsync())
    {
        await KeyCustodianRecovery.RunAsync(userManager, services.GetRequiredService<AuditTrail>(), config,
            services.GetRequiredService<ILoggerFactory>().CreateLogger(nameof(KeyCustodianRecovery)));
        return;
    }

    var email = config["Auth:BootstrapAdmin:Email"];
    var password = config["Auth:BootstrapAdmin:Password"];
    if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
    {
        Log.Warning(
            "No operator accounts exist and Auth:BootstrapAdmin:Email/Password is not configured — " +
            "the UI will be inaccessible until a bootstrap admin is configured and the app restarted.");
        return;
    }

    // A setup-only account: it can create the first operator and nothing else, and is retired when it has, so the
    // password left in configuration no longer signs in (BootstrapSetup).
    var result = await BootstrapSetup.CreateSetupAccountAsync(userManager, email, password);
    if (result.Succeeded)
    {
        Log.Warning(
            "Setup account '{Email}' created from configuration. Sign in with it to create the first operator; " +
            "it is retired as soon as you have.", email);
    }
    else
    {
        Log.Error("Failed to create the setup account: {Errors}",
            string.Join("; ", result.Errors.Select(e => e.Description)));
    }
}

static async Task SeedProfilesAsync(SigyllDbContext db)
{
    await CertificateProfileNames.SeedPresetsAsync(db, PresetProfiles());
}

// The keys a new install's general-purpose profiles allow besides their default. A profile that asks for key
// encipherment takes classical keys only: ML-DSA signs and does nothing else.
const string SigningKeysAllowed = "RSA-3072;RSA-4096;ECDSA-P256;ECDSA-P384;ML-DSA-44;ML-DSA-65;ML-DSA-87";
const string ClassicalKeysAllowed = "RSA-3072;RSA-4096;ECDSA-P256;ECDSA-P384";

static IEnumerable<CertificateProfile> PresetProfiles()
{
    yield return new CertificateProfile
    {
        Name = "Root CA",
        Description = "Self-signed Root Certificate Authority with 10-year validity.",
        CertificateType = CertificateType.RootCa,
        KeyAlgorithm = "RSA",
        KeySize = 4096,
        ValidityDays = 3650,
        KeyUsageFlags = (int)(X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign),
        IsKeyUsageCritical = true,
        IsBasicConstraintsCa = true,
        IsBasicConstraintsCritical = true,
        PathLengthConstraint = null,
        HashAlgorithm = "SHA256",
        IsPreset = true,
    };
    yield return new CertificateProfile
    {
        Name = "Intermediate CA",
        Description = "Intermediate Certificate Authority signed by a Root CA, 5-year validity.",
        CertificateType = CertificateType.IntermediateCa,
        KeyAlgorithm = "RSA",
        KeySize = 4096,
        ValidityDays = 1825,
        KeyUsageFlags = (int)(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign),
        IsKeyUsageCritical = true,
        IsBasicConstraintsCa = true,
        IsBasicConstraintsCritical = true,
        PathLengthConstraint = 0,
        HashAlgorithm = "SHA256",
        IncludeCdp = true,
        IncludeAia = true,
        SubjectAltNameTypes = null,
        IsPreset = true,
    };
    yield return new CertificateProfile
    {
        Name = "UDAP Client",
        Description = "End-entity client certificate for UDAP dynamic client registration.",
        CertificateType = CertificateType.EndEntityClient,
        KeyAlgorithm = "RSA",
        KeySize = 2048,
        AllowedKeys = SigningKeysAllowed,
        ValidityDays = 730,
        KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
        IsKeyUsageCritical = true,
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
        IsBasicConstraintsCa = false,
        IsBasicConstraintsCritical = true,
        HashAlgorithm = "SHA256",
        IncludeCdp = true,
        IncludeAia = true,
        SubjectAltNameTypes = "URI",
        IsPreset = true,
        RequiresRaApproval = true,
    };
    yield return new CertificateProfile
    {
        Name = "SSL Server",
        Description = "End-entity TLS server certificate for HTTPS endpoints.",
        CertificateType = CertificateType.EndEntityServer,
        KeyAlgorithm = "RSA",
        KeySize = 2048,
        AllowedKeys = SigningKeysAllowed,
        ValidityDays = 365,
        KeyUsageFlags = (int)X509KeyUsageFlags.DigitalSignature,
        IsKeyUsageCritical = true,
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.1",
        IsBasicConstraintsCa = false,
        IsBasicConstraintsCritical = true,
        HashAlgorithm = "SHA256",
        IncludeCdp = true,
        SubjectAltNameTypes = "DNS",
        IsPreset = true,
        AllowAutoIssue = true,
    };

    // Mutual TLS: both ends use the key to sign the handshake and, with RSA key exchange, to receive the
    // session key, so both key usages are set. The extended key usage is critical and names one side only.
    yield return new CertificateProfile
    {
        Name = "mTLS Client",
        Description = "End-entity TLS client certificate for mutual TLS (client authentication only).",
        CertificateType = CertificateType.EndEntityClient,
        KeyAlgorithm = "RSA",
        KeySize = 2048,
        AllowedKeys = ClassicalKeysAllowed,
        ValidityDays = 730,
        KeyUsageFlags = (int)(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment),
        IsKeyUsageCritical = true,
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.2",
        IsExtendedKeyUsageCritical = true,
        IsBasicConstraintsCa = false,
        IsBasicConstraintsCritical = true,
        HashAlgorithm = "SHA256",
        IncludeCdp = true,
        IncludeAia = true,
        SubjectAltNameTypes = null,
        IsPreset = true,
        RequiresRaApproval = true,
    };
    yield return new CertificateProfile
    {
        Name = "mTLS Server",
        Description = "End-entity TLS server certificate for an endpoint that asks its clients for a certificate.",
        CertificateType = CertificateType.EndEntityServer,
        KeyAlgorithm = "RSA",
        KeySize = 2048,
        AllowedKeys = ClassicalKeysAllowed,
        ValidityDays = 730,
        KeyUsageFlags = (int)(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment),
        IsKeyUsageCritical = true,
        ExtendedKeyUsageOids = "1.3.6.1.5.5.7.3.1",
        IsExtendedKeyUsageCritical = true,
        IsBasicConstraintsCa = false,
        IsBasicConstraintsCritical = true,
        HashAlgorithm = "SHA256",
        IncludeCdp = true,
        IncludeAia = true,
        SubjectAltNameTypes = "DNS",
        IsPreset = true,
    };

    // TEFCA FHIR (RCE UDAP): intermediate, plus production and validation client/server leaves.
    foreach (var tefca in TefcaCertificateProfiles.All())
        yield return tefca;

    // Post-quantum presets. Pure ML-DSA / SLH-DSA do not use the profile hash.
    // ML-DSA-87 and ML-KEM-1024 are the CNSA 2.0 parameter sets.
    yield return PqcCa("Root CA (ML-DSA-87)",
        "Self-signed ML-DSA-87 root (FIPS 204, NIST level 5). Local key only.",
        CertificateType.RootCa, "ML-DSA-87", 87, 3650, pathLength: null, intermediate: false);
    yield return PqcCa("Intermediate CA (ML-DSA-87)",
        "ML-DSA-87 intermediate, signed by a root. Local key only.",
        CertificateType.IntermediateCa, "ML-DSA-87", 87, 1825, pathLength: 0, intermediate: true);
    yield return PqcEndEntity("UDAP Client (ML-DSA-87)",
        "UDAP client certificate with an ML-DSA-87 key.",
        CertificateType.EndEntityClient, "ML-DSA-87", 87, 730,
        eku: "1.3.6.1.5.5.7.3.2", san: "URI", raApproval: true, autoIssue: false);
    yield return PqcEndEntity("SSL Server (ML-DSA-87)",
        "TLS server certificate with an ML-DSA-87 key. Browsers do not trust this yet.",
        CertificateType.EndEntityServer, "ML-DSA-87", 87, 365,
        eku: "1.3.6.1.5.5.7.3.1", san: "DNS", raApproval: false, autoIssue: true);
    yield return PqcCa("Root CA (ML-DSA-87 + P-384)",
        "Hybrid root: composite ML-DSA-87 and ECDSA P-384. Both signatures must verify.",
        CertificateType.RootCa, "MLDSA87-ECDSA-P384-SHA512", 87, 3650, pathLength: null, intermediate: false);
    yield return PqcCa("Intermediate CA (ML-DSA-87 + P-384)",
        "Hybrid intermediate: composite ML-DSA-87 and ECDSA P-384, signed by a post-quantum root. Local key only.",
        CertificateType.IntermediateCa, "MLDSA87-ECDSA-P384-SHA512", 87, 1825, pathLength: 0, intermediate: true);
    yield return PqcCa("Root CA (SLH-DSA-SHA2-128s)",
        "Hash-based SLH-DSA root (FIPS 205, small signature). Signatures are much larger than ML-DSA.",
        CertificateType.RootCa, "SLH-DSA-SHA2-128s", 128, 3650, pathLength: null, intermediate: false);
    yield return PqcEndEntity("Key Agreement (ML-KEM-1024)",
        "ML-KEM-1024 subject key (FIPS 203). Encapsulates a shared secret; it cannot sign and cannot be a CA.",
        CertificateType.EndEntityClient, "ML-KEM-1024", 1024, 365,
        eku: null, san: null, raApproval: false, autoIssue: false,
        keyUsage: (int)X509KeyUsageFlags.KeyEncipherment);

    // Direct secure messaging: PQC splits the S/MIME key in two. The pair is issued together
    // (Issue Direct PQC Pair) with the same rfc822Name or dNSName and an RFC 9763 link.
    yield return PqcEndEntity("Direct Signing (ML-DSA-87)",
        "Direct (S/MIME) signing certificate, ML-DSA-87. Issue with its encryption partner via Issue Direct PQC Pair.",
        CertificateType.EndEntityClient, "ML-DSA-87", 87, 365,
        eku: "1.3.6.1.5.5.7.3.4", san: null, raApproval: false, autoIssue: false);
    yield return PqcEndEntity("Direct Encryption (ML-KEM-1024)",
        "Direct (S/MIME) encryption certificate, ML-KEM-1024 (keyEncipherment only). Issue with its signing partner via Issue Direct PQC Pair.",
        CertificateType.EndEntityClient, "ML-KEM-1024", 1024, 365,
        eku: "1.3.6.1.5.5.7.3.4", san: null, raApproval: false, autoIssue: false,
        keyUsage: (int)X509KeyUsageFlags.KeyEncipherment);
}

static CertificateProfile PqcCa(string name, string description, CertificateType type,
    string algorithm, int keySize, int validityDays, int? pathLength, bool intermediate) => new()
{
    Name = name,
    Description = description,
    CertificateType = type,
    KeyAlgorithm = algorithm,
    KeySize = keySize,
    ValidityDays = validityDays,
    KeyUsageFlags = intermediate
        ? (int)(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign)
        : (int)(X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign),
    IsKeyUsageCritical = true,
    IsBasicConstraintsCa = true,
    IsBasicConstraintsCritical = true,
    PathLengthConstraint = pathLength,
    HashAlgorithm = "Pure",
    IncludeCdp = intermediate,
    IncludeAia = intermediate,
    SubjectAltNameTypes = null,
    IsPreset = true,
};

static CertificateProfile PqcEndEntity(string name, string description, CertificateType type,
    string algorithm, int keySize, int validityDays, string? eku, string? san,
    bool raApproval, bool autoIssue, int? keyUsage = null) => new()
{
    Name = name,
    Description = description,
    CertificateType = type,
    KeyAlgorithm = algorithm,
    KeySize = keySize,
    ValidityDays = validityDays,
    KeyUsageFlags = keyUsage ?? (int)X509KeyUsageFlags.DigitalSignature,
    IsKeyUsageCritical = true,
    ExtendedKeyUsageOids = eku,
    IsBasicConstraintsCa = false,
    IsBasicConstraintsCritical = true,
    HashAlgorithm = "Pure",
    IncludeCdp = true,
    IncludeAia = true,
    SubjectAltNameTypes = san,
    IsPreset = true,
    RequiresRaApproval = raApproval,
    AllowAutoIssue = autoIssue,
};

static async Task SeedDidTemplatesAsync(SigyllDbContext db)
{
    if (await db.DidTemplates.AnyAsync(t => t.IsPreset))
        return;

    db.DidTemplates.Add(new DidTemplate
    {
        Name = "did:key (Ed25519)",
        Description = "Minimal did:key profile using Ed25519. Mints a self-describing DID whose " +
                      "identifier IS the public key (multicodec + multibase). No publishing required.",
        Method = "key",
        KeyAlgorithm = "Ed25519",
        DefaultPurposes = "assertionMethod;authentication",
        IsPreset = true,
    });

    await db.SaveChangesAsync();
}

static async Task SeedCredentialSchemasAsync(SigyllDbContext db)
{
    if (await db.CredentialSchemas.AnyAsync(s => s.IsPreset))
        return;

    const string memberCredentialSchema = """
        {
          "$schema": "https://json-schema.org/draft/2020-12/schema",
          "type": "object",
          "required": ["name", "role"],
          "properties": {
            "name":         { "type": "string", "minLength": 1 },
            "role":         { "type": "string", "minLength": 1 },
            "organization": { "type": "string" }
          },
          "additionalProperties": false
        }
        """;

    db.CredentialSchemas.Add(new CredentialSchema
    {
        Name = "MemberCredential",
        Description = "Minimal example credential — claims a subject has a named role within an organization.",
        TypeUri = "MemberCredential",
        Format = "jwt_vc",
        ClaimsSchemaJson = memberCredentialSchema,
        DefaultValidityDays = 365,
        IsPreset = true,
    });

    await db.SaveChangesAsync();
}

/// <summary>
/// Configuration for authenticating the RA portal to the CA's internal issuance API
/// (config section "Ra"). Production uses mutual TLS (the portal presents an RA client cert whose
/// thumbprint is allow-listed). A shared API key is provided as a development fallback only.
/// </summary>
class RaOptions
{
    /// <summary>When true, require an allow-listed client certificate (mTLS). When false, accept
    /// the dev API key instead. Always set true in production.</summary>
    public bool UseMtls { get; set; }

    /// <summary>The shared secret of earlier releases, expected in the <c>X-RA-ApiKey</c> header. Taken beside
    /// signed calls while it is set, so a deployment can move over without a gap; remove it afterwards. Outside
    /// Development it must be a random key of at least <see cref="RaApiKey.MinimumLength"/> characters (checked
    /// at startup).</summary>
    public string? ApiKey { get; set; }

    /// <summary>True takes signed calls alone, whatever <see cref="ApiKey"/> holds.</summary>
    public bool SignedCallsOnly { get; set; }

    /// <summary>Who a call token must be made out to (<c>aud</c>). Unset: <see cref="RaCallToken.DefaultAudience"/>.</summary>
    public string? Audience { get; set; }

    /// <summary>Keys the portal may sign calls with, named here and not registered on the Portal keys page: for a
    /// deployment or the AppHost that sets the link up without a person.</summary>
    public List<RaConfiguredCallerKey> CallerKeys { get; set; } = [];

    /// <summary>
    /// The signature algorithms a call token is taken with, by their JOSE names. Unset: <c>ES256</c> and
    /// <c>ML-DSA-65</c>. <c>ML-DSA-44</c> and <c>ML-DSA-87</c> can be named too. Leaving one off ends its use.
    /// </summary>
    public string[]? CallAlgorithms { get; set; }

    /// <summary>Allow-listed RA client-certificate thumbprints (mTLS mode).</summary>
    public string[] AllowedClientCertThumbprints { get; set; } = [];
}

/// <summary>
/// Authorizes calls to the RA issuance API: a call the portal signed with a key the CA knows, or, while
/// <c>Ra:ApiKey</c> is still set, the shared key of earlier releases. With <c>Ra:UseMtls</c> the negotiated client
/// certificate's thumbprint is checked against the allow-list and nothing else is taken.
/// </summary>
static class RaAuth
{
    private const string CheckItem = "Sigyll.RaCallerCheck";

    public static RaCallerSettings CallerSettings(IConfiguration configuration)
    {
        var opts = configuration.GetSection("Ra").Get<RaOptions>() ?? new RaOptions();
        return RaCallerSettings.From(opts.Audience, opts.CallerKeys,
            sharedKeyAccepted: RaCallerSettings.TakesSharedKey(opts.UseMtls, opts.SignedCallsOnly, opts.ApiKey),
            algorithms: opts.CallAlgorithms);
    }

    /// <summary>
    /// Checks the call token against the request as it arrived, body included, and leaves the answer for
    /// <see cref="IsAuthorized"/>. Runs before the endpoint, which reads the body after it.
    /// </summary>
    public static async Task CheckTokenAsync(HttpContext http, string token)
    {
        http.Request.EnableBuffering();
        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int read;
            while ((read = await http.Request.Body.ReadAsync(buffer, http.RequestAborted)) > 0)
                hash.AppendData(buffer, 0, read);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
        http.Request.Body.Position = 0;

        http.Items[CheckItem] = await http.RequestServices.GetRequiredService<RaCallAuthenticator>().AuthenticateAsync(
            token, http.Request.Method, http.Request.Path + http.Request.QueryString,
            System.Buffers.Text.Base64Url.EncodeToString(hash.GetHashAndReset()), http.RequestAborted);
    }

    public static bool IsAuthorized(HttpContext http, RaOptions opts)
    {
        if (opts.UseMtls)
        {
            var clientCert = http.Connection.ClientCertificate;
            if (clientCert == null) return false;
            return opts.AllowedClientCertThumbprints
                .Any(tp => string.Equals(tp, clientCert.Thumbprint, StringComparison.OrdinalIgnoreCase));
        }

        var check = http.Items.TryGetValue(CheckItem, out var found) ? found as RaCallerCheck : null;
        var admission = http.RequestServices.GetRequiredService<RaCallerSettings>().Admit(check,
            http.Request.Headers.TryGetValue("X-RA-ApiKey", out var provided) ? provided.ToString() : null, opts.ApiKey);

        if (admission.TokenProblem is not null)
            Log.Warning("RA call {Method} {Path} carried a token that was refused: {Problem} (key {KeyId})",
                http.Request.Method, http.Request.Path, admission.TokenProblem, check?.KeyId);
        if (!admission.Admitted)
            return false;

        if (admission.By == RaCallToken.BySignedCall)
            Log.Information("RA call {Method} {Path} taken as a signed call from {Caller} (key {KeyId})",
                http.Request.Method, http.Request.Path, check?.CallerName, check?.KeyId);
        else
            Log.Information("RA call {Method} {Path} taken with the shared key", http.Request.Method, http.Request.Path);
        http.Response.Headers[RaCallToken.AcceptedByHeader] = admission.By;
        // Only a caller that holds the shared key is told why its token was not taken.
        if (admission.TokenProblem is not null)
            http.Response.Headers[RaCallToken.TokenProblemHeader] =
                System.Text.RegularExpressions.Regex.Replace(admission.TokenProblem, @"[^\x20-\x7E]", "?");
        return true;
    }
}

/// <summary>The app's entry point, visible to the integration tests' host.</summary>
public partial class Program;
