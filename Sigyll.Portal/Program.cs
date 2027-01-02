using Microsoft.AspNetCore.DataProtection;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.FluentUI.AspNetCore.Components;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Components;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Data;
using Sigyll.Portal.Services;
using Sigyll.Portal.Services.Acme;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Portal.Services.SignIn;
using Sigyll.ServiceDefaults;

var builder = WebApplication.CreateBuilder(args);

// Tls:PostQuantumOnly: before anything opens a connection, so every one of them follows it.
Sigyll.Contracts.PostQuantumTls.Apply(builder.Configuration.GetValue<bool>(Sigyll.Contracts.PostQuantumTls.SettingName));

// Check how the services fit together when the portal starts, in every environment. ASP.NET Core does this
// only in Development, so a mistake would otherwise show there and nowhere else, tests included.
builder.Host.UseDefaultServiceProvider(options =>
{
    options.ValidateScopes = true;
    options.ValidateOnBuild = true;
});

// Aspire service defaults (OTel, health checks, service discovery) when running under the AppHost.
var useServiceDefaults = builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"] is not null;
if (useServiceDefaults)
{
    builder.AddServiceDefaults();
}

// Add services to the container.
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

builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<IdentityRedirectManager>();
builder.Services.AddScoped<AuthenticationStateProvider, IdentityRevalidatingAuthenticationStateProvider>();

builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = IdentityConstants.ApplicationScheme;
        options.DefaultSignInScheme = IdentityConstants.ExternalScheme;
    })
    .AddIdentityCookies();
// Sign-in through an OpenID Connect provider, when Auth:Provider names one. The portal's own accounts stay.
builder.Services.AddProviderSignIn();

// No connection string is shipped; without a usable one the portal stops here and says how to set it.
var connectionString = builder.Configuration.GetConnectionString("PortalDb") ?? "";
if (DatabaseConnection.Problem(connectionString, "PortalDb", builder.Environment.IsDevelopment()) is { } databaseProblem)
    throw new InvalidOperationException(databaseProblem);
// The portal never uses Kerberos. Left on, the driver asks for GSS encryption on every new connection, and on a
// Linux image without the Kerberos library each attempt logs "libgssapi_krb5.so.2: cannot open shared object file".
// A connection string that sets the mode itself is left alone.
var portalDbAsWritten = new System.Data.Common.DbConnectionStringBuilder { ConnectionString = connectionString };
if (!portalDbAsWritten.Keys.Cast<string>().Any(key => key.Replace(" ", "").Equals("GssEncryptionMode", StringComparison.OrdinalIgnoreCase)))
{
    connectionString = new Npgsql.NpgsqlConnectionStringBuilder(connectionString)
    {
        GssEncryptionMode = Npgsql.GssEncryptionMode.Disable
    }.ConnectionString;
}
builder.Services.AddDbContext<PortalDbContext>(options =>
    options.UseNpgsql(connectionString));

// The keys behind sign-in cookies and anti-forgery tokens live in the database, so a restart or a second
// instance doesn't sign everyone out. The portal's own signing keys (its calls to the CA, a sign-in provider) are
// encrypted with them. They are encrypted themselves with KeyProtection:MasterKey (base64 of 32 bytes); only in
// Development does the portal start without it.
if (builder.Configuration["KeyProtection:MasterKey"] is { Length: > 0 } signInMasterKey)
    Sigyll.ServiceDefaults.SignInKeyProtection.UseMasterKey(
        Sigyll.ServiceDefaults.SignInKeyProtection.ParseMasterKey(signInMasterKey));
else if (!builder.Environment.IsDevelopment())
    throw new InvalidOperationException(
        "No master key is configured, so the keys behind sign-in cookies and the portal's own signing keys would be stored " +
        "in plain text. Set KeyProtection__MasterKey from the deployment's secret store (base64 of 32 random bytes; the " +
        "portal's own, not the CA's). Keep a copy of the key: what it encrypts can't be read without it.");
builder.Services.AddDataProtection()
    .SetApplicationName("Sigyll.Portal")
    .PersistKeysToDbContext<PortalDbContext>();
builder.Services.Configure<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>(options =>
    options.XmlEncryptor = new Sigyll.ServiceDefaults.SignInKeyXmlEncryptor());
builder.Services.AddDatabaseDeveloperPageExceptionFilter();

builder.Services.AddIdentityCore<PortalUser>(options =>
    {
        options.SignIn.RequireConfirmedAccount = true;
        options.Stores.SchemaVersion = IdentitySchemaVersions.Version3;
        // Five failed passwords or codes in a row lock an account for 15 minutes, as on the CA.
        options.Lockout.AllowedForNewUsers = true;
        options.Lockout.MaxFailedAccessAttempts = 5;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    })
    .AddRoles<IdentityRole>()
    .AddEntityFrameworkStores<PortalDbContext>()
    // Every sign-in attempt, lockout and sign-out, and each change to one's own sign-in security, goes to the audit
    // trail.
    .AddUserManager<PortalUserManager>()
    .AddSignInManager<PortalSignInManager>()
    .AddDefaultTokenProviders()
    // In place of Identity's own, which takes the same code again while its time lasts.
    .AddTokenProvider<PortalAuthenticatorTokenProvider>(TokenOptions.DefaultAuthenticatorProvider);
builder.Services.AddScoped<PortalAuditTrail>();
builder.Services.AddScoped<Sigyll.Portal.Services.Staff.StaffAuthority>();
builder.Services.AddScoped<Sigyll.Portal.Services.Staff.StaffService>();
builder.Services.AddScoped<Sigyll.Portal.Services.Status.PortalStatusService>();
// How long anyone stays signed in: Auth:Session. After the identity cookies, whose events it adds to.
builder.Services.AddPortalSession(builder.Configuration);
// A role given or taken away, and a changed password, end the account's open sessions within a minute, not half an hour.
builder.Services.AddOptions<SecurityStampValidatorOptions>().Configure<IOptions<PortalSessionOptions>>((o, session) =>
{
    o.ValidationInterval = session.Value.AccountCheckInterval;
    // The check rebuilds the session from the account; what belongs to this session and not to the account is kept:
    // when it began, how it was signed in, and what the sign-in provider said about it.
    o.OnRefreshingPrincipal = refresh =>
    {
        if (refresh.NewPrincipal?.Identity is ClaimsIdentity renewed && refresh.CurrentPrincipal is { } current)
        {
            foreach (var type in new[]
                     {
                         ProviderSignIn.SessionClaim, ProviderSignIn.SecondFactorClaim,
                         PortalSession.StartClaimType, PortalSession.IdClaimType,
                         ClaimTypes.AuthenticationMethod, "amr",
                     })
            {
                if (current.FindFirst(type) is { } kept && !renewed.HasClaim(c => c.Type == type))
                    renewed.AddClaim(new Claim(kept.Type, kept.Value));
            }
        }
        return Task.CompletedTask;
    };
});
builder.Services.AddScoped<EmailCodes>();
builder.Services.AddScoped<EmailProof>();

builder.Services.AddAuthorization();

// Pin the passkey Relying Party ID explicitly. A CA must not infer the RP ID from the host
// header (credential-scoping risk) — see IdentityPasskeyOptions.ServerDomain guidance.
builder.Services.Configure<IdentityPasskeyOptions>(options =>
{
    options.ServerDomain = builder.Configuration["Portal:Passkey:ServerDomain"];
});

// Portal services: catalog (cached), classification policy, http-01 validation, CA client, workflow.
builder.Services.Configure<PortalOptions>(builder.Configuration.GetSection("Portal"));
builder.Services.AddMemoryCache();
// http-01 challenge URLs name the requester's host, so their fetches go through the outbound fetch policy.
builder.Services.AddOutboundFetchClient("dv", builder.Configuration);
builder.Services.AddHttpClient<CaApiClient>((sp, client) =>
    {
        var opts = sp.GetRequiredService<IOptions<PortalOptions>>().Value;
        if (!string.IsNullOrWhiteSpace(opts.CaBaseUrl))
            client.BaseAddress = new Uri(opts.CaBaseUrl);
    })
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var handler = new HttpClientHandler();
        var env = sp.GetRequiredService<IHostEnvironment>();
        var opts = sp.GetRequiredService<IOptions<PortalOptions>>().Value;
        // Dev convenience: accept the CA's local dev TLS cert. Production uses mTLS + real trust.
        if (env.IsDevelopment() && !opts.UseMtls)
            handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        return handler;
    });
// The portal's own key for its calls to the CA: made and replaced on the CA connection page.
Microsoft.Extensions.DependencyInjection.Extensions.ServiceCollectionDescriptorExtensions.TryAddSingleton(builder.Services, TimeProvider.System);
builder.Services.AddSingleton<Sigyll.Portal.Services.CaCall.CaCallKeyProtector>();
builder.Services.AddSingleton<Sigyll.Portal.Services.CaCall.CaCallSigner>();
builder.Services.AddScoped<Sigyll.Portal.Services.CaCall.CaCallKeyService>();
builder.Services.AddScoped<CatalogService>();
// Rows written before the CA's ids get theirs from the catalog, once, when the portal starts.
builder.Services.AddHostedService<Sigyll.Portal.Services.ReferenceIds>();
// The CA shows who asked for a certificate by name; it is told the names here, and again when they change.
builder.Services.AddHostedService<Sigyll.Portal.Services.PartyNames>();
builder.Services.AddSingleton<IssuancePolicyService>();
builder.Services.AddScoped<DomainValidationService>();
builder.Services.AddScoped<ExchangePurposeService>();
builder.Services.AddScoped<OrganizationService>();
builder.Services.AddScoped<Sigyll.Portal.Services.PortalCertificateSearchService>();
builder.Services.AddScoped<RequestWorkflowService>();
builder.Services.AddScoped<RequesterOverviewService>();

// Links in mail and the address apps prove themselves to are never taken from a request's own host.
builder.Services.AddScoped<PublicAddress>();
if (PublicAddress.Problem(builder.Configuration, builder.Environment.IsDevelopment()) is { } addressProblem)
    throw new InvalidOperationException(addressProblem);

// The ACME server (RFC 8555). Registered always; its endpoints answer only while Acme:Enabled is true.
builder.Services.AddAcmeServer(builder.Configuration);

// API access for apps: registration, the token endpoint (/connect/token) and the API it guards (/api/v1).
builder.Services.AddApiAccess(builder.Configuration);
builder.Services.AddApiOpenApi();

// Account mail (confirm an address, reset a password) goes through the mail server in Portal:Email. With none
// configured nothing is sent, and Development shows the confirmation link on the page instead.
var emailSettings = builder.Configuration.GetSection(Sigyll.Portal.Services.Email.PortalEmailOptions.Section);
var email = emailSettings.Get<Sigyll.Portal.Services.Email.PortalEmailOptions>() ?? new();
if (email.Problems(builder.Environment.IsDevelopment()).ToList() is { Count: > 0 } emailProblems)
    throw new InvalidOperationException(string.Join(" ", emailProblems));
builder.Services.Configure<Sigyll.Portal.Services.Email.PortalEmailOptions>(emailSettings);
if (email.IsConfigured)
{
    builder.Services.AddSingleton<Sigyll.Portal.Services.Email.SmtpEmailSender>();
    builder.Services.AddSingleton<IEmailSender<PortalUser>>(s => s.GetRequiredService<Sigyll.Portal.Services.Email.SmtpEmailSender>());
    // With a mail server, requesters may have a sign-in code mailed to them as their second step (EmailCodes).
    builder.Services.AddSingleton<Sigyll.Portal.Services.Email.ISignInCodeMailer>(s => s.GetRequiredService<Sigyll.Portal.Services.Email.SmtpEmailSender>());
}
else
    builder.Services.AddSingleton<IEmailSender<PortalUser>, IdentityNoOpEmailSender>();

builder.Services.AddHsts(options => options.MaxAge = TimeSpan.FromDays(365));

var app = builder.Build();

if (!SignInKeyProtection.IsEnabled)
    app.Logger.LogWarning("No master key is configured, so the keys behind sign-in cookies and the portal's own signing keys "
        + "are stored in plain text (KeyProtection:MasterKey). Outside Development the portal does not start like this");

// A key handed over in the settings is read now, so one that does not read stops the portal here and not at its first call.
if (app.Services.GetRequiredService<Sigyll.Portal.Services.CaCall.CaCallSigner>().SetByDeployment)
    app.Logger.LogInformation("Calls to the CA are signed with the key from Portal:CaCall:PrivateKey");

// Seed data. The schema is Flyway's (dist/AlloyDB/portal), applied before the portal starts.
using (var scope = app.Services.CreateScope())
{
    // Before anything is written: the role the portal signs in as must not be able to undo the audit trail.
    await AuditTrailOwnership.EnforceAsync(scope.ServiceProvider.GetRequiredService<PortalDbContext>().Database.GetDbConnection(),
        "portal", app.Environment.IsDevelopment(), app.Logger);

    // Seed roles and, in Development, demo accounts. Requesters only need to be authenticated (no role);
    // RA/PortalAdmin gate the RA queue. Passkeys can be enrolled after first sign-in under Account → Manage.
    var roleMgr = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
    foreach (var role in new[] { "Requester", "RA", "PortalAdmin" })
        if (!await roleMgr.RoleExistsAsync(role))
            await roleMgr.CreateAsync(new IdentityRole(role));

    var userMgr = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();
    // The demo accounts have published passwords: Development only.
    if (app.Environment.IsDevelopment())
    {
        await SeedUserAsync(userMgr, "admin@sigyll.local", "Passw0rd!", "RA", "PortalAdmin");
        await SeedUserAsync(userMgr, "requester@sigyll.local", "Passw0rd!");
    }
    await SeedBootstrapAdminAsync(userMgr, builder.Configuration, app.Logger);
}

// The first PortalAdmin comes from configuration (Auth:BootstrapAdmin:Email/Password, supplied by the deployment's
// secret store) and is created only while no PortalAdmin exists. Like all staff, they must add a second factor
// before they can do anything else.
static async Task SeedBootstrapAdminAsync(UserManager<PortalUser> userMgr, IConfiguration config, ILogger logger)
{
    if ((await userMgr.GetUsersInRoleAsync("PortalAdmin")).Count > 0)
        return;

    var email = config["Auth:BootstrapAdmin:Email"];
    var password = config["Auth:BootstrapAdmin:Password"];
    if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
    {
        logger.LogWarning("No PortalAdmin account exists and Auth:BootstrapAdmin:Email/Password is not configured: "
            + "nobody can work the RA queue until one is configured and the portal restarted.");
        return;
    }

    var admin = new PortalUser { UserName = email, Email = email, EmailConfirmed = true, DisplayName = "Bootstrap Admin" };
    var result = await userMgr.CreateAsync(admin, password);
    if (result.Succeeded)
    {
        await userMgr.AddToRolesAsync(admin, ["RA", "PortalAdmin"]);
        logger.LogWarning("Bootstrap admin '{Email}' created from configuration. Sign in, add a second factor, "
            + "and change the password.", email);
    }
    else
    {
        logger.LogError("Failed to create bootstrap admin: {Errors}", string.Join("; ", result.Errors.Select(e => e.Description)));
    }
}

static async Task SeedUserAsync(UserManager<PortalUser> userMgr, string email, string password, params string[] roles)
{
    if (await userMgr.FindByEmailAsync(email) is not null) return;
    var user = new PortalUser
    {
        UserName = email,
        Email = email,
        EmailConfirmed = true,
        DisplayName = email.Split('@')[0],
    };
    var result = await userMgr.CreateAsync(user, password);
    if (result.Succeeded && roles.Length > 0)
        await userMgr.AddToRolesAsync(user, roles);
}

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseMigrationsEndPoint();
}
else
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseHttpsRedirection();
// The sign-in and sign-out buttons are forms that end up at the sign-in provider, when there is one.
var signInProvider = app.Services.GetRequiredService<IOptions<ProviderOptions>>();
// Asked on each response: a portal admin can change the provider while the portal runs.
app.UseSecurityHeaders(() => signInProvider.Value.FormTargets);

// An app's key-bound access token comes as "Authorization: DPoP <token>".
app.UseApiAccessDpop();
app.UseAuthentication();
// A session that just ended for a limit is told so, before anything leads on to the sign-in provider.
app.UsePortalSession();
// With a sign-in provider set up, the portal's own sign-in is closed.
app.UseProviderOnlySignIn();
// RA staff without a second factor can only set one up.
app.UseStaffMfaEnrollment();
app.UseAuthorization();
app.UseAntiforgery();

if (useServiceDefaults)
{
    app.MapDefaultEndpoints(); // Aspire health checks (/health, /alive)
}

app.MapStaticAssets();
app.MapRazorComponents<App>()
    // Blazor sends its own frame-ancestors policy ('self' by default); match the app's: never framed.
    .AddInteractiveServerRenderMode(options => options.ContentSecurityFrameAncestorsPolicy = "'none'");

// Add additional endpoints required by the Identity /Account Razor components.
app.MapAdditionalIdentityEndpoints();
app.MapPortalSession();

// ACME clients authenticate with their account key (a signed request), never with a portal session.
app.MapAcmeServer();

// Apps authenticate to the token endpoint with a signed assertion and to the API with the token it gives.
app.MapApiAccess();

// Authenticated download of an issued certificate / chain (requester-owned only).
app.MapGet("/requests/{id:int}/download/cert", async (int id, HttpContext http, PortalDbContext db) =>
{
    var userId = http.User.FindFirstValue(ClaimTypes.NameIdentifier);
    var r = await db.CertificateRequests.FindAsync(id);
    if (r is null || r.RequesterId != userId || string.IsNullOrEmpty(r.CertificatePem))
        return Results.NotFound();
    return Results.File(Encoding.UTF8.GetBytes(r.CertificatePem), "application/x-pem-file", $"request-{id}.cer");
}).RequireAuthorization();

app.MapGet("/requests/{id:int}/download/chain", async (int id, HttpContext http, PortalDbContext db) =>
{
    var userId = http.User.FindFirstValue(ClaimTypes.NameIdentifier);
    var r = await db.CertificateRequests.FindAsync(id);
    if (r is null || r.RequesterId != userId || string.IsNullOrEmpty(r.ChainPem))
        return Results.NotFound();
    return Results.File(Encoding.UTF8.GetBytes(r.ChainPem), "application/x-pem-file", $"request-{id}-chain.pem");
}).RequireAuthorization();

app.Run();

/// <summary>The app's entry point, visible to the integration tests' host.</summary>
public partial class Program;
