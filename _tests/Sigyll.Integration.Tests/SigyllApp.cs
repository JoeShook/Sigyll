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
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sigyll.Common.Data;
using Sigyll.Common.Data.Entities;
using Sigyll.Common.Security;
using Sigyll.Data;
using Sigyll.Services;
using Sigyll.Tests;
using Testcontainers.PostgreSql;

namespace Sigyll.Integration.Tests;

[CollectionDefinition(Name)]
public sealed class SigyllAppCollection : ICollectionFixture<SigyllApp>
{
    public const string Name = "Sigyll";
}

/// <summary>
/// Sigyll as it runs in production: its own startup (Program.cs), over PostgreSQL in Docker with the schema the
/// Flyway scripts in dist/AlloyDB build. One app per test run; Serilog's startup logger allows only one host.
/// </summary>
public sealed class SigyllApp : IAsyncLifetime
{
    public const string Password = "Correct-horse-battery-1";

    /// <summary>The setup account made from Auth:BootstrapAdmin; only <c>SetupAccountFlowTests</c> signs in with it.</summary>
    public const string SetupAccount = "admin@sigyll.test";

    /// <summary>Sessions end this long after sign-in, however active; short enough to test.</summary>
    public static readonly TimeSpan MaxSessionLength = TimeSpan.FromSeconds(15);

    public const string JobTriggerIssuer = "https://tokens.sigyll.test";
    public const string JobTriggerAudience = "https://ca.sigyll.test";
    public const string JobTriggerCaller = "scheduler@sigyll.test";

    /// <summary>The key the job trigger's issuer signs identity tokens with.</summary>
    public RsaSecurityKey JobTriggerIssuerKey { get; } = new(RSA.Create(2048)) { KeyId = "test" };

    /// <summary>The key the RA API takes in this run: random, made when the fixture is.</summary>
    public string RaApiKey { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    /// <summary>A caller of the RA API, as the portal is: no cookies, the API key on every call.</summary>
    public HttpClient RaClient()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        client.DefaultRequestHeaders.Add("X-RA-ApiKey", RaApiKey);
        return client;
    }

    /// <summary>Runs something with the app's services, as a test's arrange or assert step.</summary>
    public async Task<T> WithServicesAsync<T>(Func<IServiceProvider, Task<T>> work)
    {
        using var scope = _factory.Services.CreateScope();
        return await work(scope.ServiceProvider);
    }

    private readonly PostgreSqlContainer _postgres = new PostgreSqlBuilder("postgres:18.7")
        .WithDatabase("sigil")
        .Build();

    private WebApplicationFactory<Program> _factory = null!;

    public async Task InitializeAsync()
    {
        await _postgres.StartAsync();
        var appDatabase = await FlywaySchema.CreateAppRoleAsync(_postgres.GetConnectionString(), "sigil");
        await FlywaySchema.ApplyAsync(_postgres.GetConnectionString(), "sigil");

        // Program reads its configuration while registering services, before a test host could add any, so the
        // settings go in as environment variables, as a deployment's would.
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
        Environment.SetEnvironmentVariable("ConnectionStrings__SigyllDb", appDatabase);
        Environment.SetEnvironmentVariable("KeyProtection__MasterKey", Convert.ToBase64String(new byte[32]));
        Environment.SetEnvironmentVariable("Auth__BootstrapAdmin__Email", SetupAccount);
        Environment.SetEnvironmentVariable("Auth__BootstrapAdmin__Password", Password);
        Environment.SetEnvironmentVariable("Auth__Session__MaxSessionLength", MaxSessionLength.ToString());
        // Every request checks its session against the account, so a test need not wait out the interval.
        Environment.SetEnvironmentVariable("Auth__Session__AccountCheckInterval", TimeSpan.Zero.ToString());
        Environment.SetEnvironmentVariable("Ra__ApiKey", RaApiKey);
        Environment.SetEnvironmentVariable("Jobs__Trigger__Issuer", JobTriggerIssuer);
        Environment.SetEnvironmentVariable("Jobs__Trigger__Audience", JobTriggerAudience);
        Environment.SetEnvironmentVariable("Jobs__Trigger__Email", JobTriggerCaller);

        // The trigger's issuer doesn't exist, so its signing key is handed over here and not fetched.
        var issuer = new OpenIdConnectConfiguration { Issuer = JobTriggerIssuer };
        issuer.SigningKeys.Add(JobTriggerIssuerKey);
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(host => host.ConfigureTestServices(services =>
        {
            services.RemoveAll<JobTriggerAuth>();
            services.AddSingleton(new JobTriggerAuth(
                new JobTriggerOptions { Issuer = JobTriggerIssuer, Audience = JobTriggerAudience, Email = JobTriggerCaller },
                new StaticConfigurationManager<OpenIdConnectConfiguration>(issuer)));
        }));
        _ = _factory.Server;   // start it now, not in the first test's time
    }

    public async Task DisposeAsync()
    {
        await _factory.DisposeAsync();
        await _postgres.DisposeAsync();
    }

    /// <summary>A browser: keeps cookies, follows redirects, speaks HTTPS (the session cookie is Secure).</summary>
    public HttpClient Browser() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = true,
        HandleCookies = true,
    });

    /// <summary>A new operator with a role and, if asked, the authenticator app; returns its authenticator key.</summary>
    public async Task<string?> CreateOperatorAsync(string email, bool authenticator = true, string role = SigyllRoles.Auditor)
    {
        using var scope = _factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        var user = new SigyllUser { UserName = email, Email = email, EmailConfirmed = true };
        (await users.CreateAsync(user, Password)).Succeeded.ShouldBeTrue();
        (await users.AddToRoleAsync(user, role)).Succeeded.ShouldBeTrue();
        if (!authenticator)
            return null;
        await users.ResetAuthenticatorKeyAsync(user);
        await users.SetTwoFactorEnabledAsync(user, true);
        return await users.GetAuthenticatorKeyAsync(user);
    }

    /// <summary>The roles an account holds.</summary>
    public async Task<IList<string>> RolesAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        return await users.GetRolesAsync((await users.FindByEmailAsync(email))!);
    }

    public async Task<IReadOnlyList<string>> RecoveryCodesAsync(string email)
    {
        using var scope = _factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<SigyllUser>>();
        return [.. (await users.GenerateNewTwoFactorRecoveryCodesAsync((await users.FindByEmailAsync(email))!, 10))!];
    }

    /// <summary>The database as the role that owns the schema, as Flyway sees it; the app signs in as another role.</summary>
    public string OwnerConnectionString => _postgres.GetConnectionString();

    /// <summary>Runs SQL against the database directly, as someone with database access could.</summary>
    public Task ExecuteSqlAsync(string sql) => FlywaySchema.ExecuteAsync(_postgres.GetConnectionString(), sql);

    /// <summary>The audit trail's events naming this account, oldest first, as stored in PostgreSQL.</summary>
    public async Task<List<AuditEvent>> AuditEventsAsync(string account)
    {
        var dbFactory = _factory.Services.GetRequiredService<IDbContextFactory<SigyllDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        return await db.AuditEvents.AsNoTracking()
            .Where(e => e.Actor == account || e.EntityName == account)
            .OrderBy(e => e.Id)
            .ToListAsync();
    }
}
