#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Portal.Services.Email;

namespace Sigyll.Portal.Services.Status;

/// <summary>One thing the portal depends on: working, or what is wrong with it.</summary>
public sealed record PortalStatusCheck(bool Ok, string Text);

/// <summary>What the System status page shows. Counts, names and settings only: no secrets.</summary>
public sealed record PortalStatus(
    string Version,
    string Revision,
    string? Built,
    string Started,
    string? HostRevision,
    string Environment,
    PortalStatusCheck Database,
    PortalStatusCheck? CertificateAuthority,
    string CertificateAuthorityAddress,
    string Mail,
    bool StaffSecondFactorRequired,
    string ApiIssuer,
    ApiIssuanceLimits ApiLimits,
    int? Accounts,
    int? Staff,
    int? StaffWithoutSecondFactor,
    int? RequestsWaitingForStaff,
    int? ApiClientsWaitingForStaff,
    int? ApiClientsApproved,
    int? ApiCertificatesLastDay,
    DateTimeOffset CheckedAt);

/// <summary>
/// How this portal is doing, for a portal admin: which build is running, whether its database and the CA answer,
/// how it is set up, and what is waiting. Each check stands alone, so one that fails still leaves the rest.
/// </summary>
public class PortalStatusService(
    IServiceScopeFactory scopes,
    CaApiClient ca,
    IOptions<PortalOptions> portal,
    IOptions<PortalEmailOptions> email,
    IOptions<ApiIssuanceLimits> limits,
    IConfiguration configuration,
    IHostEnvironment environment,
    ILogger<PortalStatusService> logger)
{
    private static readonly DateTime StartedUtc = ReadStarted();

    /// <summary>
    /// The status. Asking the CA can take seconds when it is down, so a page passes false for
    /// <paramref name="checkAuthority"/>, shows the rest, and then calls <see cref="CheckAuthorityAsync"/>.
    /// </summary>
    public async Task<PortalStatus> GetAsync(ClaimsPrincipal admin, bool checkAuthority = true, CancellationToken ct = default)
    {
        DemandAdmin(admin);

        var (version, revision, built) = ReadBuild();
        int? accounts = null, staff = null, staffWithout = null, requests = null, pendingClients = null, approvedClients = null, issued = null;
        PortalStatusCheck database;
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();

            accounts = await db.Users.CountAsync(ct);
            var staffAccounts = new Dictionary<string, PortalUser>();
            foreach (var role in StaffMfa.StaffRoles)
                foreach (var user in await users.GetUsersInRoleAsync(role))
                    staffAccounts[user.Id] = user;
            staff = staffAccounts.Count;
            staffWithout = 0;
            foreach (var user in staffAccounts.Values)
                if (!await StaffMfa.HasSecondFactorAsync(users, user))
                    staffWithout++;

            requests = await db.CertificateRequests.CountAsync(r => r.Status == RequestStatus.PendingRaApproval, ct);
            pendingClients = await db.ApiClients.CountAsync(c => c.Status == ApiClientStatus.Pending, ct);
            approvedClients = await db.ApiClients.CountAsync(c => c.Status == ApiClientStatus.Approved, ct);
            var dayAgo = DateTimeOffset.UtcNow.AddDays(-1);
            issued = await db.ApiCertificates.CountAsync(c => c.CreatedAt >= dayAgo, ct);
            database = new PortalStatusCheck(true, "Connected");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "System status: the database check failed");
            database = new PortalStatusCheck(false, "Not answering. The details are in the log.");
        }

        var authority = checkAuthority ? await CheckAuthorityAsync(admin, ct) : null;

        var mail = email.Value;
        return new PortalStatus(
            version, revision, built, Stamp(StartedUtc),
            System.Environment.GetEnvironmentVariable("K_REVISION"),
            environment.EnvironmentName,
            database, authority,
            string.IsNullOrWhiteSpace(portal.Value.CaBaseUrl) ? "(not set)" : portal.Value.CaBaseUrl,
            mail.IsConfigured ? $"{mail.Host}:{mail.Port}, from {mail.FromAddress}" : "Not set up: no account mail is sent",
            StaffMfa.IsRequired(configuration, environment),
            configuration["ApiAccess:Issuer"] is { Length: > 0 } issuer ? issuer : "The address each request arrives on",
            limits.Value,
            accounts, staff, staffWithout, requests, pendingClients, approvedClients, issued,
            DateTimeOffset.UtcNow);
    }

    /// <summary>Whether the CA answers the portal, by asking for its catalog. Gives up after 5 seconds.</summary>
    public async Task<PortalStatusCheck> CheckAuthorityAsync(ClaimsPrincipal admin, CancellationToken ct = default)
    {
        DemandAdmin(admin);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var catalog = await ca.GetCatalogAsync(timeout.Token);
            return catalog == null
                ? new PortalStatusCheck(false, "Answered, but with no catalog.")
                : new PortalStatusCheck(true,
                    $"Answering: {Count(catalog.TrustDomains.Count, "trust domain")}, {Count(catalog.Profiles.Count, "certificate profile")} offered");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "System status: the CA did not answer");
            return new PortalStatusCheck(false, "Not answering. The details are in the log.");
        }
    }

    private static void DemandAdmin(ClaimsPrincipal admin)
    {
        if (admin.Identity?.IsAuthenticated != true || !admin.IsInRole("PortalAdmin"))
            throw new UnauthorizedAccessException("Only portal admins see the system status.");
    }

    private static string Count(int n, string what) => n == 1 ? $"1 {what}" : $"{n} {what}s";

    /// <summary>The version, the commit and when the portal's own file was compiled.</summary>
    private static (string Version, string Revision, string? Built) ReadBuild()
    {
        var informational = typeof(PortalStatusService).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Trim() ?? "";
        var plus = informational.IndexOf('+');
        var version = plus < 0 ? informational : informational[..plus];
        // The deployment's stamp wins; a build inside a git checkout carries the commit after "+".
        var revision = System.Environment.GetEnvironmentVariable("SIGYLL_REVISION")?.Trim();
        if (string.IsNullOrEmpty(revision) && plus >= 0)
            revision = informational[(plus + 1)..];
        if (revision is { Length: > 12 } && revision.All(Uri.IsHexDigit))
            revision = revision[..12];

        string? built = null;
        try
        {
            var file = typeof(PortalStatusService).Assembly.Location;
            if (!string.IsNullOrEmpty(file) && File.Exists(file))
                built = Stamp(File.GetLastWriteTimeUtc(file));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
        }

        return (string.IsNullOrEmpty(version) ? "unknown" : version, string.IsNullOrEmpty(revision) ? "local build" : revision, built);
    }

    private static DateTime ReadStarted()
    {
        try
        {
            return System.Diagnostics.Process.GetCurrentProcess().StartTime.ToUniversalTime();
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
            return DateTime.UtcNow;
        }
    }

    private static string Stamp(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
}
