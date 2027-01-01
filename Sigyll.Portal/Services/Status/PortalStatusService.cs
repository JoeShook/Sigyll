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
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sigyll.Contracts;
using Sigyll.Portal.Components.Account;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Portal.Services.Email;
using Sigyll.Portal.Services.SignIn;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services.Status;

/// <summary>One thing the portal depends on: working, or what is wrong with it.</summary>
public sealed record PortalStatusCheck(bool Ok, string Text);

/// <summary>
/// How people sign in to this portal, and what a sign-in provider has to be told about it. The two paths are the
/// ones this portal answers on, so they are right to register whether or not a provider is set up yet.
/// </summary>
/// <param name="Provider">The provider's settings, or null when the portal signs people in itself.</param>
public sealed record PortalSignInStatus(string CallbackPath, string SignedOutCallbackPath, PortalProviderStatus? Provider);

/// <summary>The sign-in provider as this portal is set up for it. Names and choices only: no secret, no key.</summary>
public sealed record PortalProviderStatus(
    string Issuer,
    string ClientId,
    string DisplayName,
    string Proof,
    string Scopes,
    string SecondFactor,
    bool EmergencyAdminSignIn,
    bool AllowNewAccounts);

/// <summary>What the System status page shows. Counts, names and settings only: no secrets.</summary>
public sealed record PortalStatus(
    string Version,
    string Revision,
    string? Built,
    string Started,
    string? HostRevision,
    string Environment,
    HostRuntime Host,
    PortalStatusCheck Database,
    PortalStatusCheck? CertificateAuthority,
    string CertificateAuthorityAddress,
    string Mail,
    bool StaffSecondFactorRequired,
    string ApiIssuer,
    ApiIssuanceLimits ApiLimits,
    PortalSignInStatus SignIn,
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
    IOptions<ProviderOptions> provider,
    IOptionsMonitor<OpenIdConnectOptions> providerSignIn,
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
            HostRuntime.Current,
            database, authority,
            string.IsNullOrWhiteSpace(portal.Value.CaBaseUrl) ? "(not set)" : portal.Value.CaBaseUrl,
            mail.IsConfigured ? $"{mail.Host}:{mail.Port}, from {mail.FromAddress}" : "Not set up: no account mail is sent",
            StaffMfa.IsRequired(configuration, environment),
            PublicAddress.Issuer(configuration)?.AbsoluteUri ?? "The address each request arrives on",
            limits.Value,
            ReadSignIn(provider.Value),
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

    /// <summary>
    /// Whether the sign-in provider answers and is the one the settings name, by reading its discovery document.
    /// Null when there is no provider. Gives up after 10 seconds.
    /// </summary>
    public async Task<PortalStatusCheck?> CheckProviderAsync(ClaimsPrincipal admin, CancellationToken ct = default)
    {
        DemandAdmin(admin);
        var settings = provider.Value;
        if (!settings.IsEnabled)
            return null;
        try
        {
            // The wait is on the task: the fetch itself does not stop when asked to.
            var discovery = await providerSignIn.Get(ProviderSignIn.Scheme).ConfigurationManager!.GetConfigurationAsync(ct)
                .WaitAsync(TimeSpan.FromSeconds(10), ct);
            // A sign-in is taken only from the issuer exactly as set, to the last slash.
            if (!string.Equals(discovery.Issuer, settings.Issuer, StringComparison.Ordinal))
                return new PortalStatusCheck(false,
                    $"Answering, but it names itself \"{discovery.Issuer}\". Set Issuer to exactly that, or no sign-in is taken.");
            return new PortalStatusCheck(true, string.IsNullOrEmpty(discovery.EndSessionEndpoint)
                ? "Answering. It offers no sign-out address, so signing out here leaves its own session open."
                : "Answering");
        }
        catch (InvalidOperationException ex) when (ex.Message.StartsWith(ProviderOptions.Section, StringComparison.Ordinal))
        {
            // One of this portal's own settings does not add up; the message names it and holds no secret.
            return new PortalStatusCheck(false, ex.Message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "System status: the sign-in provider did not answer");
            return new PortalStatusCheck(false, ex is TimeoutException
                ? "This portal could not reach it within 10 seconds. If its address opens in a browser, the portal's own network has no way out to it."
                : ProviderSignIn.RefusedAddress(ex, settings.Issuer!) ?? "Not answering at its issuer address. The details are in the log.");
        }
    }

    private static PortalSignInStatus ReadSignIn(ProviderOptions settings)
    {
        static string Or(string? set, string standard) => string.IsNullOrWhiteSpace(set) ? standard : set;
        static string List(IEnumerable<string>? values) => string.Join(", ", values ?? []);

        var rule = settings.SecondFactor;
        var secondFactor = rule.Amr is null && rule.Acr is null
            ? "amr contains mfa"
            : string.Join("; or ", new[] { ("amr", List(rule.Amr)), ("acr", List(rule.Acr)) }
                .Where(part => part.Item2.Length > 0).Select(part => $"{part.Item1} is one of: {part.Item2}"));
        return new PortalSignInStatus(
            Or(settings.CallbackPath, ProviderSignIn.CallbackPath),
            Or(settings.SignedOutCallbackPath, ProviderSignIn.SignedOutCallbackPath),
            !settings.IsEnabled ? null : new PortalProviderStatus(
                settings.Issuer!, settings.ClientId!, settings.DisplayName,
                settings.PublicClient ? "Nothing: a public client, protected by PKCE alone"
                    : settings.UsesClientKey ? "Its own signing key (private_key_jwt)" + (string.IsNullOrWhiteSpace(settings.ClientKeyId) ? "" : $", key id {settings.ClientKeyId}")
                    : !string.IsNullOrEmpty(settings.ClientSecret) ? "A client secret"
                    : "Not set: one of ClientKey, ClientKeyPath, ClientSecret or PublicClient is needed",
                List(settings.Scopes is { Count: > 0 } scopes ? scopes : ["openid", "email"]),
                secondFactor.Length > 0 ? secondFactor : "nothing counts: both lists are empty",
                settings.EmergencyAdminSignIn, settings.AllowNewAccounts));
    }

    private const string OnlyAdmin = "Only portal admins see the system status.";

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandAdmin(ClaimsPrincipal admin) => StaffAuthority.DemandAdminSession(admin, OnlyAdmin);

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
