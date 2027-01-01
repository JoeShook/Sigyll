#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.Staff;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>How much one API client may ask for. Set under <c>ApiAccess:Limits</c>; 0 turns a limit off.</summary>
public sealed class ApiIssuanceLimits
{
    public const string Section = "ApiAccess:Limits";

    /// <summary>Certificates one client may be issued in any hour.</summary>
    public int CertificatesPerHour { get; set; } = 20;

    /// <summary>Certificates one client may be issued in any 24 hours.</summary>
    public int CertificatesPerDay { get; set; } = 100;

    /// <summary>Calls of any kind one client may make to the API in a minute, on each instance of the portal.</summary>
    public int RequestsPerMinute { get; set; } = 120;
}

/// <summary>
/// The limits that hold for one API client: its own hourly and daily numbers where a portal admin set them, the
/// portal's defaults otherwise. Calls a minute are the same for every client. 0 means no limit.
/// </summary>
public sealed record EffectiveApiLimits(int CertificatesPerHour, int CertificatesPerDay, int RequestsPerMinute)
{
    /// <summary>The most an admin may type for one client.</summary>
    public const int Max = 100_000;

    /// <summary>True when the number is the client's own, not the default.</summary>
    public bool OwnHourly { get; init; }
    public bool OwnDaily { get; init; }

    public static EffectiveApiLimits Of(ApiIssuanceLimits defaults, ApiClient client) =>
        Of(defaults, client.CertificatesPerHour, client.CertificatesPerDay);

    public static EffectiveApiLimits Of(ApiIssuanceLimits defaults, int? perHour, int? perDay) =>
        new(Math.Max(perHour ?? defaults.CertificatesPerHour, 0), Math.Max(perDay ?? defaults.CertificatesPerDay, 0),
            Math.Max(defaults.RequestsPerMinute, 0))
        {
            OwnHourly = perHour is not null,
            OwnDaily = perDay is not null,
        };

    /// <summary>As the API states them: each a number, or null for no limit.</summary>
    public ApiLimits ToJson() => new()
    {
        CertificatesPerHour = CertificatesPerHour > 0 ? CertificatesPerHour : null,
        CertificatesPerDay = CertificatesPerDay > 0 ? CertificatesPerDay : null,
        RequestsPerMinute = RequestsPerMinute > 0 ? RequestsPerMinute : null,
    };

    /// <summary>A limit in words: the number, or "No limit".</summary>
    public static string Words(int limit) => limit > 0 ? limit.ToString("N0", CultureInfo.InvariantCulture) : "No limit";
}

/// <summary>What an API client sends to ask for a certificate (<c>POST /api/v1/certificates</c>).</summary>
public sealed class CertificateOrder
{
    /// <summary>Required. The trust domain's id (<c>td_...</c>). With <c>profileId</c>, a pair from <c>GET /api/v1/profiles</c>.</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>Required. The certificate profile's id (<c>prof_...</c>).</summary>
    public string? ProfileId { get; set; }

    /// <summary>Required. 1 to 50 names, written to the certificate as sent, in the order sent.</summary>
    public List<CertificateOrderSan>? SubjectAltNames { get; set; }

    /// <summary>How long the certificate is to be valid. Left out: the profile's <c>maxValidityDays</c>. Never more than that.</summary>
    public int? ValidityDays { get; set; }

    /// <summary>Who the app is asking for, up to 256 characters, for the audit trail.</summary>
    public string? Requester { get; set; }

    /// <summary>The subject to ask for. Left out: the CSR's subject, or CN = the first name.</summary>
    public ClientSubject? Subject { get; set; }

    /// <summary>A PKCS #10 request, PEM: the app keeps its private key. Send this, or <c>keyAlgorithm</c> with <c>p12Password</c>, never both.</summary>
    public string? Csr { get; set; }

    /// <summary>In place of a CSR: the key the CA is to make, one of the profile's <c>keyAlgorithms</c>.</summary>
    public string? KeyAlgorithm { get; set; }

    /// <summary>Required with <c>keyAlgorithm</c>: the app's own password for the P12 the CA answers with, up to 256 characters. The portal does not keep it.</summary>
    public string? P12Password { get; set; }
}

/// <summary>One Subject Alternative Name.</summary>
/// <param name="Type"><c>uri</c>, <c>dns</c>, <c>email</c>, <c>ip</c> or <c>npi</c>.</param>
/// <param name="Value">The name.</param>
public sealed record CertificateOrderSan(string? Type, string? Value);

/// <summary>A refusal the API answers with: an RFC 9457 problem.</summary>
public sealed class ApiProblemException(
    int status, string code, string title, string? detail = null, TimeSpan? retryAfter = null, string? serialNumber = null,
    IReadOnlyList<string>? serialNumbers = null)
    : Exception(detail ?? title)
{
    public int Status { get; } = status;
    public string Code { get; } = code;
    public string Title { get; } = title;
    public string? Detail { get; } = detail;
    public TimeSpan? RetryAfter { get; } = retryAfter;
    public string? SerialNumber { get; } = serialNumber;

    /// <summary>The certificates the problem is about when there are several: those a run of a recipe made.</summary>
    public IReadOnlyList<string>? SerialNumbers { get; } = serialNumbers;
}

/// <summary>What came of an order: the record, the P12 when the CA made the key, and whether this is a repeat.</summary>
public sealed record CertificateOrderResult(ApiCertificate Certificate, string? Pkcs12Base64, bool P12IncludesRoot, bool Replayed);

/// <summary>A certificate record as staff see it: with the app that asked and the account that owns the app.</summary>
public sealed record ApiCertificateListing(ApiCertificate Certificate, string ClientId, string ClientName, string Owner);

/// <summary>Counts each client's calls in the current minute. Per instance: a brake, not a ledger.</summary>
public sealed class ApiRequestCounter(IOptions<ApiIssuanceLimits> limits, TimeProvider time)
{
    private readonly ConcurrentDictionary<string, (long Minute, int Count)> _counts = new();

    /// <summary>Counts one call; returns how long to wait when the client is over its limit, else null.</summary>
    public TimeSpan? Count(string clientId)
    {
        var limit = limits.Value.RequestsPerMinute;
        if (limit <= 0) return null;

        var seconds = time.GetUtcNow().ToUnixTimeSeconds();
        var minute = seconds / 60;
        var (_, count) = _counts.AddOrUpdate(clientId, (minute, 1),
            (_, current) => current.Minute == minute ? (minute, current.Count + 1) : (minute, 1));
        if (_counts.Count > 10_000)
            foreach (var stale in _counts.Where(c => c.Value.Minute != minute).Select(c => c.Key).ToList())
                _counts.TryRemove(stale, out _);
        return count > limit ? TimeSpan.FromSeconds(60 - seconds % 60) : null;
    }
}

/// <summary>
/// Certificates for API clients: which trust domains and profiles a client may use, asking the CA for one, the
/// record of every request, and revocation by the client or by staff. The portal holds no CA key; the CA signs,
/// and makes the key too where its trust domain allows it. Neither that key nor its P12 is kept anywhere.
/// </summary>
public class ApiIssuanceService(
    IServiceScopeFactory scopes, CaApiClient ca, CatalogService catalog, IOptions<ApiIssuanceLimits> limits,
    TimeProvider time, StaffAuthority authority, ILogger<ApiIssuanceService> logger)
{
    public const int MaxIdempotencyKeyLength = 128;
    public const int MaxPasswordLength = 256;
    public static readonly TimeSpan IdempotencyWindow = TimeSpan.FromHours(24);

    /// <summary>
    /// How long a request may stay unanswered before the portal gives it up. The CA answers within seconds; one
    /// still open after this was cut off, for example by a restart.
    /// </summary>
    public static readonly TimeSpan AbandonedAfter = TimeSpan.FromMinutes(10);

    public const string AbandonedError =
        "The portal stopped before the CA answered. Whether the CA issued a certificate is not known; staff can look for it on the CA.";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>The names revocation reasons go by in the API, with their RFC 5280 codes.</summary>
    public static readonly IReadOnlyDictionary<string, int> RevocationReasons = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
    {
        ["unspecified"] = 0,
        ["keyCompromise"] = 1,
        ["affiliationChanged"] = 3,
        ["superseded"] = 4,
        ["cessationOfOperation"] = 5,
        ["privilegeWithdrawn"] = 9,
    };

    public static string ReasonName(int? code) =>
        RevocationReasons.FirstOrDefault(r => r.Value == (code ?? 0)).Key ?? "unspecified";

    /// <summary>What the client may ask for: its grants whose trust domain still offers the profile in the CA's catalog.</summary>
    public async Task<List<ApiProfile>> ProfilesAsync(string clientId, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var grants = await db.ApiClientGrants.AsNoTracking()
            .Where(g => g.ApiClient.ClientId == clientId)
            .OrderBy(g => g.TrustDomainName).ThenBy(g => g.ProfileName)
            .ToListAsync(ct);
        if (grants.Count == 0) return [];

        // The same for every entry: the limit is the client's, not a grant's. Empty when it has none.
        var uriPrefixes = ApiNameRule.Of(await db.ApiClients.AsNoTracking()
            .Where(c => c.ClientId == clientId).Select(c => c.UriPrefixes).FirstOrDefaultAsync(ct)).UriPrefixes;

        var offered = await catalog.GetCatalogAsync(ct);
        var result = new List<ApiProfile>();
        var listed = new HashSet<(string TrustDomain, string Profile)>();
        foreach (var grant in grants)
        {
            if (offered.FindById(grant.TrustDomainId, grant.ProfileId) is not var (trustDomain, profile)) continue;
            // Two grants can mean one profile, when one is of a profile since merged into the other.
            if (!listed.Add((trustDomain.Id!, profile.Id!))) continue;
            result.Add(new ApiProfile
            {
                TrustDomainId = trustDomain.Id!,
                TrustDomain = trustDomain.Name,
                ProfileId = profile.Id!,
                Profile = profile.Name,
                Description = profile.Description,
                CertificateType = profile.CertificateType,
                SanTypes = [.. (profile.AllowedSanTypes ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(t => t.ToLowerInvariant())],
                MaxValidityDays = profile.ValidityDays,
                ServerMadeKey = trustDomain.ApiSoftwareP12,
                P12IncludesRoot = trustDomain.ApiSoftwareP12 && trustDomain.ApiP12IncludesRoot,
                KeyAlgorithms = trustDomain.ApiSoftwareP12 ? profile.KeysTheCaMakes() : [],
                // Null when the CA is too old to say: any key is then put to the CA.
                AllowedKeys = profile.AllowedKeys,
                DefaultKey = profile.DefaultKey,
                PolicyOids = profile.PolicyOids ?? [],
                UriPrefixes = uriPrefixes,
            });
        }
        // By what each is called now, which is what the answer shows.
        return [.. result.OrderBy(p => p.TrustDomain, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Profile, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>
    /// Asks the CA for one certificate for the client. Throws <see cref="ApiProblemException"/> for everything
    /// the client should be told; a request that got as far as the CA leaves a record either way.
    /// </summary>
    public async Task<CertificateOrderResult> OrderAsync(
        string clientId, CertificateOrder order, string? idempotencyKey, CancellationToken ct = default)
    {
        var sans = Validate(order);
        CheckIdempotencyKey(idempotencyKey);

        var serverMadeKey = string.IsNullOrWhiteSpace(order.Csr);
        var requestHash = Hash(order);
        var now = time.GetUtcNow().UtcDateTime;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.AsNoTracking().Include(c => c.Grants)
            .FirstOrDefaultAsync(c => c.ClientId == clientId && c.Status == ApiClientStatus.Approved, ct)
            ?? throw new ApiProblemException(403, "client-not-approved", "The client is not approved.");

        // A repeat is answered from the record of the first time, before anything is asked of the catalog: what
        // was issued then stays issued whatever the CA offers, or can say, now.
        if (await EarlierAsync(db, client.Id, idempotencyKey, now, ct) is { } earlier)
            return Repeat(earlier, requestHash);

        // The order and the grants refer to the trust domain and the profile by id. The catalog says what the ids
        // mean now: a profile merged into another answers to both ids, so a grant of either covers an order for either.
        var offered = await catalog.GetCatalogAsync(ct);
        if (offered.IsEmpty && client.Grants.Count > 0)
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.", "Nothing was issued. Try again later.");
        if (offered.FindById(order.TrustDomainId!.Trim(), order.ProfileId!.Trim()) is not var (trustDomain, profile)
            || !client.Grants.Any(g => g.TrustDomainId == trustDomain.Id && ReferenceEquals(offered.ProfileById(g.ProfileId), profile)))
            throw new ApiProblemException(403, "not-granted", "The client may not use this trust domain and profile.",
                "GET /api/v1/profiles lists what the client may ask for, with the trustDomainId and profileId to send.");

        await ApiClientOrganizationRule.DemandAsync(db, client, trustDomain, ct);

        var nameRule = ApiNameRule.Of(client.UriPrefixes);
        if (nameRule.FirstRefused(sans.Select(s => (s.Type, s.Value))) is { } refused)
            throw new ApiProblemException(403, ApiNameRule.ProblemCode, "The client may not ask for that name.", nameRule.Refusal(refused));

        // Said here, before a record is made; the CA holds every key to the list either way.
        if (serverMadeKey && !profile.AllowsKey(order.KeyAlgorithm!))
            throw new ApiProblemException(400, "key-not-allowed", "The profile does not allow that key.",
                $"Profile '{profile.Name}' allows: {string.Join(", ", profile.AllowedKeys!)}. " +
                "GET /api/v1/profiles lists each profile's keyAlgorithms.");

        var record = new ApiCertificate
        {
            ApiClientId = client.Id,
            OrganizationId = client.OrganizationId,
            TrustDomainId = trustDomain.Id,
            ProfileId = profile.Id,
            TrustDomainName = trustDomain.Name,
            ProfileName = profile.Name,
            Requester = Clean(order.Requester),
            ServerMadeKey = serverMadeKey,
            KeyAlgorithm = serverMadeKey ? order.KeyAlgorithm!.Trim().ToUpperInvariant() : null,
            SubjectAltNames = JsonSerializer.Serialize(sans.Select(s => new { type = s.Type, value = s.Value }), Json),
            RequestedSubject = SubjectJson(order.Subject),
            Status = ApiCertificateStatus.Pending,
            IdempotencyKey = idempotencyKey,
            RequestHash = requestHash,
            CreatedAt = now,
        };
        db.ApiCertificates.Add(record);
        try
        {
            await ApiLimitCheck.SaveWithinLimitsAsync(db, limits.Value, client, now, ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            throw InProgress();
        }

        // From here the request is seen through even if the app hangs up: the CA may issue, and the record must say so.
        ClientIssuanceApiResult issued;
        try
        {
            issued = await ca.IssueForClientAsync(new ClientIssuanceApiRequest
            {
                TrustDomainId = record.TrustDomainId,
                ProfileId = record.ProfileId,
                ClientId = client.ClientId,
                ClientRef = $"{client.ClientId} ('{client.Name}')",
                RequesterRef = record.Requester,
                AuthorizedExchangePurposes = await ApiClientService.AuthorizedExchangePurposesAsync(db, client.OrganizationId, CancellationToken.None),
                OrganizationId = await db.OrganizationPublicIdAsync(client.OrganizationId, CancellationToken.None),
                Origin = await db.OrderOriginAsync(client.OwnerUserId, client.OrganizationId, client.Name, CancellationToken.None),
                CsrPem = serverMadeKey ? null : order.Csr,
                KeyAlgorithm = serverMadeKey ? order.KeyAlgorithm : null,
                P12Password = serverMadeKey ? order.P12Password : null,
                Subject = order.Subject,
                RequestedSans = sans,
                ValidityDays = order.ValidityDays,
            }, CancellationToken.None);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            logger.LogError(ex, "API issuance: the CA could not be asked for client {ClientId}", client.ClientId);
            await FailAsync(db, record, "The CA could not be reached.");
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.", "Nothing was issued. Try again later.");
        }

        if (!issued.Success || issued.SerialNumber is null || issued.CertificatePem is null)
        {
            var reason = issued.Error ?? "The CA did not issue the certificate.";
            await FailAsync(db, record, reason);
            throw NotIssued(issued, reason);
        }

        Record(record, issued);
        // The certificate exists whatever happens to this request from here on, so the record is saved regardless.
        await db.SaveChangesAsync(CancellationToken.None);

        await Audit(scope).RecordAsync(client.ClientId, PortalAuditActions.ApiCertificateIssued, await OwnerAsync(db, client.OwnerUserId),
            $"API client {client.ClientId} ('{client.Name}') was issued certificate {record.SerialNumber} " +
            $"('{record.Subject}', profile '{record.ProfileName}' in '{record.TrustDomainName}')" +
            (serverMadeKey ? " with a key made by the CA, returned as a P12" : " from its CSR") +
            (record.Requester is null ? "." : $"; requester: {record.Requester}."));

        return new CertificateOrderResult(record, issued.Pkcs12Base64, serverMadeKey && trustDomain.ApiP12IncludesRoot, Replayed: false);
    }

    /// <summary>
    /// What the client is told when the CA did not issue: that the trust domain makes no keys, that the profile does
    /// not take a type of name, or the CA's own reason.
    /// </summary>
    internal static ApiProblemException NotIssued(ClientIssuanceApiResult issued, string reason) => issued.NoServerMadeKeys
        ? new ApiProblemException(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.", reason)
        : issued.NameTypeNotListed
        ? new ApiProblemException(400, "name-type-not-allowed", "The certificate profile does not allow a name of that type.", reason)
        : new ApiProblemException(400, "issuance-refused", "The CA did not issue the certificate.", reason);

    /// <summary>The client's own certificates, newest first: issued and revoked ones unless a status is named.</summary>
    public async Task<List<ApiCertificate>> ListAsync(
        string clientId, ApiCertificateStatus? status, long? before, int limit, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var query = db.ApiCertificates.AsNoTracking().Where(c => c.ApiClient.ClientId == clientId);
        query = status is { } wanted
            ? query.Where(c => c.Status == wanted)
            : query.Where(c => c.Status == ApiCertificateStatus.Issued || c.Status == ApiCertificateStatus.Revoked);
        if (before is { } cursor)
            query = query.Where(c => c.Id < cursor);
        return await query.OrderByDescending(c => c.Id).Take(limit).ToListAsync(ct);
    }

    /// <summary>One of the client's own certificates by serial number, or null.</summary>
    public async Task<ApiCertificate?> FindAsync(string clientId, string serialNumber, CancellationToken ct = default)
    {
        var serial = serialNumber.Trim().ToUpperInvariant();
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        return await db.ApiCertificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.ApiClient.ClientId == clientId && c.SerialNumber == serial, ct);
    }

    /// <summary>The client revokes one of its own certificates. Revoking it again changes nothing.</summary>
    public async Task<ApiCertificate> RevokeAsync(string clientId, string serialNumber, string? reason, CancellationToken ct = default)
    {
        var code = 0;
        if (!string.IsNullOrWhiteSpace(reason) && !RevocationReasons.TryGetValue(reason.Trim(), out code))
            throw Invalid($"reason must be one of: {string.Join(", ", RevocationReasons.Keys)}.");

        var serial = serialNumber.Trim().ToUpperInvariant();
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var record = await db.ApiCertificates.Include(c => c.ApiClient)
            .FirstOrDefaultAsync(c => c.ApiClient.ClientId == clientId && c.SerialNumber == serial, ct)
            ?? throw new ApiProblemException(404, "not-found", "The client has no certificate with this serial number.");
        return await RevokeAsync(scope, db, record, code, actor: clientId, ct);
    }

    /// <summary>Every request API clients made, newest first. Staff only.</summary>
    public async Task<List<ApiCertificateListing>> ListForStaffAsync(
        ClaimsPrincipal staff, string? search, int limit = 200, CancellationToken ct = default)
    {
        DemandStaff(staff);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var query = db.ApiCertificates.AsNoTracking().Include(c => c.ApiClient).AsQueryable();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var like = $"%{search.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_")}%";
            query = query.Where(c =>
                EF.Functions.ILike(c.SerialNumber ?? "", like, "\\") || EF.Functions.ILike(c.Subject ?? "", like, "\\")
                || EF.Functions.ILike(c.Requester ?? "", like, "\\") || EF.Functions.ILike(c.SubjectAltNames, like, "\\")
                || EF.Functions.ILike(c.ApiClient.Name, like, "\\") || EF.Functions.ILike(c.ApiClient.ClientId, like, "\\"));
        }
        var records = await query.OrderByDescending(c => c.Id).Take(Math.Clamp(limit, 1, 1000)).ToListAsync(ct);
        var ownerIds = records.Select(c => c.ApiClient.OwnerUserId).Distinct().ToList();
        var owners = await db.Users.AsNoTracking().Where(u => ownerIds.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => u.UserName ?? u.Email ?? u.Id, ct);
        return [.. records.Select(c => new ApiCertificateListing(
            c, c.ApiClient.ClientId, c.ApiClient.Name, owners.GetValueOrDefault(c.ApiClient.OwnerUserId, "(deleted account)")))];
    }

    /// <summary>Staff revoke a certificate an API client was issued.</summary>
    public async Task<ApiCertificate> RevokeAsStaffAsync(ClaimsPrincipal staff, long id, int reasonCode, CancellationToken ct = default)
    {
        var actor = await DemandStaffAsync(staff);
        if (!RevocationReasons.Values.Contains(reasonCode))
            throw new ApiClientException("Choose a revocation reason.");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var record = await db.ApiCertificates.Include(c => c.ApiClient).FirstOrDefaultAsync(c => c.Id == id, ct)
            ?? throw new ApiClientException("That certificate record no longer exists.");
        if (record.SerialNumber is null)
            throw new ApiClientException("No certificate was issued for that request.");
        try
        {
            return await RevokeAsync(scope, db, record, reasonCode, actor, ct);
        }
        catch (ApiProblemException ex)
        {
            throw new ApiClientException(ex.Detail ?? ex.Title);
        }
    }

    /// <summary>
    /// False for a certificate no one can revoke: a recipe's "untrusted" certificate, whose issuer was made for it
    /// and thrown away. No CA holds it and no CRL will ever list it.
    /// </summary>
    public static bool Revocable(ApiCertificate certificate) => certificate.RecipeFault != RecipeFaultCodes.Untrusted;

    public const string NotRevocableReason =
        "It was signed by a CA made for this one test certificate and thrown away, so there is no CA to revoke it " +
        "and no CRL to list it. No one trusts it as it is.";

    /// <summary>The limits that hold for the client now; null when it is not a client.</summary>
    public async Task<EffectiveApiLimits?> LimitsAsync(string clientId, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var own = await db.ApiClients.AsNoTracking().Where(c => c.ClientId == clientId)
            .Select(c => new { c.CertificatesPerHour, c.CertificatesPerDay }).FirstOrDefaultAsync(ct);
        return own is null ? null : EffectiveApiLimits.Of(limits.Value, own.CertificatesPerHour, own.CertificatesPerDay);
    }

    internal async Task<ApiCertificate> RevokeAsync(
        AsyncServiceScope scope, PortalDbContext db, ApiCertificate record, int reasonCode, string actor, CancellationToken ct)
    {
        if (!Revocable(record))
            throw new ApiProblemException(409, "not-revocable", "This certificate cannot be revoked.", NotRevocableReason);
        if (record.Status == ApiCertificateStatus.Revoked)
            return record;

        ClientRevocationApiResult revoked;
        try
        {
            revoked = await ca.RevokeForClientAsync(new ClientRevocationApiRequest
            {
                SerialNumber = record.SerialNumber!,
                Reason = reasonCode,
                ClientId = record.ApiClient.ClientId,
                ClientRef = $"{record.ApiClient.ClientId} ('{record.ApiClient.Name}')",
                RequestedBy = actor,
            }, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            logger.LogError(ex, "API issuance: the CA could not be asked to revoke {Serial}", record.SerialNumber);
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.", "Nothing was revoked. Try again later.");
        }
        if (!revoked.Success)
            throw new ApiProblemException(400, "revocation-refused", "The CA did not revoke the certificate.", revoked.Error);
        if (revoked.CrlError is not null)
            logger.LogWarning("API issuance: {Serial} is revoked but its CRL was not published: {Error}", record.SerialNumber, revoked.CrlError);

        record.Status = ApiCertificateStatus.Revoked;
        record.RevokedAt = revoked.RevokedAt ?? time.GetUtcNow().UtcDateTime;
        record.RevokedBy = actor;
        record.RevocationReason = reasonCode;
        await db.SaveChangesAsync(CancellationToken.None);

        await Audit(scope).RecordAsync(actor, PortalAuditActions.ApiCertificateRevoked, await OwnerAsync(db, record.ApiClient.OwnerUserId),
            $"Certificate {record.SerialNumber} ('{record.Subject}') of API client {record.ApiClient.ClientId} " +
            $"('{record.ApiClient.Name}') revoked; reason {ReasonName(reasonCode)}." +
            (revoked.AlreadyRevoked ? " The CA had already revoked it." : ""));
        return record;
    }

    /// <summary>
    /// The client's earlier request under this Idempotency-Key, or null when the key is new or none was sent.
    /// Before looking, gives up requests that were cut off and lets go of keys older than a day.
    /// </summary>
    internal static async Task<ApiCertificate?> EarlierAsync(
        PortalDbContext db, int apiClientId, string? idempotencyKey, DateTime now, CancellationToken ct)
    {
        // A request that was cut off would otherwise hold its key and count toward the limits for a day.
        var abandoned = now - AbandonedAfter;
        await db.ApiCertificates
            .Where(c => c.ApiClientId == apiClientId && c.Status == ApiCertificateStatus.Pending && c.CreatedAt < abandoned)
            .ExecuteUpdateAsync(s => s
                .SetProperty(c => c.Status, ApiCertificateStatus.Failed)
                .SetProperty(c => c.Error, AbandonedError)
                .SetProperty(c => c.IdempotencyKey, (string?)null), ct);
        if (idempotencyKey is null)
            return null;

        // A key is good for a day; after that it may be used again for something new.
        var expired = now - IdempotencyWindow;
        await db.ApiCertificates
            .Where(c => c.ApiClientId == apiClientId && c.IdempotencyKey == idempotencyKey && c.CreatedAt < expired)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.IdempotencyKey, (string?)null), ct);
        return await db.ApiCertificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.ApiClientId == apiClientId && c.IdempotencyKey == idempotencyKey, ct);
    }

    /// <summary>Writes the certificate the CA issued into the portal's record of the request.</summary>
    internal static void Record(ApiCertificate record, ClientIssuanceApiResult issued)
    {
        record.Status = ApiCertificateStatus.Issued;
        record.SerialNumber = issued.SerialNumber!.ToUpperInvariant();
        record.Thumbprint = issued.Thumbprint;
        record.Subject = issued.Subject;
        record.KeyAlgorithm = issued.KeyAlgorithm ?? record.KeyAlgorithm;
        record.NotBefore = issued.NotBefore;
        record.NotAfter = issued.NotAfter;
        record.CertificatePem = issued.CertificatePem;
        record.ChainPem = issued.ChainPem;
    }

    /// <summary>The subject a client asked for, as it is kept with the record; null when it asked for none.</summary>
    internal static string? SubjectJson(ClientSubject? subject) => subject is null ? null : JsonSerializer.Serialize(subject, Json);

    /// <summary>The answer to a request that repeats an Idempotency-Key.</summary>
    internal static CertificateOrderResult Repeat(ApiCertificate earlier, string requestHash)
    {
        if (earlier.RequestHash != requestHash)
            throw new ApiProblemException(422, "idempotency-key-reused", "This Idempotency-Key was used for a different request.",
                "Send a new key with a new request.");
        return earlier.Status switch
        {
            ApiCertificateStatus.Pending => throw InProgress(),
            ApiCertificateStatus.Issued or ApiCertificateStatus.Revoked when earlier.ServerMadeKey =>
                throw new ApiProblemException(409, "p12-not-retained", "This request was already answered, and its P12 is not kept.",
                    "The certificate was issued and its P12 returned once. If it was lost, revoke the certificate and " +
                    "ask again with a new Idempotency-Key.", serialNumber: earlier.SerialNumber),
            _ => new CertificateOrderResult(earlier, null, false, Replayed: true),
        };
    }

    internal static ApiProblemException InProgress() => new(409, "request-in-progress",
        "A request with this Idempotency-Key is still being answered.", retryAfter: TimeSpan.FromSeconds(5));

    /// <summary>Refuses an Idempotency-Key that is not 1 to 128 printable ASCII characters. Null, for none sent, is fine.</summary>
    internal static void CheckIdempotencyKey(string? idempotencyKey)
    {
        if (idempotencyKey is not null
            && (idempotencyKey.Length is 0 or > MaxIdempotencyKeyLength || idempotencyKey.Any(c => c is < '!' or > '~')))
            throw Invalid($"Idempotency-Key must be 1 to {MaxIdempotencyKeyLength} printable ASCII characters without spaces.");
    }

    internal static async Task FailAsync(PortalDbContext db, ApiCertificate record, string error)
    {
        record.Status = ApiCertificateStatus.Failed;
        record.Error = error;
        record.IdempotencyKey = null;   // a failed request can be sent again under the same key
        await db.SaveChangesAsync(CancellationToken.None);
    }

    /// <summary>Checks the shape of an order and returns its SANs for the CA. The CA checks what they mean.</summary>
    private static List<ApiSanEntry> Validate(CertificateOrder order)
    {
        if (string.IsNullOrWhiteSpace(order.TrustDomainId)) throw Invalid("trustDomainId is required: the trust domain's id, as GET /api/v1/profiles gives it.");
        if (string.IsNullOrWhiteSpace(order.ProfileId)) throw Invalid("profileId is required: the certificate profile's id, as GET /api/v1/profiles gives it.");
        if (order.SubjectAltNames is not { Count: > 0 }) throw Invalid("subjectAltNames needs at least one entry.");
        if (order.SubjectAltNames.Count > 50) throw Invalid("subjectAltNames can hold at most 50 entries.");
        if (order.SubjectAltNames.Any(s => s is null || string.IsNullOrWhiteSpace(s.Type) || string.IsNullOrWhiteSpace(s.Value) || s.Value.Length > 2000))
            throw Invalid("Each of subjectAltNames needs a type (uri, dns, email, ip or npi) and a value.");
        if (order.Requester is { Length: > 256 }) throw Invalid("requester can be at most 256 characters.");
        if (order.ValidityDays is < 1) throw Invalid("validityDays must be at least 1.");

        var hasCsr = !string.IsNullOrWhiteSpace(order.Csr);
        var hasKey = !string.IsNullOrWhiteSpace(order.KeyAlgorithm);
        if (hasCsr == hasKey)
            throw Invalid("Send either csr, or keyAlgorithm with p12Password.");
        if (hasCsr && order.P12Password is not null)
            throw Invalid("p12Password goes with keyAlgorithm, not with csr.");
        if (hasCsr && order.Csr!.Length > 64_000)
            throw Invalid("csr is too large.");
        if (hasKey)
        {
            if (!ClientKeyAlgorithms.All.Contains(order.KeyAlgorithm!.Trim(), StringComparer.OrdinalIgnoreCase))
                throw Invalid($"keyAlgorithm must be one of: {string.Join(", ", ClientKeyAlgorithms.All)}.");
            // Always the client's own: the portal never makes up a password and never keeps one.
            if (string.IsNullOrEmpty(order.P12Password))
                throw Invalid("p12Password is required with keyAlgorithm.");
            if (order.P12Password.Length > MaxPasswordLength)
                throw Invalid($"p12Password can be at most {MaxPasswordLength} characters.");
        }
        return [.. order.SubjectAltNames.Select(s => new ApiSanEntry { Type = s.Type!.Trim().ToLowerInvariant(), Value = s.Value! })];
    }

    /// <summary>A hash of everything asked for except the password.</summary>
    private static string Hash(CertificateOrder order)
    {
        var canonical = JsonSerializer.Serialize(new
        {
            order.TrustDomainId, order.ProfileId, order.SubjectAltNames, order.ValidityDays, order.Requester, order.Subject,
            order.Csr, order.KeyAlgorithm,
        }, Json);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    internal static ApiProblemException Invalid(string detail) => new(400, "invalid-request", "The request is not valid.", detail);

    internal static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static PortalAuditTrail Audit(AsyncServiceScope scope) => scope.ServiceProvider.GetRequiredService<PortalAuditTrail>();

    private static Task<string?> OwnerAsync(PortalDbContext db, string ownerUserId) =>
        db.Users.AsNoTracking().Where(u => u.Id == ownerUserId).Select(u => u.UserName).FirstOrDefaultAsync();

    private const string OnlyStaff = "Only RA staff and portal admins see and revoke API clients' certificates.";

    /// <summary>Before a change: the role is read from the database now (<see cref="StaffAuthority"/>).</summary>
    private async Task<string> DemandStaffAsync(ClaimsPrincipal actor) => (await authority.DemandStaffAsync(actor, OnlyStaff)).Name;

    /// <summary>Before showing something: the session decides.</summary>
    private static void DemandStaff(ClaimsPrincipal actor) => StaffAuthority.DemandStaffSession(actor, OnlyStaff);
}
