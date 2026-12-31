#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;
using Sigyll.Portal.Services.ApiAccess;
using Sigyll.Portal.Services.Staff;
using CertificateRequest = Sigyll.Portal.Data.Entities.CertificateRequest;

namespace Sigyll.Portal.Services;

/// <summary>
/// How a certificate that can carry an exchange purpose was asked for. There is no value for ACME: an ACME order's
/// names are DNS names, and an exchange purpose is carried by a URI name.
/// </summary>
public enum CertificateRoute
{
    /// <summary>A person's request in the portal.</summary>
    WebRequest,

    /// <summary>An order or a renewal by an app through the API.</summary>
    ApiApp,

    /// <summary>A recipe an app ran, and the renewal of a certificate one made.</summary>
    Recipe,
}

/// <summary>An organization's issued certificate, as the portal has it on record: one of the two is set.</summary>
public sealed record OrganizationCertificate(CertificateRequest? Request, ApiCertificate? ApiCertificate)
{
    public CertificateRoute Route => Request is not null ? CertificateRoute.WebRequest
        : ApiCertificate!.RecipeRunId is null ? CertificateRoute.ApiApp : CertificateRoute.Recipe;

    public string SerialNumber => (Request?.SerialNumber ?? ApiCertificate?.SerialNumber)!;
    public string? Subject => Request is not null ? Request.SubjectDn : ApiCertificate!.Subject;

    /// <summary>"2 by web request, 1 by API app": how many came by each route, leaving out the ones with none.</summary>
    public static string CountByRoute(IEnumerable<OrganizationCertificate> certificates) => string.Join(", ", certificates
        .GroupBy(c => c.Route).OrderBy(g => g.Key).Select(g => $"{g.Count()} by {g.Key switch
        {
            CertificateRoute.WebRequest => "web request",
            CertificateRoute.ApiApp => "API app",
            _ => "recipe",
        }}"));
}

/// <summary>Outcome of <see cref="ExchangePurposeService.RevokeByExchangePurposeAsync"/>.</summary>
public record BulkRevocationOutcome(
    bool Success,
    string? Error,
    IReadOnlyList<string> Revoked,
    IReadOnlyDictionary<string, string> Skipped,
    IReadOnlyList<string> CrlErrors)
{
    /// <summary>How the ones in <see cref="Revoked"/> were asked for, for people to read; empty when none was revoked.</summary>
    public string ByRoute { get; init; } = "";

    /// <summary>Those of <see cref="Revoked"/> the CA had no organization on record for, and revoked on the portal's word.</summary>
    public IReadOnlyList<string> WithoutOrganization { get; init; } = [];

    /// <summary>A sentence about <see cref="WithoutOrganization"/>; empty when there are none.</summary>
    public string DescribeWithoutOrganization() => WithoutOrganization.Count == 0 ? "" :
        $"{WithoutOrganization.Count} of them had no organization on record at the CA, so the CA went by the portal's records: {string.Join(", ", WithoutOrganization)}.";
}

/// <summary>Result of checking requested SANs against a subscriber's authorized exchange purposes.</summary>
/// <param name="Unauthorized">Exchange purposes the SANs carry that the subscriber is not authorized for, sorted.</param>
/// <param name="AmbiguousSans">SANs carrying conflicting exchange purposes; they can't be checked, so they block too.</param>
public record SanAuthorizationCheck(IReadOnlyList<string> Unauthorized, IReadOnlyList<string> AmbiguousSans)
{
    /// <summary>Nothing to check: the trust domain has not adopted TEFCA, so its names carry no exchange purpose.</summary>
    public static SanAuthorizationCheck NotChecked { get; } = new([], []);

    public bool Passes => Unauthorized.Count == 0 && AmbiguousSans.Count == 0;

    /// <summary>A sentence describing what failed; empty when the check passes.</summary>
    public string Describe() => string.Join(" ", new[]
    {
        Unauthorized.Count > 0
            ? $"Subscriber is not authorized for exchange purpose(s): {string.Join(", ", Unauthorized)}."
            : null,
        AmbiguousSans.Count > 0
            ? $"SAN(s) carry conflicting exchange purposes: {string.Join(", ", AmbiguousSans)}."
            : null,
    }.OfType<string>());
}

/// <summary>
/// The exchange purposes (TEFCA XP codes) each subscriber organization is authorized for: recording and withdrawing
/// them, checking requested SANs against them, and revoking an organization's certificates for a withdrawn one.
/// Which SAN carries which exchange purpose is decided by <see cref="ExchangePurposeSan"/> alone.
/// <para>
/// Exchange purposes belong to the TEFCA framework, which a trust domain adopts at the CA. A name is read for one
/// only in a trust domain that adopted it, with that trust domain's settings from the catalogue
/// (<see cref="CatalogTrustDomain.TefcaSettings"/>); anywhere else nothing is checked and nothing is found. The CA
/// decides again when the certificate is asked for.
/// </para>
/// </summary>
public class ExchangePurposeService(
    PortalDbContext db,
    CaApiClient ca,
    PortalAuditTrail audit,
    CatalogService catalog,
    StaffAuthority authority,
    ILogger<ExchangePurposeService> logger)
{
    private const string OnlyStaff = "Only portal staff authorize and withdraw exchange purposes.";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>The RFC 5280 reason code the CA gives a certificate revoked for a withdrawn exchange purpose.</summary>
    private const int PrivilegeWithdrawn = 9;

    /// <summary>The TEFCA settings of the trust domain with this id, or null when it has not adopted TEFCA or the catalogue has none by that id.</summary>
    private async Task<TefcaFrameworkSettings?> TefcaOfAsync(string? trustDomainId, CancellationToken ct) =>
        (await catalog.GetCatalogAsync(ct)).TrustDomainById(trustDomainId)?.TefcaSettings();

    /// <summary>The organization's authorized exchange purposes, by code.</summary>
    public async Task<List<OrganizationExchangePurpose>> ListAsync(int organizationId, CancellationToken ct = default) =>
        await db.OrganizationExchangePurposes
            .Where(x => x.OrganizationId == organizationId)
            .OrderBy(x => x.Code)
            .ToListAsync(ct);

    /// <summary>The codes the organization is authorized for; empty when there is no organization or it is disabled.</summary>
    public async Task<IReadOnlySet<string>> AuthorizedCodesAsync(int? organizationId, CancellationToken ct = default)
    {
        if (organizationId is null) return new HashSet<string>(StringComparer.Ordinal);
        var codes = await db.OrganizationExchangePurposes
            .Where(x => x.OrganizationId == organizationId && x.Organization.Enabled)
            .Select(x => x.Code)
            .ToListAsync(ct);
        return codes.ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// Checks <paramref name="sans"/> against the codes <paramref name="authorized"/>, in a trust domain with these
    /// TEFCA settings. With <paramref name="tefca"/> null the trust domain has not adopted TEFCA and nothing is checked.
    /// </summary>
    public static SanAuthorizationCheck Check(
        IEnumerable<ApiSanEntry> sans, IReadOnlySet<string> authorized, TefcaFrameworkSettings? tefca)
    {
        if (tefca is null) return SanAuthorizationCheck.NotChecked;
        var scan = ExchangePurposeSan.Scan(sans, tefca.ExchangePurposeQueryParameter);
        return new SanAuthorizationCheck(
            scan.Codes.Where(xp => !authorized.Contains(xp)).Order(StringComparer.Ordinal).ToList(),
            scan.AmbiguousSans);
    }

    /// <summary>
    /// Checks <paramref name="sans"/>, asked for in trust domain <paramref name="trustDomainId"/>, against the codes
    /// <paramref name="organizationId"/> is authorized for. Nothing is checked where that trust domain has not
    /// adopted TEFCA.
    /// </summary>
    public async Task<SanAuthorizationCheck> CheckAsync(
        IEnumerable<ApiSanEntry> sans, int? organizationId, string? trustDomainId, CancellationToken ct = default) =>
        await TefcaOfAsync(trustDomainId, ct) is { } tefca
            ? Check(sans, await AuthorizedCodesAsync(organizationId, ct), tefca)
            : SanAuthorizationCheck.NotChecked;

    /// <summary>Checks the request's SANs, in its trust domain, against the codes its organization is authorized for.</summary>
    public async Task<SanAuthorizationCheck> CheckRequestAsync(CertificateRequest request, CancellationToken ct = default)
    {
        var sans = JsonSerializer.Deserialize<List<ApiSanEntry>>(request.RequestedSansJson ?? "[]", Json) ?? [];
        return await CheckAsync(sans, request.OrganizationId, request.TrustDomainId, ct);
    }

    /// <summary>Records that the organization is authorized for <paramref name="code"/>. Re-authorizing is a no-op. Staff only.</summary>
    public async Task<OrganizationExchangePurpose> AuthorizeAsync(
        ClaimsPrincipal staff, int organizationId, string code, CancellationToken ct = default)
    {
        var approvedBy = (await authority.DemandStaffAsync(staff, OnlyStaff, ct)).Name;
        var normalized = ExchangePurposeSan.Normalize(code)
            ?? throw new ArgumentException($"'{code}' is not an exchange purpose code (e.g. T-TRTMNT).", nameof(code));
        // The CA issues only for a code TEFCA lists, so an authorization for any other could never be used.
        if (!ExchangePurposeSan.IsListed(normalized))
            throw new ArgumentException($"'{normalized}' is not one of TEFCA's exchange purposes.", nameof(code));
        var org = await db.Organizations.FindAsync([organizationId], ct)
            ?? throw new InvalidOperationException($"Organization {organizationId} not found.");

        var existing = await db.OrganizationExchangePurposes
            .FirstOrDefaultAsync(x => x.OrganizationId == organizationId && x.Code == normalized, ct);
        if (existing is not null) return existing;

        var row = new OrganizationExchangePurpose
        {
            OrganizationId = organizationId,
            Code = normalized,
            ApprovedBy = approvedBy,
            ApprovedAt = DateTime.UtcNow,
        };
        db.OrganizationExchangePurposes.Add(row);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(approvedBy, PortalAuditActions.ExchangePurposeAuthorized, null,
            $"{org.Name} (organization {org.Id}) authorized for {normalized}.");
        return row;
    }

    /// <summary>Withdraws the organization's authorization for <paramref name="code"/>; false if it had none. Staff only.</summary>
    public async Task<bool> WithdrawAsync(ClaimsPrincipal staff, int organizationId, string code, CancellationToken ct = default)
    {
        var actor = (await authority.DemandStaffAsync(staff, OnlyStaff, ct)).Name;
        var normalized = ExchangePurposeSan.Normalize(code);
        if (normalized is null) return false;

        var row = await db.OrganizationExchangePurposes
            .Include(x => x.Organization)
            .FirstOrDefaultAsync(x => x.OrganizationId == organizationId && x.Code == normalized, ct);
        if (row is null) return false;

        db.OrganizationExchangePurposes.Remove(row);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(actor, PortalAuditActions.ExchangePurposeWithdrawn, null,
            $"{row.Organization.Name} (organization {organizationId}) no longer authorized for {normalized}; " +
            $"authorized by {row.ApprovedBy} at {row.ApprovedAt:O}.");
        return true;
    }

    /// <summary>
    /// The organization's issued (not yet revoked) certificates whose SANs carry <paramref name="code"/>, whichever
    /// way each was asked for (<see cref="CertificateRoute"/>). A certificate from a trust domain that has not adopted
    /// TEFCA carries none and is never found. An app's certificate is of the organization the app acted for when it
    /// asked; where the record does not say, of the one it acts for now. A recipe's certificate that no CA can revoke
    /// (<see cref="ApiIssuanceService.Revocable"/>) is left out.
    /// </summary>
    public async Task<List<OrganizationCertificate>> FindIssuedCarryingAsync(
        int organizationId, string code, CancellationToken ct = default)
    {
        var normalized = ExchangePurposeSan.Normalize(code);
        if (normalized is null) return [];

        var issued = await db.CertificateRequests
            .Where(r => r.OrganizationId == organizationId && r.Status == RequestStatus.Issued && r.SerialNumber != null)
            .OrderBy(r => r.Id)
            .ToListAsync(ct);
        var ofApps = await db.ApiCertificates.Include(c => c.ApiClient)
            .Where(c => (c.OrganizationId == organizationId || (c.OrganizationId == null && c.ApiClient.OrganizationId == organizationId))
                && c.Status == ApiCertificateStatus.Issued && c.SerialNumber != null)
            .OrderBy(c => c.Id)
            .ToListAsync(ct);
        var trustDomains = (await catalog.GetCatalogAsync(ct)).TrustDomains;
        return issued.Select(r => new OrganizationCertificate(r, null))
            .Concat(ofApps.Where(ApiIssuanceService.Revocable).Select(c => new OrganizationCertificate(null, c)))
            .Where(c => CarriedExchangePurposes(c, trustDomains).Contains(normalized)).ToList();
    }

    /// <summary>
    /// Revokes (reason <c>privilegeWithdrawn</c>) every issued certificate of the organization whose SANs carry
    /// <paramref name="code"/>, whichever way each was asked for. The CA re-checks each certificate, records each
    /// revocation and publishes new CRLs; the portal marks its own records revoked, so an app is told so when it next
    /// asks, and records the action in its own audit trail. Staff only.
    /// </summary>
    public async Task<BulkRevocationOutcome> RevokeByExchangePurposeAsync(
        ClaimsPrincipal staff, int organizationId, string code, CancellationToken ct = default)
    {
        var actor = (await authority.DemandStaffAsync(staff, OnlyStaff, ct)).Name;
        var normalized = ExchangePurposeSan.Normalize(code)
            ?? throw new ArgumentException($"'{code}' is not an exchange purpose code (e.g. T-TRTMNT).", nameof(code));
        var org = await db.Organizations.FindAsync([organizationId], ct)
            ?? throw new InvalidOperationException($"Organization {organizationId} not found.");
        var subscriber = $"{org.Name} (organization {org.Id})";

        var certificates = await FindIssuedCarryingAsync(organizationId, normalized, ct);
        if (certificates.Count == 0)
        {
            await audit.RecordAsync(actor, PortalAuditActions.CertificatesRevokedByExchangePurpose, null,
                $"No issued certificates of {subscriber} carry {normalized}; nothing revoked.");
            return new BulkRevocationOutcome(true, null, [], new Dictionary<string, string>(), []);
        }

        RevocationApiResult result;
        try
        {
            result = await ca.RevokeByExchangePurposeAsync(new RevocationApiRequest
            {
                SerialNumbers = certificates.Select(c => c.SerialNumber).ToList(),
                ExchangePurpose = normalized,
                OrganizationId = org.PublicId,
                SubscriberRef = subscriber,
                RequestedBy = actor,
            }, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            logger.LogError(ex, "CA revocation call failed for {Subscriber} / {Code}", subscriber, normalized);
            result = RevocationApiResult.Failure($"CA call failed: {ex.Message}");
        }

        if (!result.Success)
        {
            await audit.RecordAsync(actor, PortalAuditActions.CertificatesRevokedByExchangePurpose, null,
                $"Revoking certificates of {subscriber} carrying {normalized} failed: {result.Error}", succeeded: false);
            return new BulkRevocationOutcome(false, result.Error, [], new Dictionary<string, string>(), []);
        }

        var serials = result.Revoked.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var revoked = certificates.Where(c => serials.Contains(c.SerialNumber)).ToList();
        var now = DateTime.UtcNow;
        foreach (var certificate in revoked)
        {
            if (certificate.Request is { } request)
            {
                request.Status = RequestStatus.Revoked;
                request.UpdatedAt = now;
                request.Events.Add(new RequestEvent
                {
                    Actor = actor,
                    EventType = "Revoked",
                    Detail = $"privilegeWithdrawn: exchange purpose {normalized} withdrawn for {subscriber}.",
                });
            }
            else if (certificate.ApiCertificate is { } ofApp)
            {
                ofApp.Status = ApiCertificateStatus.Revoked;
                ofApp.RevokedAt = now;
                ofApp.RevokedBy = actor;
                ofApp.RevocationReason = PrivilegeWithdrawn;
            }
        }
        // They are revoked: the records say so also when whoever asked has stopped waiting.
        await db.SaveChangesAsync(CancellationToken.None);

        var outcome = new BulkRevocationOutcome(true, null, result.Revoked, result.Skipped, result.CrlErrors)
        {
            ByRoute = OrganizationCertificate.CountByRoute(revoked),
            WithoutOrganization = result.RevokedWithoutOrganization,
        };
        await audit.RecordAsync(actor, PortalAuditActions.CertificatesRevokedByExchangePurpose, null,
            $"Revoked {result.Revoked.Count} certificate(s) of {subscriber} carrying {normalized}" +
            (result.Revoked.Count > 0 ? $" ({outcome.ByRoute}): {string.Join(", ", result.Revoked)}" : "") + "." +
            (outcome.WithoutOrganization.Count > 0 ? $" {outcome.DescribeWithoutOrganization()}" : "") +
            (result.Skipped.Count > 0
                ? $" Skipped: {string.Join("; ", result.Skipped.Select(s => $"{s.Key} ({s.Value})"))}."
                : "") +
            (result.CrlErrors.Count > 0 ? $" CRL problems: {string.Join("; ", result.CrlErrors)}." : ""));

        // With the app's other history as well, where a revocation of one certificate is.
        var ownerIds = revoked.Select(c => c.ApiCertificate?.ApiClient.OwnerUserId).OfType<string>().Distinct().ToList();
        var owners = await db.Users.AsNoTracking().Where(u => ownerIds.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.UserName, CancellationToken.None);
        foreach (var ofApp in revoked.Select(c => c.ApiCertificate).OfType<ApiCertificate>())
            await audit.RecordAsync(actor, PortalAuditActions.ApiCertificateRevoked, owners.GetValueOrDefault(ofApp.ApiClient.OwnerUserId),
                $"Certificate {ofApp.SerialNumber} ('{ofApp.Subject}') of API client {ofApp.ApiClient.ClientId} ('{ofApp.ApiClient.Name}') revoked; " +
                $"reason privilegeWithdrawn: exchange purpose {normalized} withdrawn for {subscriber}.");

        return outcome;
    }

    /// <summary>
    /// Exchange purposes the issued certificate's SANs carry, or the requested SANs' when it can't be read. They
    /// are read by the TEFCA settings of the certificate's trust domain, and there are none where that trust domain
    /// has not adopted TEFCA. A trust domain the catalogue no longer lists (disabled since, or the CA could not be
    /// asked) cannot say: its certificates are then read without a query parameter, and the CA, which knows, has
    /// the last word on each when asked to revoke.
    /// </summary>
    private static IReadOnlySet<string> CarriedExchangePurposes(OrganizationCertificate certificate, List<CatalogTrustDomain> trustDomains)
    {
        var (trustDomainId, certificatePem, sansJson) = certificate.Request is { } request
            ? (request.TrustDomainId, request.CertificatePem, request.RequestedSansJson)
            : (certificate.ApiCertificate!.TrustDomainId, certificate.ApiCertificate.CertificatePem, certificate.ApiCertificate.SubjectAltNames);
        string? queryParameter = null;
        if (trustDomains.FirstOrDefault(t => t.Id is not null && string.Equals(t.Id, trustDomainId, StringComparison.Ordinal)) is { } trustDomain)
        {
            if (trustDomain.TefcaSettings() is not { } tefca) return new HashSet<string>(StringComparer.Ordinal);
            queryParameter = tefca.ExchangePurposeQueryParameter;
        }
        if (!string.IsNullOrWhiteSpace(certificatePem))
        {
            try
            {
                using var cert = X509Certificate2.CreateFromPem(certificatePem);
                return ExchangePurposeSan.Scan(cert, queryParameter).Codes;
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                // Fall back to what was requested.
            }
        }

        var sans = JsonSerializer.Deserialize<List<ApiSanEntry>>(sansJson ?? "[]", Json) ?? [];
        return ExchangePurposeSan.Scan(sans, queryParameter).Codes;
    }
}
