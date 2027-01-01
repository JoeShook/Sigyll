#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Npgsql;
using Sigyll.Contracts;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>What an API client sends to renew a certificate (<c>POST /api/v1/certificates/{serial}/renew</c>).</summary>
public sealed class CertificateRenewal
{
    /// <summary>The password for the new P12. Required when the CA made the key of the certificate being renewed.</summary>
    public string? P12Password { get; set; }

    /// <summary>A new CSR (PEM). Required when the certificate being renewed was issued from a CSR.</summary>
    public string? Csr { get; set; }

    /// <summary>The subject to ask for. Left out: the one asked for last time, where the portal has it.</summary>
    public ClientSubject? Subject { get; set; }

    /// <summary>Who asked, for the audit trail. Left out: whoever asked for the certificate being renewed.</summary>
    public string? Requester { get; set; }

    /// <summary>True to revoke the certificate being renewed once the new one is issued. Left out, it stays valid until it expires or is revoked.</summary>
    public bool RevokeReplaced { get; set; }
}

/// <summary>
/// What came of a renewal: the new certificate's record, its P12 when the CA made the key, the certificate as a
/// run's manifest would give it when a recipe made it, and anything that went wrong after it was issued.
/// </summary>
public sealed record CertificateRenewalResult(
    ApiCertificate Certificate, string? Pkcs12Base64, bool P12IncludesRoot, bool Replayed,
    RecipeManifestCertificate? RecipeEntry, string? Warning);

/// <summary>
/// Renews one certificate of an API client: a new certificate with the names of the old one, and a new key. A
/// certificate a recipe made is made again from its entry as the recipe has it now, fault and all, so a renewal
/// also picks up a change to the recipe; one asked for on its own is asked for again from the same profile. The
/// client sends no names: the portal has them. The old certificate stays valid unless the client asks for it to
/// be revoked. Each renewal counts as one request towards the client's limits.
/// </summary>
public class ApiRenewalService(
    IServiceScopeFactory scopes, CaApiClient ca, CatalogService catalog, ApiIssuanceService issuance,
    IOptions<ApiIssuanceLimits> limits, TimeProvider time, ILogger<ApiRenewalService> logger)
{
    /// <summary>The RFC 5280 reason a renewed certificate is revoked with: superseded.</summary>
    public const int SupersededReason = 4;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task<CertificateRenewalResult> RenewAsync(
        string clientId, string serialNumber, CertificateRenewal renewal, string? idempotencyKey, CancellationToken ct = default)
    {
        ApiIssuanceService.CheckIdempotencyKey(idempotencyKey);
        if (renewal.Requester is { Length: > 256 })
            throw ApiIssuanceService.Invalid("requester can be at most 256 characters.");

        var serial = serialNumber.Trim().ToUpperInvariant();
        var now = time.GetUtcNow().UtcDateTime;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var old = await db.ApiCertificates.Include(c => c.ApiClient).Include(c => c.RecipeRun)
            .FirstOrDefaultAsync(c => c.ApiClient.ClientId == clientId && c.SerialNumber == serial, ct)
            ?? throw new ApiProblemException(404, "not-found", "The client has no certificate with this serial number.");
        var client = old.ApiClient;
        if (client.Status != ApiClientStatus.Approved)
            throw new ApiProblemException(403, "client-not-approved", "The client is not approved.");

        CheckKeyMaterial(old, renewal);
        var requestHash = Hash(serial, renewal);
        var sans = JsonSerializer.Deserialize<List<ApiSanEntry>>(old.SubjectAltNames, Json) ?? [];
        var subject = renewal.Subject
            ?? (old.RequestedSubject is null ? null : JsonSerializer.Deserialize<ClientSubject>(old.RequestedSubject, Json));
        // A repeat is answered from the record of the first time, before anything is asked of the catalog.
        if (await ApiIssuanceService.EarlierAsync(db, client.Id, idempotencyKey, now, ct) is { } earlier)
        {
            var repeat = ApiIssuanceService.Repeat(earlier, requestHash);
            return new CertificateRenewalResult(repeat.Certificate, null, false, Replayed: true, null, null);
        }

        var offered = await catalog.GetCatalogAsync(ct);
        // Without the catalog nothing can be said about what the certificate's ids mean now.
        if (offered.IsEmpty)
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.", "Nothing was issued. Try again later.");

        // What the certificate is made from now. A recipe's entry and a profile are both read as they are today.
        CatalogTrustDomain? trustDomain;
        CatalogRecipe? recipe = null;
        CatalogRecipeEntry? entry = null;
        CatalogProfile? profile = null;
        if (old.RecipeRun is { } run)
        {
            var grants = await db.ApiClientRecipeGrants.AsNoTracking().Where(g => g.ApiClientId == client.Id).ToListAsync(ct);
            if (run.TrustDomainId is null || run.RecipeId is null
                || !grants.Any(g => g.TrustDomainId == run.TrustDomainId && g.RecipeId == run.RecipeId))
                throw new ApiProblemException(403, "not-granted", "The client may no longer run this certificate's recipe in its trust domain.",
                    "GET /api/v1/recipes lists the recipes the client may run.");
            if (offered.FindRecipeById(run.TrustDomainId, run.RecipeId) is not var (recipeTrustDomain, found))
                throw new ApiProblemException(403, "recipe-not-offered", "The trust domain no longer offers this certificate's recipe.",
                    "GET /api/v1/recipes lists the recipes the client may run.");
            if (!recipeTrustDomain.ApiSoftwareP12)
                throw new ApiProblemException(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.",
                    "A recipe makes every key, so its certificates cannot be renewed here.");
            // A CA that gives recipes no version does not know how to make one entry alone: asked, it would make them all.
            if (found.Version == 0)
                throw new ApiProblemException(400, "issuance-refused", "The CA cannot renew one certificate of a recipe yet.",
                    "The CA is older than the portal. Nothing was issued.");
            // Nor does one that gives entries no id. Asked first: by id, every entry of such a CA would seem to be gone.
            if (found.Entries.Any(e => e.Id is null))
                throw new ApiProblemException(400, "issuance-refused", "The CA cannot renew one certificate of a recipe yet.",
                    "The CA is older than the portal. Nothing was issued.");
            (trustDomain, recipe) = (recipeTrustDomain, found);
            // By the entry's id, whatever it is labelled now. A certificate made before entries had ids is found by
            // the label it was made under, once: what replaces it keeps the id.
            entry = (old.RecipeEntryId is { } entryId
                    ? recipe.Entries.FirstOrDefault(e => e.Id == entryId)
                    : recipe.Entries.FirstOrDefault(e => e.Label == old.RecipeLabel))
                ?? throw new ApiProblemException(409, "entry-gone", "The recipe no longer makes this certificate.",
                    $"Recipe '{recipe.Name}' no longer makes the certificate this one was made as ('{old.RecipeLabel}'), so there is nothing to renew it from. " +
                    "GET /api/v1/recipes lists what the recipe makes now.");
        }
        else
        {
            var grants = await db.ApiClientGrants.AsNoTracking().Where(g => g.ApiClientId == client.Id).ToListAsync(ct);
            // A profile merged into another answers to both ids, so a grant of either covers a certificate from either.
            var held = offered.ProfileById(old.ProfileId);
            if (old.TrustDomainId is null || held is null
                || !grants.Any(g => g.TrustDomainId == old.TrustDomainId && ReferenceEquals(offered.ProfileById(g.ProfileId), held)))
                throw new ApiProblemException(403, "not-granted", "The client may no longer use this certificate's trust domain and profile.",
                    "GET /api/v1/profiles lists what the client may ask for.");
            // When the trust domain no longer offers the profile the CA is asked all the same, and says why not in its own words.
            (trustDomain, profile) = offered.FindById(old.TrustDomainId, held.Id) is var (t, p) ? (t, p) : (null, held);
            if (old.ServerMadeKey && profile is not null && old.KeyAlgorithm is { } key && !profile.AllowsKey(key))
                throw new ApiProblemException(400, "key-not-allowed", "The profile no longer allows this certificate's key.",
                    $"Profile '{profile.Name}' allows: {string.Join(", ", profile.AllowedKeys!)}. Ask for a new certificate with one of them.");
        }

        await ApiClientOrganizationRule.DemandAsync(db, client, trustDomain, ct);

        var nameRule = ApiNameRule.Of(client.UriPrefixes);
        if (nameRule.FirstRefused(sans.Select(s => (s.Type, s.Value))) is { } refused)
            throw new ApiProblemException(403, ApiNameRule.ProblemCode, "The client may no longer ask for this certificate's names.", nameRule.Refusal(refused));

        var record = new ApiCertificate
        {
            ApiClientId = client.Id,
            OrganizationId = client.OrganizationId,
            TrustDomainId = old.TrustDomainId,
            ProfileId = entry?.ProfileId ?? profile?.Id ?? old.ProfileId,
            TrustDomainName = trustDomain?.Name ?? old.TrustDomainName,
            ProfileName = entry?.ProfileName ?? profile?.Name ?? old.ProfileName,
            Requester = ApiIssuanceService.Clean(renewal.Requester) ?? old.Requester,
            ServerMadeKey = old.ServerMadeKey,
            KeyAlgorithm = entry?.KeyAlgorithm ?? old.KeyAlgorithm,
            SubjectAltNames = old.SubjectAltNames,
            RequestedSubject = ApiIssuanceService.SubjectJson(subject),
            Status = ApiCertificateStatus.Pending,
            IdempotencyKey = idempotencyKey,
            RequestHash = requestHash,
            CreatedAt = now,
            ReplacesSerialNumber = old.SerialNumber,
            RecipeRunId = old.RecipeRunId,
            RecipeEntryId = entry?.Id,
            RecipeLabel = entry?.Label ?? old.RecipeLabel,
            RecipeFault = entry?.Fault,
        };
        db.ApiCertificates.Add(record);
        try
        {
            await ApiLimitCheck.SaveWithinLimitsAsync(db, limits.Value, client, now, ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            throw ApiIssuanceService.InProgress();
        }

        // From here the renewal is seen through even if the app hangs up: the CA may issue, and the record must say so.
        var clientRef = $"{client.ClientId} ('{client.Name}')";
        string? pkcs12;
        string? warning = null;
        RecipeManifestCertificate? recipeEntry = null;
        try
        {
            if (recipe is not null)
            {
                var result = await ca.RunRecipeForClientAsync(new RecipeRunApiRequest
                {
                    TrustDomainId = old.RecipeRun!.TrustDomainId,
                    RecipeId = old.RecipeRun.RecipeId,
                    ClientId = client.ClientId,
                    ClientRef = clientRef,
                    RequesterRef = record.Requester,
                    AuthorizedExchangePurposes = await ApiClientService.AuthorizedExchangePurposesAsync(db, client.OrganizationId, CancellationToken.None),
                    OrganizationId = await db.OrganizationPublicIdAsync(client.OrganizationId, CancellationToken.None),
                    Origin = await db.OrderOriginAsync(client.OwnerUserId, client.OrganizationId, client.Name, CancellationToken.None),
                    P12Password = renewal.P12Password,
                    Subject = subject,
                    RequestedSans = sans,
                    OnlyEntryId = entry!.Id,
                }, CancellationToken.None);
                // Exactly the one entry asked for: a CA that does not know how to make one alone answers with them all.
                var made = result.Success && result.Entries.Count == 1 ? result.Entries[0] : null;
                if (made is null || made.EntryId != entry.Id || !ApiRecipeService.Made(made))
                {
                    var reason = !result.Success ? result.Error ?? "The CA did not renew the certificate."
                        : made is null ? "The CA does not renew one certificate of a recipe yet."
                        : made.Certificate.Error ?? "The CA did not issue the certificate.";
                    await ApiIssuanceService.FailAsync(db, record, reason);
                    throw result.Refused && !result.NamesRefused
                        ? new ApiProblemException(403, "recipe-refused", "The CA does not let this certificate be renewed.", reason)
                        : new ApiProblemException(400, "issuance-refused", "The CA did not issue the certificate.", reason);
                }

                var described = ApiRecipeService.Described(made, recipe, offered);
                ApiRecipeService.Record(record, made, described, recipe.Name, result.RecipeVersion);
                recipeEntry = ApiRecipeService.ManifestCertificate(made, described);
                pkcs12 = made.Certificate.Pkcs12Base64;
                warning = made.Warning;
            }
            else
            {
                var issued = await ca.IssueForClientAsync(new ClientIssuanceApiRequest
                {
                    TrustDomainId = record.TrustDomainId,
                    ProfileId = record.ProfileId,
                    ClientId = client.ClientId,
                    ClientRef = clientRef,
                    RequesterRef = record.Requester,
                    Renewal = true,
                    AuthorizedExchangePurposes = await ApiClientService.AuthorizedExchangePurposesAsync(db, client.OrganizationId, CancellationToken.None),
                    OrganizationId = await db.OrganizationPublicIdAsync(client.OrganizationId, CancellationToken.None),
                    Origin = await db.OrderOriginAsync(client.OwnerUserId, client.OrganizationId, client.Name, CancellationToken.None),
                    CsrPem = old.ServerMadeKey ? null : renewal.Csr,
                    KeyAlgorithm = old.ServerMadeKey ? old.KeyAlgorithm : null,
                    P12Password = old.ServerMadeKey ? renewal.P12Password : null,
                    Subject = subject,
                    RequestedSans = sans,
                    ValidityDays = ValidityDays(old, profile),
                }, CancellationToken.None);
                if (!issued.Success || issued.SerialNumber is null || issued.CertificatePem is null)
                {
                    var reason = issued.Error ?? "The CA did not issue the certificate.";
                    await ApiIssuanceService.FailAsync(db, record, reason);
                    throw ApiIssuanceService.NotIssued(issued, reason);
                }
                ApiIssuanceService.Record(record, issued);
                pkcs12 = issued.Pkcs12Base64;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            logger.LogError(ex, "API renewal: the CA could not be asked for client {ClientId}", client.ClientId);
            await ApiIssuanceService.FailAsync(db, record, "The CA could not be reached.");
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.",
                "The CA did not answer, so no certificate can be handed over. If it issued one before it stopped answering, " +
                "staff can find it on the CA. Try again later.");
        }

        // The certificate exists whatever happens to this request from here on, so the record is saved regardless.
        await db.SaveChangesAsync(CancellationToken.None);

        var owner = await db.Users.AsNoTracking().Where(u => u.Id == client.OwnerUserId).Select(u => u.UserName).FirstOrDefaultAsync(CancellationToken.None);
        await scope.ServiceProvider.GetRequiredService<PortalAuditTrail>().RecordAsync(client.ClientId, PortalAuditActions.ApiCertificateRenewed, owner,
            $"API client {clientRef} renewed certificate {old.SerialNumber}: the new one is {record.SerialNumber} " +
            $"('{record.Subject}', profile '{record.ProfileName}' in '{record.TrustDomainName}'" +
            (recipe is null ? ")" : $", '{record.RecipeLabel}' of recipe '{recipe.Name}')") +
            (old.ServerMadeKey ? " with a new key made by the CA, returned as a P12" : " from a new CSR") +
            (record.Requester is null ? "." : $"; requester: {record.Requester}."));

        // Only once the new one is in hand. If this fails the new certificate still stands, and the answer says so.
        if (renewal.RevokeReplaced && old.Status == ApiCertificateStatus.Issued && ApiIssuanceService.Revocable(old))
        {
            try
            {
                await issuance.RevokeAsync(scope, db, old, SupersededReason, actor: clientId, CancellationToken.None);
            }
            catch (ApiProblemException ex)
            {
                var notRevoked = $"The certificate it replaces, {old.SerialNumber}, was not revoked: {ex.Detail ?? ex.Title} " +
                                 "Revoke it with POST /api/v1/certificates/{serial}/revoke.";
                warning = warning is null ? notRevoked : $"{warning} {notRevoked}";
            }
        }

        return new CertificateRenewalResult(
            record, pkcs12, pkcs12 is not null && (trustDomain?.ApiP12IncludesRoot ?? false), Replayed: false, recipeEntry, warning);
    }

    /// <summary>The key comes the way it came before: the CA makes it under a password, or the client sends a CSR.</summary>
    private static void CheckKeyMaterial(ApiCertificate old, CertificateRenewal renewal)
    {
        var hasCsr = !string.IsNullOrWhiteSpace(renewal.Csr);
        if (old.ServerMadeKey)
        {
            if (hasCsr)
                throw ApiIssuanceService.Invalid("The CA made this certificate's key, so it makes the new one too: send p12Password, not csr.");
            // Always the client's own: the portal never makes up a password and never keeps one.
            if (string.IsNullOrEmpty(renewal.P12Password))
                throw ApiIssuanceService.Invalid("p12Password is required: the CA makes the new key and returns it as a P12.");
            if (renewal.P12Password.Length > ApiIssuanceService.MaxPasswordLength)
                throw ApiIssuanceService.Invalid($"p12Password can be at most {ApiIssuanceService.MaxPasswordLength} characters.");
        }
        else
        {
            if (!hasCsr)
                throw ApiIssuanceService.Invalid("This certificate was issued from a CSR, so its renewal needs one: send csr.");
            if (renewal.P12Password is not null)
                throw ApiIssuanceService.Invalid("p12Password goes with a key the CA makes, not with csr.");
            if (renewal.Csr!.Length > 64_000)
                throw ApiIssuanceService.Invalid("csr is too large.");
        }
    }

    /// <summary>As long as the certificate being renewed was valid for, and no longer than its profile now allows.</summary>
    private static int? ValidityDays(ApiCertificate old, CatalogProfile? profile)
    {
        if (old.NotBefore is not { } from || old.NotAfter is not { } to)
            return null;
        var days = Math.Max(1, (int)Math.Round((to - from).TotalDays));
        return profile is { ValidityDays: > 0 } ? Math.Min(days, profile.ValidityDays) : days;
    }

    /// <summary>A hash of everything asked for except the password.</summary>
    private static string Hash(string serial, CertificateRenewal renewal)
    {
        var canonical = JsonSerializer.Serialize(new
        {
            renew = serial, renewal.Csr, renewal.Subject, renewal.Requester, renewal.RevokeReplaced,
        }, Json);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }
}
