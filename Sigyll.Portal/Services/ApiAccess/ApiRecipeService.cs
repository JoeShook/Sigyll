#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using System.IO.Compression;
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

/// <summary>What an API client sends to run a recipe (<c>POST /api/v1/recipes/run</c>).</summary>
public sealed class RecipeRunOrder
{
    public string? TrustDomain { get; set; }
    public string? Recipe { get; set; }
    public List<CertificateOrderSan>? SubjectAltNames { get; set; }
    public string? P12Password { get; set; }
    public string? Requester { get; set; }
    public ClientSubject? Subject { get; set; }
}

/// <summary>What is deliberately wrong with a recipe's certificate: a code that does not change, and a sentence for people.</summary>
public sealed record RecipeFaultView(string Code, string Description);

/// <summary>One certificate of a recipe as a client is told about it, before a run and in a run's manifest.</summary>
public record RecipeCertificateView
{
    public required string Label { get; init; }
    public string? Description { get; init; }
    public required string Profile { get; init; }
    public string? CertificateType { get; init; }
    public string? KeyAlgorithm { get; init; }
    public int? ValidityDays { get; init; }

    /// <summary>The types of name the certificate carries; empty when it takes whatever is sent.</summary>
    public IReadOnlyList<string> SanTypes { get; init; } = [];

    /// <summary>False for a certificate that is wrong on purpose: <see cref="Fault"/> says how.</summary>
    public bool ExpectedToWork { get; init; }

    public RecipeFaultView? Fault { get; init; }

    /// <summary>
    /// False for a certificate no one can revoke: one signed by a CA made for it and thrown away (the
    /// <c>untrusted</c> fault). Asking to revoke it is refused.
    /// </summary>
    public bool Revocable { get; init; } = true;

    /// <summary>
    /// How the certificate's names are made from those sent, by type, where <c>{name}</c> is a name sent. Null
    /// when the certificate carries the names as they were sent.
    /// </summary>
    public IReadOnlyDictionary<string, string>? NamePatterns { get; init; }
}

/// <summary>One certificate in a run's <c>manifest.json</c>: what the recipe says of it, and what was made.</summary>
public sealed record RecipeManifestCertificate : RecipeCertificateView
{
    /// <summary>The P12's name in the zip; null when no certificate was made.</summary>
    public string? FileName { get; init; }

    /// <summary><c>issued</c>, <c>revoked</c> or <c>failed</c>.</summary>
    public required string Status { get; init; }

    public string? Error { get; init; }
    public string? Warning { get; init; }
    public IReadOnlyList<CertificateOrderSan> SubjectAltNames { get; init; } = [];
    public string? SerialNumber { get; init; }
    public string? Thumbprint { get; init; }
    public string? Subject { get; init; }
    public DateTime? NotBefore { get; init; }
    public DateTime? NotAfter { get; init; }
    public DateTime? RevokedAt { get; init; }
    public string? RevocationReason { get; init; }

    /// <summary>The certificate and its issuing chain, PEM.</summary>
    public string? Certificate { get; init; }
    public string? Chain { get; init; }
}

/// <summary>A run's <c>manifest.json</c>: everything about the set except the keys and the password.</summary>
public sealed record RecipeManifest
{
    public required string RunId { get; init; }
    public required string TrustDomain { get; init; }
    public required string Recipe { get; init; }
    public string? Description { get; init; }
    public string? Requester { get; init; }
    public DateTime CreatedAt { get; init; }

    /// <summary>True when every certificate was made as the recipe describes it.</summary>
    public bool Complete { get; init; }

    /// <summary>Whether each P12 holds the root certificate as well as the issuing CAs.</summary>
    public bool P12IncludesRoot { get; init; }

    public required IReadOnlyList<RecipeManifestCertificate> Certificates { get; init; }
}

/// <summary>What came of a run: its record, the zip to answer with, and what the zip's manifest says.</summary>
public sealed record RecipeRunOutcome(ApiRecipeRun Run, byte[] Zip, string FileName, RecipeManifest Manifest);

/// <summary>
/// Recipes for API clients. A recipe is a set of test certificates the CA makes in one go, keys included; the
/// client gets them as a zip of P12s with a manifest. Staff say which recipes a client may run and where; the CA
/// decides which trust domain offers which recipe. A run counts once towards the client's limits. Neither a key,
/// a P12 nor the password is kept: the zip is answered once.
/// </summary>
public class ApiRecipeService(
    IServiceScopeFactory scopes, CaApiClient ca, CatalogService catalog, IOptions<ApiIssuanceLimits> limits,
    TimeProvider time, ILogger<ApiRecipeService> logger)
{
    public const string ManifestFileName = "manifest.json";
    public const int MinSans = 1;
    public const int MaxSans = 50;

    /// <summary>The types of name a run takes when a recipe's profiles name none.</summary>
    public static readonly IReadOnlyList<string> AllSanTypes = ["uri", "dns", "email", "ip", "npi"];

    public const string AbandonedError =
        "The portal stopped before the CA answered. Whether the CA issued certificates is not known; staff can look for them on the CA.";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly JsonSerializerOptions ManifestJson = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>
    /// The recipes the client may run now: those staff gave it that the trust domain still offers and can make
    /// keys for, each with what a run takes and every certificate it makes.
    /// </summary>
    public async Task<List<object>> DescribeAsync(string clientId, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var grants = await db.ApiClientRecipeGrants.AsNoTracking()
            .Where(g => g.ApiClient.ClientId == clientId && g.ApiClient.Status == ApiClientStatus.Approved)
            .OrderBy(g => g.TrustDomainName).ThenBy(g => g.RecipeName)
            .ToListAsync(ct);
        if (grants.Count == 0) return [];

        var uriPrefixes = ApiNameRule.Of(await db.ApiClients.AsNoTracking()
            .Where(c => c.ClientId == clientId).Select(c => c.UriPrefixes).FirstOrDefaultAsync(ct)).UriPrefixes;

        var offered = await catalog.GetCatalogAsync(ct);
        var result = new List<object>();
        foreach (var grant in grants)
        {
            if (offered.FindRecipe(grant.TrustDomainName, grant.RecipeName) is not var (trustDomain, recipe)
                || !trustDomain.ApiSoftwareP12)
                continue;

            var certificates = recipe.Entries.Select(e => View(e, offered)).ToList();
            var required = certificates.SelectMany(c => c.SanTypes).Distinct().ToList();
            result.Add(new
            {
                trustDomain = trustDomain.Name,
                recipe = recipe.Name,
                description = recipe.Description,
                p12IncludesRoot = trustDomain.ApiP12IncludesRoot,
                uriPrefixes,
                inputs = new
                {
                    subjectAltNames = new
                    {
                        min = MinSans,
                        max = MaxSans,
                        // A certificate whose profile names no type takes every name, of any type.
                        types = certificates.Any(c => c.SanTypes.Count == 0) ? AllSanTypes : required,
                        requiredTypes = required,
                    },
                    p12Password = new { required = true, maxLength = ApiIssuanceService.MaxPasswordLength },
                    requester = new { required = false, maxLength = 256 },
                    subject = new { required = false },
                },
                certificates = certificates.Select(c => new
                {
                    c.Label,
                    fileName = FileName(c.Label),
                    c.Description,
                    c.Profile,
                    c.CertificateType,
                    c.KeyAlgorithm,
                    c.ValidityDays,
                    c.SanTypes,
                    c.ExpectedToWork,
                    c.Fault,
                    c.Revocable,
                    c.NamePatterns,
                }),
            });
        }
        return result;
    }

    /// <summary>
    /// Runs a recipe for the client and returns the zip. Throws <see cref="ApiProblemException"/> for everything
    /// the client should be told. A run that reached the CA leaves a record of itself and of every certificate.
    /// </summary>
    public async Task<RecipeRunOutcome> RunAsync(
        string clientId, RecipeRunOrder order, string? idempotencyKey, CancellationToken ct = default)
    {
        var sans = Validate(order);
        ApiIssuanceService.CheckIdempotencyKey(idempotencyKey);
        var requestHash = Hash(order);
        var now = time.GetUtcNow().UtcDateTime;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<PortalDbContext>();
        var client = await db.ApiClients.AsNoTracking().Include(c => c.RecipeGrants)
            .FirstOrDefaultAsync(c => c.ClientId == clientId && c.Status == ApiClientStatus.Approved, ct)
            ?? throw new ApiProblemException(403, "client-not-approved", "The client is not approved.");

        // A grant made under a name the recipe had covers a run asked for under the name it has now, and the other way.
        var offered = await catalog.GetCatalogAsync(ct);
        if (!client.RecipeGrants.Any(g => offered.SameTrustDomain(g.TrustDomainName, order.TrustDomain) && offered.SameRecipe(g.RecipeName, order.Recipe)))
            throw new ApiProblemException(403, "not-granted", "The client may not run this recipe in this trust domain.",
                "GET /api/v1/recipes lists the recipes the client may run.");

        if (offered.FindRecipe(order.TrustDomain, order.Recipe) is not var (trustDomain, recipe))
            throw new ApiProblemException(403, "recipe-not-offered", "The trust domain does not offer this recipe.",
                "GET /api/v1/recipes lists the recipes the client may run.");
        if (!trustDomain.ApiSoftwareP12)
            throw new ApiProblemException(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.",
                "A recipe makes every key, so it cannot be run here.");

        // The names of a certificate that is wrong on purpose are these with something added, so they stay inside the rule.
        var nameRule = ApiNameRule.Of(client.UriPrefixes);
        if (nameRule.FirstRefused(sans.Select(s => (s.Type, s.Value))) is { } refused)
            throw new ApiProblemException(403, ApiNameRule.ProblemCode, "The client may not ask for that name.", nameRule.Refusal(refused));

        // A run that was cut off would otherwise hold its key and count toward the limits for a day.
        var abandoned = now - ApiIssuanceService.AbandonedAfter;
        await db.ApiRecipeRuns
            .Where(r => r.ApiClientId == client.Id && r.Status == ApiRecipeRunStatus.Pending && r.CreatedAt < abandoned)
            .ExecuteUpdateAsync(s => s
                .SetProperty(r => r.Status, ApiRecipeRunStatus.Failed)
                .SetProperty(r => r.Error, AbandonedError)
                .SetProperty(r => r.IdempotencyKey, (string?)null), ct);

        if (idempotencyKey is not null)
        {
            var expired = now - ApiIssuanceService.IdempotencyWindow;
            await db.ApiRecipeRuns
                .Where(r => r.ApiClientId == client.Id && r.IdempotencyKey == idempotencyKey && r.CreatedAt < expired)
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.IdempotencyKey, (string?)null), ct);
            var earlier = await db.ApiRecipeRuns.AsNoTracking().Include(r => r.Certificates)
                .FirstOrDefaultAsync(r => r.ApiClientId == client.Id && r.IdempotencyKey == idempotencyKey, ct);
            if (earlier is not null)
                throw Repeat(earlier, requestHash);
        }

        await ApiLimitCheck.DemandAsync(db, limits.Value, client, now, ct);

        var run = new ApiRecipeRun
        {
            ApiClientId = client.Id,
            TrustDomainName = trustDomain.Name,
            RecipeName = recipe.Name,
            Requester = ApiIssuanceService.Clean(order.Requester),
            Status = ApiRecipeRunStatus.Pending,
            Asked = recipe.Entries.Count,
            IdempotencyKey = idempotencyKey,
            RequestHash = requestHash,
            CreatedAt = now,
        };
        db.ApiRecipeRuns.Add(run);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            throw ApiIssuanceService.InProgress();
        }

        // From here the run is seen through even if the app hangs up: the CA may issue, and the records must say so.
        var clientRef = $"{client.ClientId} ('{client.Name}')";
        RecipeRunApiResult result;
        try
        {
            result = await ca.RunRecipeForClientAsync(new RecipeRunApiRequest
            {
                TrustDomainName = run.TrustDomainName,
                RecipeName = run.RecipeName,
                ClientRef = clientRef,
                RequesterRef = run.Requester,
                P12Password = order.P12Password,
                Subject = order.Subject,
                RequestedSans = sans,
            }, CancellationToken.None);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            logger.LogError(ex, "API recipes: the CA could not be asked for client {ClientId}", client.ClientId);
            await FailAsync(db, run, "The CA did not answer.");
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.",
                "The CA did not answer, so no certificate can be handed over. If it made any before it stopped answering, " +
                "staff can find them on the CA. Try again later.");
        }

        if (!result.Success)
        {
            var reason = result.Error ?? "The CA did not run the recipe.";
            await FailAsync(db, run, reason);
            throw result.Refused
                ? new ApiProblemException(403, "recipe-refused", "The CA does not let this recipe be run here.", reason)
                : new ApiProblemException(400, "recipe-failed", "The CA did not run the recipe. Nothing was issued.", reason);
        }

        var views = recipe.Entries.ToDictionary(e => e.Label, e => View(e, offered), StringComparer.Ordinal);
        var certificates = new List<RecipeManifestCertificate>(result.Entries.Count);
        var p12s = new List<(string FileName, byte[] Bytes)>(result.Entries.Count);
        foreach (var entry in result.Entries)
        {
            var issued = entry.Certificate;
            var made = issued is { Success: true, SerialNumber: not null, CertificatePem: not null, Pkcs12Base64: not null };
            var revoked = made && entry.RevokedAt is not null;
            var names = entry.SubjectAltNames.Select(s => new CertificateOrderSan(s.Type, s.Value)).ToList();
            var error = made ? null : issued.Error ?? "The CA did not issue the certificate.";

            db.ApiCertificates.Add(new ApiCertificate
            {
                ApiClientId = client.Id,
                TrustDomainName = run.TrustDomainName,
                ProfileName = entry.ProfileName,
                Requester = run.Requester,
                ServerMadeKey = true,
                KeyAlgorithm = issued.KeyAlgorithm ?? views.GetValueOrDefault(entry.Label)?.KeyAlgorithm,
                SubjectAltNames = JsonSerializer.Serialize(names.Select(s => new { type = s.Type, value = s.Value }), Json),
                Status = !made ? ApiCertificateStatus.Failed : revoked ? ApiCertificateStatus.Revoked : ApiCertificateStatus.Issued,
                Error = error,
                SerialNumber = made ? issued.SerialNumber!.ToUpperInvariant() : null,
                Thumbprint = made ? issued.Thumbprint : null,
                Subject = made ? issued.Subject : null,
                NotBefore = made ? issued.NotBefore : null,
                NotAfter = made ? issued.NotAfter : null,
                CertificatePem = made ? issued.CertificatePem : null,
                ChainPem = made ? issued.ChainPem : null,
                RevokedAt = revoked ? entry.RevokedAt : null,
                RevokedBy = revoked ? $"recipe '{run.RecipeName}'" : null,
                RevocationReason = revoked ? entry.RevocationReason : null,
                RecipeRun = run,
                RecipeLabel = entry.Label,
                RecipeFault = entry.Fault,
                CreatedAt = now,
            });

            var fileName = made ? FileName(entry.Label) : null;
            if (made)
                p12s.Add((fileName!, Convert.FromBase64String(issued.Pkcs12Base64!)));

            var described = views.GetValueOrDefault(entry.Label) ?? View(new CatalogRecipeEntry
            {
                Label = entry.Label, Description = entry.Description, ProfileName = entry.ProfileName,
                KeyAlgorithm = issued.KeyAlgorithm ?? "", Fault = entry.Fault,
            }, offered);
            certificates.Add(new RecipeManifestCertificate
            {
                Label = entry.Label,
                Description = entry.Description,
                Profile = entry.ProfileName,
                CertificateType = described.CertificateType,
                KeyAlgorithm = issued.KeyAlgorithm ?? described.KeyAlgorithm,
                ValidityDays = described.ValidityDays,
                SanTypes = described.SanTypes,
                ExpectedToWork = entry.Fault is null,
                Fault = entry.Fault is null ? null : new RecipeFaultView(entry.Fault, described.Fault?.Description ?? entry.Fault),
                Revocable = entry.Fault != RecipeFaultCodes.Untrusted,
                NamePatterns = entry.Fault is null ? null : RecipeEntryNames.FaultedPatterns(entry.Label),
                FileName = fileName,
                Status = !made ? "failed" : revoked ? "revoked" : "issued",
                Error = error,
                Warning = entry.Warning,
                SubjectAltNames = names,
                SerialNumber = made ? issued.SerialNumber!.ToUpperInvariant() : null,
                Thumbprint = made ? issued.Thumbprint : null,
                Subject = made ? issued.Subject : null,
                NotBefore = made ? Utc(issued.NotBefore) : null,
                NotAfter = made ? Utc(issued.NotAfter) : null,
                RevokedAt = revoked ? Utc(entry.RevokedAt) : null,
                RevocationReason = revoked ? ApiIssuanceService.ReasonName(entry.RevocationReason) : null,
                Certificate = made ? issued.CertificatePem : null,
                Chain = made ? issued.ChainPem : null,
            });
        }

        run.Asked = result.Entries.Count;
        run.Made = p12s.Count;
        run.Status = run.Made > 0 ? ApiRecipeRunStatus.Completed : ApiRecipeRunStatus.Failed;
        var failures = certificates.Where(c => c.Status == "failed").Select(c => $"'{c.Label}': {c.Error}").ToList();
        if (run.Made == 0)
        {
            run.Error = "No certificate was issued. " + string.Join(" ", failures);
            run.IdempotencyKey = null;   // a run that made nothing can be sent again under the same key
        }
        // The certificates exist whatever happens to this request from here on, so the records are saved regardless.
        await db.SaveChangesAsync(CancellationToken.None);

        var madeLabels = certificates.Where(c => c.Status != "failed")
            .Select(c => $"'{c.Label}' {c.SerialNumber}{(c.Status == "revoked" ? " (revoked)" : "")}").ToList();
        await Audit(scope).RecordAsync(client.ClientId, PortalAuditActions.ApiRecipeRun, await OwnerAsync(db, client.OwnerUserId),
            $"API client {clientRef} ran recipe '{run.RecipeName}' in '{run.TrustDomainName}' (run {run.Id}). " +
            $"Made {run.Made} of {run.Asked}, each with a key made by the CA, returned as P12s in a zip" +
            (madeLabels.Count > 0 ? $": {string.Join(", ", madeLabels)}." : ".") +
            (failures.Count > 0 ? $" Failed: {string.Join(" ", failures)}" : "") +
            (run.Requester is null ? "" : $" Requester: {run.Requester}."),
            succeeded: failures.Count == 0);

        if (run.Made == 0)
            throw new ApiProblemException(400, "recipe-failed", "The CA did not issue any of the recipe's certificates.",
                string.Join(" ", failures));

        var manifest = new RecipeManifest
        {
            RunId = run.Id.ToString(CultureInfo.InvariantCulture),
            TrustDomain = run.TrustDomainName,
            Recipe = run.RecipeName,
            Description = recipe.Description,
            Requester = run.Requester,
            CreatedAt = DateTime.SpecifyKind(run.CreatedAt, DateTimeKind.Utc),
            // A certificate meant to come back revoked that is not revoked is not what the recipe describes.
            Complete = certificates.All(c => c.Status != "failed")
                       && result.Entries.All(e => e.Certificate.Success is false || e.Warning is null || e.RevokedAt is not null),
            P12IncludesRoot = trustDomain.ApiP12IncludesRoot,
            Certificates = certificates,
        };
        return new RecipeRunOutcome(run, Zip(manifest, p12s), $"{run.RecipeName}-{manifest.RunId}.zip", manifest);
    }

    /// <summary>The P12 of the certificate labelled <paramref name="label"/>, as it is named in the zip.</summary>
    public static string FileName(string label) => label + ".p12";

    /// <summary>What a client is told about one certificate of a recipe.</summary>
    private static RecipeCertificateView View(CatalogRecipeEntry entry, CatalogResponse offered)
    {
        var profile = offered.Profiles.FirstOrDefault(p => p.Name == entry.ProfileName);
        return new RecipeCertificateView
        {
            Label = entry.Label,
            Description = entry.Description,
            Profile = entry.ProfileName,
            CertificateType = profile?.CertificateType,
            KeyAlgorithm = string.IsNullOrEmpty(entry.KeyAlgorithm) ? null : entry.KeyAlgorithm,
            ValidityDays = entry.ValidityDays > 0 ? entry.ValidityDays : profile?.ValidityDays,
            SanTypes = [.. (profile?.AllowedSanTypes ?? "")
                .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(t => t.ToLowerInvariant())],
            ExpectedToWork = entry.Fault is null,
            Fault = entry.Fault is null ? null : new RecipeFaultView(entry.Fault, entry.FaultDescription ?? entry.Fault),
            Revocable = entry.Fault != RecipeFaultCodes.Untrusted,
            NamePatterns = entry.Fault is null ? null : RecipeEntryNames.FaultedPatterns(entry.Label),
        };
    }

    private static byte[] Zip(RecipeManifest manifest, List<(string FileName, byte[] Bytes)> p12s)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var stream = zip.CreateEntry(ManifestFileName, CompressionLevel.Optimal).Open())
                JsonSerializer.Serialize(stream, manifest, ManifestJson);
            foreach (var (fileName, bytes) in p12s)
            {
                // A P12 is encrypted, so it does not compress.
                using var stream = zip.CreateEntry(fileName, CompressionLevel.NoCompression).Open();
                stream.Write(bytes);
            }
        }
        return buffer.ToArray();
    }

    /// <summary>The refusal for a run that repeats an Idempotency-Key: its zip is answered once and not kept.</summary>
    private static ApiProblemException Repeat(ApiRecipeRun earlier, string requestHash)
    {
        if (earlier.RequestHash != requestHash)
            return new ApiProblemException(422, "idempotency-key-reused", "This Idempotency-Key was used for a different request.",
                "Send a new key with a new request.");
        if (earlier.Status == ApiRecipeRunStatus.Pending)
            return ApiIssuanceService.InProgress();
        return new ApiProblemException(409, "p12-not-retained", "This run was already answered, and its P12s are not kept.",
            "The certificates were issued and their P12s returned once. If they were lost, revoke the certificates " +
            "listed in serialNumbers and run the recipe again with a new Idempotency-Key.",
            serialNumbers: [.. earlier.Certificates.Where(c => c.SerialNumber is not null).OrderBy(c => c.Id).Select(c => c.SerialNumber!)]);
    }

    private static async Task FailAsync(PortalDbContext db, ApiRecipeRun run, string error)
    {
        run.Status = ApiRecipeRunStatus.Failed;
        run.Error = error;
        run.IdempotencyKey = null;   // a failed run can be sent again under the same key
        await db.SaveChangesAsync(CancellationToken.None);
    }

    /// <summary>Checks the shape of a run and returns its names for the CA. The CA checks what they mean.</summary>
    private static List<ApiSanEntry> Validate(RecipeRunOrder order)
    {
        if (string.IsNullOrWhiteSpace(order.TrustDomain)) throw Invalid("trustDomain is required.");
        if (string.IsNullOrWhiteSpace(order.Recipe)) throw Invalid("recipe is required.");
        if (order.SubjectAltNames is not { Count: >= MinSans }) throw Invalid("subjectAltNames needs at least one entry.");
        if (order.SubjectAltNames.Count > MaxSans) throw Invalid($"subjectAltNames can hold at most {MaxSans} entries.");
        if (order.SubjectAltNames.Any(s => s is null || string.IsNullOrWhiteSpace(s.Type) || string.IsNullOrWhiteSpace(s.Value) || s.Value.Length > 2000))
            throw Invalid("Each of subjectAltNames needs a type (uri, dns, email, ip or npi) and a value.");
        if (order.Requester is { Length: > 256 }) throw Invalid("requester can be at most 256 characters.");
        // Always the client's own, one for every P12 of the run: the portal never makes up a password and never keeps one.
        if (string.IsNullOrEmpty(order.P12Password))
            throw Invalid("p12Password is required.");
        if (order.P12Password.Length > ApiIssuanceService.MaxPasswordLength)
            throw Invalid($"p12Password can be at most {ApiIssuanceService.MaxPasswordLength} characters.");
        return [.. order.SubjectAltNames.Select(s => new ApiSanEntry { Type = s.Type!.Trim().ToLowerInvariant(), Value = s.Value! })];
    }

    /// <summary>A hash of everything asked for except the password.</summary>
    private static string Hash(RecipeRunOrder order)
    {
        var canonical = JsonSerializer.Serialize(new
        {
            order.TrustDomain, order.Recipe, order.SubjectAltNames, order.Requester, order.Subject,
        }, Json);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static ApiProblemException Invalid(string detail) => ApiIssuanceService.Invalid(detail);

    private static DateTime? Utc(DateTime? value) => value is { } v ? DateTime.SpecifyKind(v, DateTimeKind.Utc) : null;

    private static PortalAuditTrail Audit(AsyncServiceScope scope) => scope.ServiceProvider.GetRequiredService<PortalAuditTrail>();

    private static Task<string?> OwnerAsync(PortalDbContext db, string ownerUserId) =>
        db.Users.AsNoTracking().Where(u => u.Id == ownerUserId).Select(u => u.UserName).FirstOrDefaultAsync();
}
