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
    /// <summary>Required. The trust domain's id (<c>td_...</c>). With <c>recipeId</c>, a pair from <c>GET /api/v1/recipes</c>.</summary>
    public string? TrustDomainId { get; set; }

    /// <summary>Required. The recipe's id (<c>rcp_...</c>).</summary>
    public string? RecipeId { get; set; }

    /// <summary>Required. 1 to 50 names: the names of the certificates that are expected to work.</summary>
    public List<CertificateOrderSan>? SubjectAltNames { get; set; }

    /// <summary>Required, up to 256 characters. One password, the app's own, for every P12 of the run. The portal does not keep it.</summary>
    public string? P12Password { get; set; }

    /// <summary>Who the app is asking for, up to 256 characters, for the audit trail.</summary>
    public string? Requester { get; set; }

    /// <summary>The subject for every certificate of the run. Left out: CN = the first name of each.</summary>
    public ClientSubject? Subject { get; set; }

    /// <summary>
    /// Left out: every certificate of the recipe is made. Given: only the entries with these ids (<c>rce_...</c>,
    /// from <c>GET /api/v1/recipes</c>) are made, each once, so a set gains what was added to the recipe after
    /// it was made.
    /// </summary>
    public List<string>? EntryIds { get; set; }
}

/// <summary>What is deliberately wrong with a recipe's certificate: a code that does not change, and a sentence for people.</summary>
/// <param name="Code"><c>expired</c>, <c>revoked</c>, <c>wrongName</c> or <c>untrusted</c>. More may be added.</param>
/// <param name="Description">What is wrong, in a sentence for people.</param>
public sealed record RecipeFaultView(string Code, string Description);

/// <summary>One certificate of a recipe as a client is told about it, before a run and in a run's manifest.</summary>
public record RecipeCertificateView
{
    /// <summary>
    /// The entry's id (<c>rce_...</c>). It stays with the entry through every edit, its label included, and is
    /// never given to another: keep it with the certificate. Null only from a CA older than entry ids.
    /// </summary>
    public string? Id { get; init; }

    /// <summary>The certificate's name in the recipe: lowercase letters, digits and hyphens. For people and file names: it can be edited at the CA, so refer to the entry by <c>id</c>.</summary>
    public required string Label { get; init; }

    /// <summary>What the certificate is for, in the words of whoever wrote the recipe.</summary>
    public string? Description { get; init; }

    /// <summary>The id of the certificate profile it is made from (<c>prof_...</c>). Null when the CA no longer has the profile.</summary>
    public string? ProfileId { get; init; }

    /// <summary>What that profile is called.</summary>
    public required string Profile { get; init; }

    /// <summary><c>EndEntityClient</c> or <c>EndEntityServer</c>.</summary>
    public string? CertificateType { get; init; }

    /// <summary>The key the CA makes for it, for example <c>ECDSA-P256</c>.</summary>
    public string? KeyAlgorithm { get; init; }

    /// <summary>How long it is valid.</summary>
    public int? ValidityDays { get; init; }

    /// <summary>The types of name the certificate carries; empty when it takes whatever is sent.</summary>
    public IReadOnlyList<string> SanTypes { get; init; } = [];

    /// <summary>False for a certificate that is wrong on purpose: <see cref="Fault"/> says how.</summary>
    public bool ExpectedToWork { get; init; }

    /// <summary>What is wrong with it on purpose; null for one that is expected to work.</summary>
    public RecipeFaultView? Fault { get; init; }

    /// <summary>
    /// False for a certificate no one can revoke: one signed by a CA made for it and thrown away (the
    /// <c>untrusted</c> fault). Asking to revoke it is refused.
    /// </summary>
    public bool Revocable { get; init; } = true;

    /// <summary>
    /// How the certificate's names are made from those sent, by type, where <c>{name}</c> is a name sent. Null
    /// when the certificate carries the names as they were sent. In a URI, <c>{name}</c> is the path: a query, a
    /// fragment, or a last path segment that is an exchange purpose code stays after the label.
    /// </summary>
    public IReadOnlyDictionary<string, string>? NamePatterns { get; init; }

    /// <summary>
    /// Stands for everything that decides what the certificate is: the recipe's entry and what its profile puts
    /// in a certificate. Before a run it is the entry's as it is now; in a manifest, as it was when the
    /// certificate was made. The two differ when a certificate made now would not be like the one held.
    /// </summary>
    public string? Fingerprint { get; init; }
}

/// <summary>One certificate in a run's <c>manifest.json</c>: what the recipe says of it, and what was made.</summary>
public sealed record RecipeManifestCertificate : RecipeCertificateView
{
    /// <summary>The P12's name in the zip; null when no certificate was made.</summary>
    public string? FileName { get; init; }

    /// <summary><c>issued</c>, <c>revoked</c> or <c>failed</c>.</summary>
    public required string Status { get; init; }

    /// <summary>Why a <c>failed</c> one was not made. Its <c>fileName</c> and certificate fields are then null.</summary>
    public string? Error { get; init; }

    /// <summary>A problem that did not stop the certificate being issued: for example it should have come back revoked and was not.</summary>
    public string? Warning { get; init; }

    /// <summary>The names the certificate has.</summary>
    public IReadOnlyList<CertificateOrderSan> SubjectAltNames { get; init; } = [];

    /// <summary>Uppercase hex. The certificate's address: <c>/api/v1/certificates/{serialNumber}</c>.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>The certificate's SHA-1 thumbprint, hex.</summary>
    public string? Thumbprint { get; init; }

    /// <summary>The distinguished name in the certificate.</summary>
    public string? Subject { get; init; }

    /// <summary>The start of the certificate's validity.</summary>
    public DateTime? NotBefore { get; init; }

    /// <summary>The end of the certificate's validity. For the <c>expired</c> fault it is already past.</summary>
    public DateTime? NotAfter { get; init; }

    /// <summary>When it was revoked. Set for the <c>revoked</c> fault.</summary>
    public DateTime? RevokedAt { get; init; }

    /// <summary>Why it was revoked. Set for the <c>revoked</c> fault.</summary>
    public string? RevocationReason { get; init; }

    /// <summary>The certificate, PEM.</summary>
    public string? Certificate { get; init; }

    /// <summary>Its issuing CAs, PEM, the issuer first. For the <c>untrusted</c> fault, the throwaway root that signed it.</summary>
    public string? Chain { get; init; }
}

/// <summary>A run's <c>manifest.json</c>: everything about the set except the keys and the password.</summary>
public sealed record RecipeManifest
{
    /// <summary>The run's number, also in the <c>Recipe-Run-Id</c> header and in each certificate's <c>recipe.runId</c>.</summary>
    public required string RunId { get; init; }

    /// <summary>The id of the trust domain the run was made in (<c>td_...</c>).</summary>
    public string? TrustDomainId { get; init; }

    /// <summary>What the trust domain was called when the recipe was run.</summary>
    public required string TrustDomain { get; init; }

    /// <summary>The id of the recipe that was run (<c>rcp_...</c>).</summary>
    public string? RecipeId { get; init; }

    /// <summary>What the recipe was called when it was run.</summary>
    public required string Recipe { get; init; }

    /// <summary>The version of the recipe that was run: it goes up by one each time the recipe is changed.</summary>
    public int? RecipeVersion { get; init; }

    /// <summary>The recipe's description when it was run.</summary>
    public string? Description { get; init; }

    /// <summary>Who the app said it was asking for.</summary>
    public string? Requester { get; init; }

    /// <summary>When the app asked.</summary>
    public DateTime CreatedAt { get; init; }

    /// <summary>True when every certificate was made as the recipe describes it.</summary>
    public bool Complete { get; init; }

    /// <summary>Whether each P12 holds the root certificate as well as the issuing CAs.</summary>
    public bool P12IncludesRoot { get; init; }

    /// <summary>Every certificate the run was asked for (all of the recipe's, unless the run named some), in the recipe's order, made or not.</summary>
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
    public async Task<List<ApiRecipe>> DescribeAsync(string clientId, CancellationToken ct = default)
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
        var result = new List<ApiRecipe>();
        foreach (var grant in grants)
        {
            if (offered.FindRecipeById(grant.TrustDomainId, grant.RecipeId) is not var (trustDomain, recipe)
                || !trustDomain.ApiSoftwareP12)
                continue;

            var certificates = recipe.Entries.Select(e => Listed(e, offered)).ToList();
            var required = certificates.SelectMany(c => c.SanTypes).Distinct().ToList();
            result.Add(new ApiRecipe
            {
                TrustDomainId = trustDomain.Id!,
                TrustDomain = trustDomain.Name,
                RecipeId = recipe.Id!,
                Recipe = recipe.Name,
                Description = recipe.Description,
                // Goes up by one each time the recipe is changed; a run's manifest says which version made it.
                Version = recipe.Version > 0 ? recipe.Version : null,
                ChangedAt = recipe.ChangedAt,
                // The CA that signs here. Another taking over changes every certificate without changing the recipe.
                Issuer = trustDomain.IssuerThumbprint,
                P12IncludesRoot = trustDomain.ApiP12IncludesRoot,
                UriPrefixes = uriPrefixes,
                Inputs = new ApiRecipeInputs
                {
                    SubjectAltNames = new ApiRecipeNamesInput
                    {
                        Min = MinSans,
                        Max = MaxSans,
                        // A certificate whose profile names no type takes every name, of any type.
                        Types = certificates.Any(c => c.SanTypes.Count == 0) ? AllSanTypes : required,
                        RequiredTypes = required,
                    },
                    P12Password = new ApiRecipeFieldInput { Required = true, MaxLength = ApiIssuanceService.MaxPasswordLength },
                    Requester = new ApiRecipeFieldInput { Required = false, MaxLength = 256 },
                    Subject = new ApiRecipeFieldInput { Required = false },
                },
                Certificates = [.. certificates],
            });
        }
        // By what each is called now, which is what the answer shows.
        return [.. result.OrderBy(r => r.TrustDomain, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Recipe, StringComparer.OrdinalIgnoreCase)];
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

        // A repeat is answered from the record of the first time, before anything is asked of the catalog.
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

        // The run and the grants refer to the trust domain and the recipe by id, whatever either is called now.
        var (trustDomainId, recipeId) = (order.TrustDomainId!.Trim(), order.RecipeId!.Trim());
        if (!client.RecipeGrants.Any(g => g.TrustDomainId == trustDomainId && g.RecipeId == recipeId))
            throw new ApiProblemException(403, "not-granted", "The client may not run this recipe in this trust domain.",
                "GET /api/v1/recipes lists the recipes the client may run, with the trustDomainId and recipeId to send.");

        var offered = await catalog.GetCatalogAsync(ct);
        if (offered.IsEmpty)
            throw new ApiProblemException(502, "ca-unavailable", "The CA could not be reached.", "Nothing was issued. Try again later.");
        if (offered.FindRecipeById(trustDomainId, recipeId) is not var (trustDomain, recipe))
            throw new ApiProblemException(403, "recipe-not-offered", "The trust domain does not offer this recipe.",
                "GET /api/v1/recipes lists the recipes the client may run.");
        if (order.EntryIds is { } wanted)
        {
            // A CA that gives its entries no id does not know how to make some alone: asked, it would make them all.
            if (recipe.Entries.Any(e => e.Id is null))
                throw new ApiProblemException(400, "issuance-refused", "The CA cannot make some of a recipe's certificates yet.",
                    "The CA is older than the portal. Nothing was issued.");
            var unknown = wanted.Where(id => recipe.Entries.All(e => e.Id != id)).ToList();
            if (unknown.Count > 0)
                throw Invalid($"entryIds names {string.Join(", ", unknown.Select(id => $"'{id}'"))}, which recipe '{recipe.Name}' does not have. " +
                    "GET /api/v1/recipes gives the id of each certificate the recipe makes.");
        }
        if (!trustDomain.ApiSoftwareP12)
            throw new ApiProblemException(403, "server-made-key-not-allowed", "This trust domain does not make keys for API clients.",
                "A recipe makes every key, so it cannot be run here.");

        await ApiClientOrganizationRule.DemandAsync(db, client, trustDomain, ct);

        // The names of a certificate that is wrong on purpose are these with something added, so they stay inside the rule.
        var nameRule = ApiNameRule.Of(client.UriPrefixes);
        if (nameRule.FirstRefused(sans.Select(s => (s.Type, s.Value))) is { } refused)
            throw new ApiProblemException(403, ApiNameRule.ProblemCode, "The client may not ask for that name.", nameRule.Refusal(refused));

        var run = new ApiRecipeRun
        {
            ApiClientId = client.Id,
            TrustDomainId = trustDomain.Id,
            RecipeId = recipe.Id,
            TrustDomainName = trustDomain.Name,
            RecipeName = recipe.Name,
            Requester = ApiIssuanceService.Clean(order.Requester),
            Status = ApiRecipeRunStatus.Pending,
            Asked = order.EntryIds?.Count ?? recipe.Entries.Count,
            RecipeVersion = recipe.Version > 0 ? recipe.Version : null,
            IdempotencyKey = idempotencyKey,
            RequestHash = requestHash,
            CreatedAt = now,
        };
        db.ApiRecipeRuns.Add(run);
        try
        {
            await ApiLimitCheck.SaveWithinLimitsAsync(db, limits.Value, client, now, ct);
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
                TrustDomainId = run.TrustDomainId,
                RecipeId = run.RecipeId,
                ClientId = client.ClientId,
                ClientRef = clientRef,
                RequesterRef = run.Requester,
                AuthorizedExchangePurposes = await ApiClientService.AuthorizedExchangePurposesAsync(db, client.OrganizationId, CancellationToken.None),
                OrganizationId = await db.OrganizationPublicIdAsync(client.OrganizationId, CancellationToken.None),
                Origin = await db.OrderOriginAsync(client.OwnerUserId, client.OrganizationId, client.Name, CancellationToken.None),
                P12Password = order.P12Password,
                Subject = order.Subject,
                RequestedSans = sans,
                EntryIds = order.EntryIds,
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
            if (result.NamesRefused)
                throw new ApiProblemException(400, "issuance-refused", "The CA did not issue the certificates.", reason);
            throw result.Refused
                ? new ApiProblemException(403, "recipe-refused", "The CA does not let this recipe be run here.", reason)
                : new ApiProblemException(400, "recipe-failed", "The CA did not run the recipe. Nothing was issued.", reason);
        }

        var requestedSubject = ApiIssuanceService.SubjectJson(order.Subject);
        var certificates = new List<RecipeManifestCertificate>(result.Entries.Count);
        var p12s = new List<(string FileName, byte[] Bytes)>(result.Entries.Count);
        foreach (var entry in result.Entries)
        {
            var described = Described(entry, recipe, offered);
            var record = new ApiCertificate
            {
                ApiClientId = client.Id,
                OrganizationId = client.OrganizationId,
                TrustDomainId = run.TrustDomainId,
                TrustDomainName = run.TrustDomainName,
                Requester = run.Requester,
                ServerMadeKey = true,
                RequestedSubject = requestedSubject,
                RecipeRun = run,
                CreatedAt = now,
            };
            Record(record, entry, described, run.RecipeName, result.RecipeVersion);
            db.ApiCertificates.Add(record);

            var manifestCertificate = ManifestCertificate(entry, described);
            certificates.Add(manifestCertificate);
            if (manifestCertificate.FileName is { } fileName)
                p12s.Add((fileName, Convert.FromBase64String(entry.Certificate.Pkcs12Base64!)));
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
            $"API client {clientRef} ran recipe '{run.RecipeName}' in '{run.TrustDomainName}' (run {run.Id})" +
            (order.EntryIds is null ? ". " : $", for {order.EntryIds.Count} of its {recipe.Entries.Count} certificate(s). ") +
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
            TrustDomainId = run.TrustDomainId,
            TrustDomain = run.TrustDomainName,
            RecipeId = run.RecipeId,
            Recipe = run.RecipeName,
            RecipeVersion = result.RecipeVersion,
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

    /// <summary>True when the CA made the entry's certificate and handed over its P12.</summary>
    internal static bool Made(RecipeRunEntryResult entry) =>
        entry.Certificate is { Success: true, SerialNumber: not null, CertificatePem: not null, Pkcs12Base64: not null };

    /// <summary>What the recipe says of the entry the CA answered for; made up from the answer when the catalog no longer has it.</summary>
    internal static RecipeCertificateView Described(RecipeRunEntryResult entry, CatalogRecipe recipe, CatalogResponse offered) =>
        View(recipe.Entries.FirstOrDefault(e => entry.EntryId is null ? e.Label == entry.Label : e.Id == entry.EntryId) ?? new CatalogRecipeEntry
        {
            Id = entry.EntryId, Label = entry.Label, Description = entry.Description, ProfileId = entry.ProfileId, ProfileName = entry.ProfileName,
            KeyAlgorithm = entry.Certificate.KeyAlgorithm ?? "", Fault = entry.Fault,
        }, offered);

    /// <summary>Writes what came of one entry into the portal's record of its certificate.</summary>
    internal static void Record(
        ApiCertificate record, RecipeRunEntryResult entry, RecipeCertificateView described, string recipeName, int? recipeVersion)
    {
        var issued = entry.Certificate;
        var made = Made(entry);
        var revoked = made && entry.RevokedAt is not null;

        record.ProfileId = entry.ProfileId ?? described.ProfileId;
        record.ProfileName = entry.ProfileName;
        record.KeyAlgorithm = issued.KeyAlgorithm ?? described.KeyAlgorithm;
        record.SubjectAltNames = JsonSerializer.Serialize(entry.SubjectAltNames.Select(s => new { type = s.Type, value = s.Value }), Json);
        record.Status = !made ? ApiCertificateStatus.Failed : revoked ? ApiCertificateStatus.Revoked : ApiCertificateStatus.Issued;
        record.Error = made ? null : issued.Error ?? "The CA did not issue the certificate.";
        record.SerialNumber = made ? issued.SerialNumber!.ToUpperInvariant() : null;
        record.Thumbprint = made ? issued.Thumbprint : null;
        record.Subject = made ? issued.Subject : null;
        record.NotBefore = made ? issued.NotBefore : null;
        record.NotAfter = made ? issued.NotAfter : null;
        record.CertificatePem = made ? issued.CertificatePem : null;
        record.ChainPem = made ? issued.ChainPem : null;
        record.RevokedAt = revoked ? entry.RevokedAt : null;
        record.RevokedBy = revoked ? $"recipe '{recipeName}'" : null;
        record.RevocationReason = revoked ? entry.RevocationReason : null;
        record.RecipeEntryId = entry.EntryId;
        record.RecipeLabel = entry.Label;
        record.RecipeFault = entry.Fault;
        record.RecipeVersion = recipeVersion;
        record.RecipeFingerprint = entry.Fingerprint;
    }

    /// <summary>One certificate as a manifest gives it: what the recipe says of it, and what was made.</summary>
    internal static RecipeManifestCertificate ManifestCertificate(RecipeRunEntryResult entry, RecipeCertificateView described)
    {
        var issued = entry.Certificate;
        var made = Made(entry);
        var revoked = made && entry.RevokedAt is not null;
        return new RecipeManifestCertificate
        {
            Id = entry.EntryId ?? described.Id,
            Label = entry.Label,
            Description = entry.Description,
            ProfileId = entry.ProfileId ?? described.ProfileId,
            Profile = entry.ProfileName,
            CertificateType = described.CertificateType,
            KeyAlgorithm = issued.KeyAlgorithm ?? described.KeyAlgorithm,
            ValidityDays = described.ValidityDays,
            SanTypes = described.SanTypes,
            ExpectedToWork = entry.Fault is null,
            Fault = entry.Fault is null ? null : new RecipeFaultView(entry.Fault, described.Fault?.Description ?? entry.Fault),
            Revocable = entry.Fault != RecipeFaultCodes.Untrusted,
            NamePatterns = entry.Fault is null ? null : RecipeEntryNames.FaultedPatterns(entry.Label),
            Fingerprint = entry.Fingerprint,
            FileName = made ? FileName(entry.Label) : null,
            Status = !made ? "failed" : revoked ? "revoked" : "issued",
            Error = made ? null : issued.Error ?? "The CA did not issue the certificate.",
            Warning = entry.Warning,
            SubjectAltNames = [.. entry.SubjectAltNames.Select(s => new CertificateOrderSan(s.Type, s.Value))],
            SerialNumber = made ? issued.SerialNumber!.ToUpperInvariant() : null,
            Thumbprint = made ? issued.Thumbprint : null,
            Subject = made ? issued.Subject : null,
            NotBefore = made ? Utc(issued.NotBefore) : null,
            NotAfter = made ? Utc(issued.NotAfter) : null,
            RevokedAt = revoked ? Utc(entry.RevokedAt) : null,
            RevocationReason = revoked ? ApiIssuanceService.ReasonName(entry.RevocationReason) : null,
            Certificate = made ? issued.CertificatePem : null,
            Chain = made ? issued.ChainPem : null,
        };
    }

    /// <summary>What a client is told about one certificate of a recipe.</summary>
    private static RecipeCertificateView View(CatalogRecipeEntry entry, CatalogResponse offered) => Listed(entry, offered);

    /// <summary>The same with the name of its P12, as the list of recipes gives it.</summary>
    private static ApiRecipeCertificate Listed(CatalogRecipeEntry entry, CatalogResponse offered)
    {
        // Null for an entry the catalog no longer has: it is made up from the CA's answer, which gives no profile id.
        var profile = offered.ProfileById(entry.ProfileId);
        return new ApiRecipeCertificate
        {
            FileName = FileName(entry.Label),
            Id = entry.Id,
            Label = entry.Label,
            Description = entry.Description,
            ProfileId = profile?.Id,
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
            Fingerprint = entry.Fingerprint,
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
        if (string.IsNullOrWhiteSpace(order.TrustDomainId)) throw Invalid("trustDomainId is required: the trust domain's id, as GET /api/v1/recipes gives it.");
        if (string.IsNullOrWhiteSpace(order.RecipeId)) throw Invalid("recipeId is required: the recipe's id, as GET /api/v1/recipes gives it.");
        if (order.SubjectAltNames is not { Count: >= MinSans }) throw Invalid("subjectAltNames needs at least one entry.");
        if (order.SubjectAltNames.Count > MaxSans) throw Invalid($"subjectAltNames can hold at most {MaxSans} entries.");
        if (order.SubjectAltNames.Any(s => s is null || string.IsNullOrWhiteSpace(s.Type) || string.IsNullOrWhiteSpace(s.Value) || s.Value.Length > 2000))
            throw Invalid("Each of subjectAltNames needs a type (uri, dns, email, ip or npi) and a value.");
        if (order.Requester is { Length: > 256 }) throw Invalid("requester can be at most 256 characters.");
        if (order.EntryIds is { } entryIds
            && (entryIds.Count == 0 || entryIds.Any(string.IsNullOrWhiteSpace) || entryIds.Distinct(StringComparer.Ordinal).Count() != entryIds.Count))
            throw Invalid("entryIds, when sent, names at least one of the recipe's certificates by id, each once. Leave it out to make them all.");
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
            order.TrustDomainId, order.RecipeId, order.SubjectAltNames, order.Requester, order.Subject,
        }, Json);
        // Added only when sent: a run of the whole recipe is the same request as before there were entry ids, so a
        // repeat of one made just before the upgrade is still known for what it is.
        if (order.EntryIds is not null)
            canonical += JsonSerializer.Serialize(order.EntryIds, Json);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static ApiProblemException Invalid(string detail) => ApiIssuanceService.Invalid(detail);

    private static DateTime? Utc(DateTime? value) => value is { } v ? DateTime.SpecifyKind(v, DateTimeKind.Utc) : null;

    private static PortalAuditTrail Audit(AsyncServiceScope scope) => scope.ServiceProvider.GetRequiredService<PortalAuditTrail>();

    private static Task<string?> OwnerAsync(PortalDbContext db, string ownerUserId) =>
        db.Users.AsNoTracking().Where(u => u.Id == ownerUserId).Select(u => u.UserName).FirstOrDefaultAsync();
}
