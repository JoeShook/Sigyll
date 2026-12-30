#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.ComponentModel;
using System.Globalization;
using System.Net.Mime;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using Sigyll.Portal.Data.Entities;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>What an API client may send with a revocation.</summary>
/// <param name="Reason">
/// Why: <c>unspecified</c> (the same as leaving it out), <c>keyCompromise</c>, <c>affiliationChanged</c>,
/// <c>superseded</c>, <c>cessationOfOperation</c> or <c>privilegeWithdrawn</c>.
/// </param>
public sealed record CertificateRevocation(string? Reason = null);

/// <summary>
/// The certificate API for approved API clients (<c>/api/v1</c>): what the client may ask for, asking for a
/// certificate, its own certificates, and revoking one. A refusal is an RFC 9457 problem
/// (<c>application/problem+json</c>) whose <c>code</c> says which.
/// </summary>
public static class ApiCertificateEndpoints
{
    public const string ProblemTypePrefix = "urn:sigyll:problem:";
    public const string IdempotencyKeyHeader = "Idempotency-Key";
    public const string ReplayedHeader = "Idempotency-Replayed";

    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 200;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static void MapApiCertificates(this RouteGroupBuilder api)
    {
        api.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            var counter = http.RequestServices.GetRequiredService<ApiRequestCounter>();
            if (counter.Count(ClientId(http)) is { } wait)
                return Problem(new ApiProblemException(429, "rate-limited", "The client is calling too often.",
                    "Wait before calling again.", retryAfter: wait), http);
            try
            {
                return await next(context);
            }
            catch (ApiProblemException problem)
            {
                return Problem(problem, http);
            }
            catch (BadHttpRequestException)
            {
                return Problem(new ApiProblemException(400, "invalid-request", "The request is not valid.",
                    "The body could not be read as JSON."), http);
            }
        });

        // What every call may be refused with: no good token or proof, a client that is not approved, too many calls.
        api.Refuses(401, 403, 429);

        api.MapApiRecipes();

        api.MapGet("/profiles", async (HttpContext http, ApiIssuanceService issuance, CancellationToken ct) =>
            TypedResults.Ok(new ApiProfilesAnswer(
                await issuance.ProfilesAsync(ClientId(http), ct), (await issuance.LimitsAsync(ClientId(http), ct))?.ToJson())))
            .WithName("listProfiles").WithTags(CertificatesTag)
            .WithSummary("What the app may ask for")
            .WithDescription(
                "Every trust domain and certificate profile the app has been granted, with what an order from each " +
                "may say, and the limits that hold for the app now. Ask before offering a choice to a person: staff " +
                "change grants, and the CA changes profiles.")
            .Refuses(502);

        api.MapPost("/certificates", async (HttpContext http, ApiIssuanceService issuance, CancellationToken ct) =>
        {
            var order = await ReadAsync<CertificateOrder>(http, required: true, ct);
            string? key = null;
            if (http.Request.Headers.TryGetValue(IdempotencyKeyHeader, out var sent))
                key = sent.Count == 1 ? sent[0] ?? "" : "";

            var result = await issuance.OrderAsync(ClientId(http), order!, key, ct);
            // The answer may carry a private key; nothing between the portal and the client should keep it.
            http.Response.Headers.CacheControl = "no-store";
            var body = Full(result.Certificate, result.Pkcs12Base64, result.Pkcs12Base64 is null ? null : result.P12IncludesRoot);
            if (result.Replayed)
            {
                http.Response.Headers[ReplayedHeader] = "true";
                return Results.Ok(body);
            }
            return Results.Created($"/api/v1/certificates/{result.Certificate.SerialNumber}", body);
        })
            .WithName("orderCertificate").WithTags(CertificatesTag)
            .WithSummary("Ask for a certificate")
            .WithDescription(
                "Issues one certificate from a granted trust domain and profile. Send a CSR to keep the key, or a " +
                "`p12Password` to have the CA make the key and answer with a P12, where the trust domain allows " +
                "it. The P12 is in this answer only: the portal does not keep it.")
            .Accepts<CertificateOrder>(MediaTypeNames.Application.Json)
            .Produces<ApiCertificateDetail>(StatusCodes.Status201Created)
            .Produces<ApiCertificateDetail>()
            .Refuses(400, 409, 422, 502);

        api.MapGet("/certificates", async (
            HttpContext http, ApiIssuanceService issuance,
            [Description("Only certificates in this state: `issued` or `revoked`.")] string? status,
            [Description("How many to answer with, from 1 to 200. Left out: 50.")] string? limit,
            [Description("The `nextCursor` of the page before, for the page after it.")] string? before,
            CancellationToken ct) =>
        {
            ApiCertificateStatus? wanted = null;
            if (!string.IsNullOrEmpty(status))
            {
                wanted = status.ToLowerInvariant() switch
                {
                    "issued" => ApiCertificateStatus.Issued,
                    "revoked" => ApiCertificateStatus.Revoked,
                    _ => throw Invalid("status must be issued or revoked."),
                };
            }
            var size = DefaultPageSize;
            if (!string.IsNullOrEmpty(limit)
                && (!int.TryParse(limit, NumberStyles.None, CultureInfo.InvariantCulture, out size) || size < 1 || size > MaxPageSize))
                throw Invalid($"limit must be a number from 1 to {MaxPageSize}.");
            long? cursor = null;
            if (!string.IsNullOrEmpty(before))
                cursor = long.TryParse(before, NumberStyles.None, CultureInfo.InvariantCulture, out var id)
                    ? id
                    : throw Invalid("before must be the nextCursor of an earlier answer.");

            var page = await issuance.ListAsync(ClientId(http), wanted, cursor, size + 1, ct);
            var more = page.Count > size;
            if (more) page.RemoveAt(size);
            return TypedResults.Ok(new ApiCertificatePage
            {
                Certificates = [.. page.Select(Summary)],
                NextCursor = more ? page[^1].Id.ToString(CultureInfo.InvariantCulture) : null,
            });
        })
            .WithName("listCertificates").WithTags(CertificatesTag)
            .WithSummary("The app's certificates")
            .WithDescription("The certificates the app has been issued, newest first, a page at a time. An app sees only its own.")
            .Refuses(400);

        api.MapGet("/certificates/{serial}", async (
            HttpContext http, [Description(SerialDescription)] string serial, ApiIssuanceService issuance, CancellationToken ct) =>
            await issuance.FindAsync(ClientId(http), serial, ct) is { } found
                ? Results.Ok(Full(found, null, null))
                : throw NotFound())
            .WithName("getCertificate").WithTags(CertificatesTag)
            .WithSummary("One certificate")
            .WithDescription("One of the app's certificates with its PEM and issuing chain. Never its key or P12: those are not kept.")
            .Produces<ApiCertificateDetail>()
            .Refuses(404);

        api.MapPost("/certificates/{serial}/revoke", async (
            HttpContext http, [Description(SerialDescription)] string serial, ApiIssuanceService issuance, CancellationToken ct) =>
        {
            var revocation = await ReadAsync<CertificateRevocation>(http, required: false, ct);
            return Results.Ok(Full(await issuance.RevokeAsync(ClientId(http), serial, revocation?.Reason, ct), null, null));
        })
            .WithName("revokeCertificate").WithTags(CertificatesTag)
            .WithSummary("Revoke a certificate")
            .WithDescription(
                "Revokes one of the app's certificates; it is on the CA's next CRL. The body is optional. Revoking " +
                "one that is already revoked answers with it as it is.")
            .Accepts<CertificateRevocation>(isOptional: true, MediaTypeNames.Application.Json)
            .Produces<ApiCertificateDetail>()
            .Refuses(400, 404, 409, 502);

        api.MapPost("/certificates/{serial}/renew", async (
            HttpContext http, [Description(SerialDescription)] string serial, ApiRenewalService renewals, CancellationToken ct) =>
        {
            var renewal = await ReadAsync<CertificateRenewal>(http, required: true, ct);
            string? key = null;
            if (http.Request.Headers.TryGetValue(IdempotencyKeyHeader, out var sent))
                key = sent.Count == 1 ? sent[0] ?? "" : "";

            var result = await renewals.RenewAsync(ClientId(http), serial, renewal!, key, ct);
            // The answer may carry a private key; nothing between the portal and the client should keep it.
            http.Response.Headers.CacheControl = "no-store";
            var body = Full(result.Certificate, result.Pkcs12Base64, result.Pkcs12Base64 is null ? null : result.P12IncludesRoot,
                result.RecipeEntry, result.Warning);
            if (result.Replayed)
            {
                http.Response.Headers[ReplayedHeader] = "true";
                return Results.Ok(body);
            }
            return Results.Created($"/api/v1/certificates/{result.Certificate.SerialNumber}", body);
        })
            .WithName("renewCertificate").WithTags(CertificatesTag)
            .WithSummary("Renew a certificate")
            .WithDescription(
                "Issues a new certificate with the names of the one at this address, always with a new key, at any " +
                "time in the old one's life. The old one stays valid unless `revokeReplaced` is true. A certificate " +
                "a recipe made is remade from its entry in the recipe as it is now, and stays part of its run. A " +
                "renewal counts as one request against the app's limits.")
            .Accepts<CertificateRenewal>(MediaTypeNames.Application.Json)
            .Produces<ApiCertificateDetail>(StatusCodes.Status201Created)
            .Produces<ApiCertificateDetail>()
            .Refuses(400, 404, 409, 422, 502);
    }

    private const string CertificatesTag = "Certificates";
    private const string SerialDescription = "The certificate's serial number, hex, as `serialNumber` gives it.";

    internal static string ClientId(HttpContext http) =>
        http.User.GetClaim(Claims.Subject) ?? throw new ApiProblemException(403, "client-not-approved", "The client is not approved.");

    internal static async Task<T?> ReadAsync<T>(HttpContext http, bool required, CancellationToken ct) where T : class
    {
        if (!required && http.Request.ContentLength is null or 0 && !http.Request.HasJsonContentType())
            return null;
        if (!http.Request.HasJsonContentType())
            throw Invalid("Send the body as application/json.");
        try
        {
            return await JsonSerializer.DeserializeAsync<T>(http.Request.Body, Json, ct)
                ?? throw Invalid("The body is empty.");
        }
        catch (JsonException)
        {
            throw Invalid("The body could not be read as JSON.");
        }
    }

    private static ApiProblemException Invalid(string detail) => new(400, "invalid-request", "The request is not valid.", detail);

    private static ApiProblemException NotFound() =>
        new(404, "not-found", "The client has no certificate with this serial number.");

    private static IResult Problem(ApiProblemException problem, HttpContext http)
    {
        var extensions = new Dictionary<string, object?> { ["code"] = problem.Code };
        if (problem.SerialNumber is not null)
            extensions["serialNumber"] = problem.SerialNumber;
        if (problem.SerialNumbers is not null)
            extensions["serialNumbers"] = problem.SerialNumbers;
        if (problem.RetryAfter is { } wait)
        {
            var seconds = Math.Max(1, (long)Math.Ceiling(wait.TotalSeconds));
            http.Response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);
            extensions["retryAfterSeconds"] = seconds;
        }
        return Results.Problem(new ProblemDetails
        {
            Type = ProblemTypePrefix + problem.Code,
            Title = problem.Title,
            Detail = problem.Detail,
            Status = problem.Status,
            Extensions = extensions,
        });
    }

    private static string StatusName(ApiCertificateStatus status) => status switch
    {
        ApiCertificateStatus.Issued => "issued",
        ApiCertificateStatus.Revoked => "revoked",
        ApiCertificateStatus.Failed => "failed",
        _ => "pending",
    };

    private static IReadOnlyList<CertificateOrderSan> Sans(ApiCertificate certificate) =>
        string.IsNullOrEmpty(certificate.SubjectAltNames)
            ? []
            : JsonSerializer.Deserialize<List<CertificateOrderSan>>(certificate.SubjectAltNames, Json) ?? [];

    private static ApiCertificateSummary Summary(ApiCertificate c) => Full(c, null, null);

    /// <summary>
    /// Which run of a recipe the certificate belongs to, and as what; null for one asked for on its own. The
    /// version and fingerprint are those it was made from: GET /api/v1/recipes gives them as they are now.
    /// </summary>
    private static ApiCertificateRecipe? Recipe(ApiCertificate c) => c.RecipeRunId is { } run
        ? new ApiCertificateRecipe
        {
            RunId = run.ToString(CultureInfo.InvariantCulture), EntryId = c.RecipeEntryId, Label = c.RecipeLabel, Fault = c.RecipeFault,
            Version = c.RecipeVersion, Fingerprint = c.RecipeFingerprint,
        }
        : null;

    /// <summary>
    /// A certificate in full. <paramref name="recipeEntry"/> and <paramref name="warning"/> come with the answer
    /// to a renewal: the certificate as a run's manifest gives it, and what went wrong after it was issued.
    /// </summary>
    private static ApiCertificateDetail Full(
        ApiCertificate c, string? pkcs12, bool? pkcs12IncludesRoot, RecipeManifestCertificate? recipeEntry = null,
        string? warning = null) => new()
    {
        Id = c.Id.ToString(CultureInfo.InvariantCulture),
        SerialNumber = c.SerialNumber,
        Thumbprint = c.Thumbprint,
        TrustDomainId = c.TrustDomainId,
        TrustDomain = c.TrustDomainName,
        ProfileId = c.ProfileId,
        Profile = c.ProfileName,
        Subject = c.Subject,
        SubjectAltNames = Sans(c),
        KeyAlgorithm = c.KeyAlgorithm,
        ServerMadeKey = c.ServerMadeKey,
        NotBefore = Utc(c.NotBefore),
        NotAfter = Utc(c.NotAfter),
        Status = StatusName(c.Status),
        Requester = c.Requester,
        CreatedAt = Utc(c.CreatedAt),
        RevokedAt = Utc(c.RevokedAt),
        RevocationReason = c.Status == ApiCertificateStatus.Revoked ? ApiIssuanceService.ReasonName(c.RevocationReason) : null,
        Revocable = ApiIssuanceService.Revocable(c),
        Replaces = c.ReplacesSerialNumber,
        Recipe = Recipe(c),
        Certificate = c.CertificatePem,
        Chain = c.ChainPem,
        Pkcs12 = pkcs12,
        Pkcs12IncludesRoot = pkcs12IncludesRoot,
        RecipeEntry = recipeEntry,
        Warning = warning,
    };

    private static DateTime? Utc(DateTime? value) => value is { } v ? DateTime.SpecifyKind(v, DateTimeKind.Utc) : null;
}
