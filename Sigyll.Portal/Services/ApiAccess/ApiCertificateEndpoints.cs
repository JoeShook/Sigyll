#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using Sigyll.Portal.Data.Entities;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sigyll.Portal.Services.ApiAccess;

/// <summary>What an API client may send with a revocation.</summary>
public sealed record CertificateRevocation(string? Reason);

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

        api.MapApiRecipes();

        api.MapGet("/profiles", async (HttpContext http, ApiIssuanceService issuance, CancellationToken ct) =>
            Results.Ok(new
            {
                profiles = await issuance.ProfilesAsync(ClientId(http), ct),
                limits = (await issuance.LimitsAsync(ClientId(http), ct))?.ToJson(),
            }));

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
        });

        api.MapGet("/certificates", async (
            HttpContext http, ApiIssuanceService issuance, string? status, string? limit, string? before, CancellationToken ct) =>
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
            return Results.Ok(new
            {
                certificates = page.Select(Summary),
                nextCursor = more ? page[^1].Id.ToString(CultureInfo.InvariantCulture) : null,
            });
        });

        api.MapGet("/certificates/{serial}", async (HttpContext http, string serial, ApiIssuanceService issuance, CancellationToken ct) =>
            await issuance.FindAsync(ClientId(http), serial, ct) is { } found
                ? Results.Ok(Full(found, null, null))
                : throw NotFound());

        api.MapPost("/certificates/{serial}/revoke", async (
            HttpContext http, string serial, ApiIssuanceService issuance, CancellationToken ct) =>
        {
            var revocation = await ReadAsync<CertificateRevocation>(http, required: false, ct);
            return Results.Ok(Full(await issuance.RevokeAsync(ClientId(http), serial, revocation?.Reason, ct), null, null));
        });

        api.MapPost("/certificates/{serial}/renew", async (
            HttpContext http, string serial, ApiRenewalService renewals, CancellationToken ct) =>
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
        });
    }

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

    private static JsonElement Sans(ApiCertificate certificate) =>
        JsonSerializer.Deserialize<JsonElement>(string.IsNullOrEmpty(certificate.SubjectAltNames) ? "[]" : certificate.SubjectAltNames);

    private static object Summary(ApiCertificate c) => new
    {
        id = c.Id.ToString(CultureInfo.InvariantCulture),
        serialNumber = c.SerialNumber,
        thumbprint = c.Thumbprint,
        trustDomain = c.TrustDomainName,
        profile = c.ProfileName,
        subject = c.Subject,
        subjectAltNames = Sans(c),
        keyAlgorithm = c.KeyAlgorithm,
        serverMadeKey = c.ServerMadeKey,
        notBefore = Utc(c.NotBefore),
        notAfter = Utc(c.NotAfter),
        status = StatusName(c.Status),
        requester = c.Requester,
        createdAt = Utc(c.CreatedAt),
        revokedAt = Utc(c.RevokedAt),
        revocationReason = c.Status == ApiCertificateStatus.Revoked ? ApiIssuanceService.ReasonName(c.RevocationReason) : null,
        revocable = ApiIssuanceService.Revocable(c),
        replaces = c.ReplacesSerialNumber,
        recipe = Recipe(c),
    };

    /// <summary>
    /// Which run of a recipe the certificate belongs to, and as what; null for one asked for on its own. The
    /// version and fingerprint are those it was made from: GET /api/v1/recipes gives them as they are now.
    /// </summary>
    private static object? Recipe(ApiCertificate c) => c.RecipeRunId is { } run
        ? new
        {
            runId = run.ToString(CultureInfo.InvariantCulture), label = c.RecipeLabel, fault = c.RecipeFault,
            version = c.RecipeVersion, fingerprint = c.RecipeFingerprint,
        }
        : null;

    /// <summary>
    /// A certificate in full. <paramref name="recipeEntry"/> and <paramref name="warning"/> come with the answer
    /// to a renewal: the certificate as a run's manifest gives it, and what went wrong after it was issued.
    /// </summary>
    private static object Full(
        ApiCertificate c, string? pkcs12, bool? pkcs12IncludesRoot, RecipeManifestCertificate? recipeEntry = null,
        string? warning = null) => new
    {
        id = c.Id.ToString(CultureInfo.InvariantCulture),
        serialNumber = c.SerialNumber,
        thumbprint = c.Thumbprint,
        trustDomain = c.TrustDomainName,
        profile = c.ProfileName,
        subject = c.Subject,
        subjectAltNames = Sans(c),
        keyAlgorithm = c.KeyAlgorithm,
        serverMadeKey = c.ServerMadeKey,
        notBefore = Utc(c.NotBefore),
        notAfter = Utc(c.NotAfter),
        status = StatusName(c.Status),
        requester = c.Requester,
        createdAt = Utc(c.CreatedAt),
        revokedAt = Utc(c.RevokedAt),
        revocationReason = c.Status == ApiCertificateStatus.Revoked ? ApiIssuanceService.ReasonName(c.RevocationReason) : null,
        revocable = ApiIssuanceService.Revocable(c),
        replaces = c.ReplacesSerialNumber,
        recipe = Recipe(c),
        certificate = c.CertificatePem,
        chain = c.ChainPem,
        pkcs12,
        pkcs12IncludesRoot,
        recipeEntry,
        warning,
    };

    private static DateTime? Utc(DateTime? value) => value is { } v ? DateTime.SpecifyKind(v, DateTimeKind.Utc) : null;
}
