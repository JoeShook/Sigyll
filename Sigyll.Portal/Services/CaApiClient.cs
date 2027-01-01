#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Sigyll.Contracts;
using Sigyll.Portal.Services.CaCall;

namespace Sigyll.Portal.Services;

/// <summary>What came back from a call made only to see whether the CA takes this portal's signature.</summary>
/// <param name="Status">The CA's answer; null when it could not be reached.</param>
/// <param name="AcceptedBy">How the CA says it let the call in (<see cref="RaCallToken.AcceptedByHeader"/>).</param>
/// <param name="Unreachable">Why the CA could not be reached, when it could not.</param>
public sealed record CaCallProbe(HttpStatusCode? Status, string? AcceptedBy, string? Unreachable);

/// <summary>
/// Typed HttpClient for the CA core's internal RA API. This is the only channel the portal uses to reach the CA:
/// it reads the issuance catalog and submits issuance and revocation requests. The portal holds no CA keys; the
/// CA signs. Every call carries a token the portal signed for that one request (<see cref="CaCallSigner"/>).
/// Base address and mutual TLS are configured in DI from <see cref="PortalOptions"/>.
/// </summary>
public class CaApiClient(HttpClient http, IOptions<PortalOptions> options, CaCallSigner? signer = null)
{
    private const string CatalogPath = "/api/ra/catalog";

    private readonly PortalOptions _options = options.Value;

    /// <summary>Fetches the sanitized catalog of trust domains and profiles from the CA.</summary>
    public async Task<CatalogResponse?> GetCatalogAsync(CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Get, CatalogPath, null, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<CatalogResponse>(ct);
    }

    /// <summary>Submits a CSR-based issuance request to the CA and returns the result.</summary>
    public async Task<IssuanceApiResult> IssueAsync(IssuanceApiRequest request, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/api/ra/issue", request, ct);
        var result = await resp.Content.ReadFromJsonAsync<IssuanceApiResult>(ct);
        return result ?? IssuanceApiResult.Failure($"CA returned {(int)resp.StatusCode} with no body.");
    }

    /// <summary>Asks the CA to revoke certificates whose exchange purpose authorization was withdrawn.</summary>
    public async Task<RevocationApiResult> RevokeByExchangePurposeAsync(RevocationApiRequest request, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/api/ra/revoke-by-exchange-purpose", request, ct);
        if (resp.Content.Headers.ContentLength == 0)
            return RevocationApiResult.Failure($"CA returned {(int)resp.StatusCode} with no body.");
        var result = await resp.Content.ReadFromJsonAsync<RevocationApiResult>(ct);
        return result ?? RevocationApiResult.Failure($"CA returned {(int)resp.StatusCode} with no body.");
    }

    /// <summary>
    /// Asks the CA for a certificate for an API client: from its CSR, or with a key the CA makes and returns as a
    /// P12. Throws <see cref="HttpRequestException"/> when the CA can't be reached or answers with nothing usable.
    /// </summary>
    public async Task<ClientIssuanceApiResult> IssueForClientAsync(ClientIssuanceApiRequest request, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/api/ra/issue-for-client", request, ct);
        return await ReadAsync<ClientIssuanceApiResult>(resp, ct);
    }

    /// <summary>
    /// Asks the CA to run a recipe for an API client: every certificate it lists, each with a key the CA makes,
    /// returned as P12s. Throws <see cref="HttpRequestException"/> when the CA can't be reached or answers with
    /// nothing usable.
    /// </summary>
    public async Task<RecipeRunApiResult> RunRecipeForClientAsync(RecipeRunApiRequest request, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/api/ra/run-recipe-for-client", request, ct);
        return await ReadAsync<RecipeRunApiResult>(resp, ct);
    }

    /// <summary>
    /// Tells the CA what the portal's organizations, apps and people are called now. Returns how many names were
    /// new to the CA or had changed. Throws <see cref="HttpRequestException"/> when the CA does not take them.
    /// </summary>
    public async Task<int> SendPartyNamesAsync(RaPartiesApiRequest request, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/api/ra/parties", request, ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<RaPartiesApiResult>(ct))?.Changed ?? 0;
    }

    /// <summary>Asks the CA to revoke one end-entity certificate an API client was issued.</summary>
    public async Task<ClientRevocationApiResult> RevokeForClientAsync(ClientRevocationApiRequest request, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/api/ra/revoke-for-client", request, ct);
        return await ReadAsync<ClientRevocationApiResult>(resp, ct);
    }

    /// <summary>
    /// Reads the catalog with a token from <paramref name="sign"/> and nothing else to get in by, so the answer
    /// says whether the CA takes that signature. <paramref name="sign"/> is given the method, the path and the
    /// (empty) body.
    /// </summary>
    public async Task<CaCallProbe> ProbeAsync(Func<string, string, ReadOnlyMemory<byte>, string> sign, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, CatalogPath);
        req.Headers.Add(RaCallToken.Header, sign(HttpMethod.Get.Method, CatalogPath, ReadOnlyMemory<byte>.Empty));
        try
        {
            using var resp = await http.SendAsync(req, ct);
            return new CaCallProbe(resp.StatusCode,
                resp.Headers.TryGetValues(RaCallToken.AcceptedByHeader, out var by) ? by.FirstOrDefault() : null, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return new CaCallProbe(null, null, ex is TaskCanceledException ? "it did not answer in time" : ex.Message);
        }
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage resp, CancellationToken ct) where T : class
    {
        try
        {
            if (resp.Content.Headers.ContentType?.MediaType == "application/json"
                && await resp.Content.ReadFromJsonAsync<T>(ct) is { } result)
                return result;
        }
        catch (JsonException)
        {
        }
        throw new HttpRequestException($"The CA answered {(int)resp.StatusCode} with nothing usable.", null, resp.StatusCode);
    }

    /// <summary>
    /// Sends one call. The body is turned into bytes here, once, so the token is signed over exactly what goes
    /// out.
    /// </summary>
    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        var bytes = body is null ? [] : JsonSerializer.SerializeToUtf8Bytes(body, body.GetType(), JsonSerializerOptions.Web);
        using var req = new HttpRequestMessage(method, path);
        if (body is not null)
            req.Content = new ByteArrayContent(bytes) { Headers = { ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" } } };

        if (signer is not null && await signer.TokenAsync(method.Method, path, bytes, ct) is { } token)
            req.Headers.Add(RaCallToken.Header, token);
        // The shared key of earlier releases, sent beside the token while it is still configured, so a CA that
        // does not have this portal's key yet still takes the call. Mutual TLS is on the HttpClient handler.
        if (!_options.UseMtls && !_options.CaCall.SignedOnly && !string.IsNullOrEmpty(_options.RaApiKey))
            req.Headers.Add("X-RA-ApiKey", _options.RaApiKey);
        return await http.SendAsync(req, ct);
    }
}
