#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Json;
using Microsoft.Extensions.Options;
using Sigyll.Contracts;

namespace Sigyll.Portal.Services;

/// <summary>
/// Typed HttpClient for the CA core's internal RA API. This is the only channel the portal uses to
/// reach the CA — it reads the issuance catalog and submits CSR-based issuance requests. The portal
/// holds no CA keys; the CA signs. Base address and auth are configured in DI from <see cref="PortalOptions"/>.
/// </summary>
public class CaApiClient(HttpClient http, IOptions<PortalOptions> options)
{
    private readonly PortalOptions _options = options.Value;

    /// <summary>Fetches the sanitized catalog of trust domains and profiles from the CA.</summary>
    public async Task<CatalogResponse?> GetCatalogAsync(CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, "/api/ra/catalog");
        AddAuth(req);
        using var resp = await http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<CatalogResponse>(ct);
    }

    /// <summary>Submits a CSR-based issuance request to the CA and returns the result.</summary>
    public async Task<IssuanceApiResult> IssueAsync(IssuanceApiRequest request, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/ra/issue")
        {
            Content = JsonContent.Create(request),
        };
        AddAuth(req);
        using var resp = await http.SendAsync(req, ct);
        var result = await resp.Content.ReadFromJsonAsync<IssuanceApiResult>(ct);
        return result ?? IssuanceApiResult.Failure($"CA returned {(int)resp.StatusCode} with no body.");
    }

    /// <summary>Asks the CA to revoke certificates whose exchange purpose authorization was withdrawn.</summary>
    public async Task<RevocationApiResult> RevokeByExchangePurposeAsync(RevocationApiRequest request, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/ra/revoke-by-exchange-purpose")
        {
            Content = JsonContent.Create(request),
        };
        AddAuth(req);
        using var resp = await http.SendAsync(req, ct);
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
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/ra/issue-for-client")
        {
            Content = JsonContent.Create(request),
        };
        AddAuth(req);
        using var resp = await http.SendAsync(req, ct);
        return await ReadAsync<ClientIssuanceApiResult>(resp, ct);
    }

    /// <summary>
    /// Asks the CA to run a recipe for an API client: every certificate it lists, each with a key the CA makes,
    /// returned as P12s. Throws <see cref="HttpRequestException"/> when the CA can't be reached or answers with
    /// nothing usable.
    /// </summary>
    public async Task<RecipeRunApiResult> RunRecipeForClientAsync(RecipeRunApiRequest request, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/ra/run-recipe-for-client")
        {
            Content = JsonContent.Create(request),
        };
        AddAuth(req);
        using var resp = await http.SendAsync(req, ct);
        return await ReadAsync<RecipeRunApiResult>(resp, ct);
    }

    /// <summary>Asks the CA to revoke one end-entity certificate an API client was issued.</summary>
    public async Task<ClientRevocationApiResult> RevokeForClientAsync(ClientRevocationApiRequest request, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/ra/revoke-for-client")
        {
            Content = JsonContent.Create(request),
        };
        AddAuth(req);
        using var resp = await http.SendAsync(req, ct);
        return await ReadAsync<ClientRevocationApiResult>(resp, ct);
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage resp, CancellationToken ct) where T : class
    {
        try
        {
            if (resp.Content.Headers.ContentType?.MediaType == "application/json"
                && await resp.Content.ReadFromJsonAsync<T>(ct) is { } result)
                return result;
        }
        catch (System.Text.Json.JsonException)
        {
        }
        throw new HttpRequestException($"The CA answered {(int)resp.StatusCode} with nothing usable.", null, resp.StatusCode);
    }

    private void AddAuth(HttpRequestMessage req)
    {
        // mTLS (production) is configured on the HttpClient handler in DI. The dev fallback is the
        // shared API-key header.
        if (!_options.UseMtls && !string.IsNullOrEmpty(_options.RaApiKey))
            req.Headers.Add("X-RA-ApiKey", _options.RaApiKey);
    }
}
