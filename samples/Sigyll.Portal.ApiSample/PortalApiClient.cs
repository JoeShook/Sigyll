#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sigyll.Portal.ApiSample;

/// <summary>A refusal from the portal: an RFC 9457 problem. Branch on <see cref="Code"/>.</summary>
public sealed class PortalApiException(int status, string? code, string? title, string? detail, TimeSpan? retryAfter)
    : Exception($"{status} {code}: {title} {detail}".TrimEnd())
{
    public int Status { get; } = status;

    /// <summary>For example <c>not-granted</c> or <c>rate-limited</c>. Null when the refusal was not a problem document.</summary>
    public string? Code { get; } = code;

    public string? Title { get; } = title;
    public string? Detail { get; } = detail;

    /// <summary>How long to wait before trying again, when the portal said.</summary>
    public TimeSpan? RetryAfter { get; } = retryAfter;
}

/// <summary>The zip a run of a recipe answers with.</summary>
public sealed record RecipeRun(byte[] Zip, string RunId, bool Complete);

/// <summary>
/// A client of the portal's certificate API. It holds two keys: the app's registered key, which proves who the app
/// is when it asks for a token, and a DPoP key, made here, that every call is signed with so that a stolen token is
/// of no use to anyone else.
/// </summary>
/// <param name="http">Sends the requests. Its base address is not used.</param>
/// <param name="portal">The portal's address, for example <c>https://portal.example.org</c>.</param>
/// <param name="clientId">The app's client ID, from its page in the portal.</param>
/// <param name="appKey">The private key whose public half is registered for the app.</param>
/// <param name="keyId">The key ID the portal shows under the key. Left out: the key's JWK thumbprint, which is what the portal gives a key registered as a certificate or a bare JWK.</param>
public sealed class PortalApiClient(HttpClient http, Uri portal, string clientId, ECDsa appKey, string? keyId = null) : IDisposable
{
    private readonly ECDsa _dpopKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _keyId = keyId ?? Jws.Thumbprint(appKey);
    private readonly SemaphoreSlim _gate = new(1, 1);

    private string? _issuer;
    private Uri? _tokenEndpoint;
    private string? _token;
    private DateTimeOffset _tokenGoodUntil;

    /// <summary>What the app may ask for, and its limits (<c>GET /api/v1/profiles</c>).</summary>
    public Task<JsonElement> ProfilesAsync(CancellationToken ct = default) => JsonAsync(HttpMethod.Get, "api/v1/profiles", null, null, ct);

    /// <summary>
    /// Asks for a certificate (<c>POST /api/v1/certificates</c>). Send an <paramref name="idempotencyKey"/> with
    /// every order, and the same one when trying again after a timeout: the certificate is then not issued twice.
    /// </summary>
    public Task<JsonElement> OrderAsync(object order, string? idempotencyKey = null, CancellationToken ct = default) =>
        JsonAsync(HttpMethod.Post, "api/v1/certificates", order, idempotencyKey, ct);

    /// <summary>One page of the app's certificates, newest first. Pass the answer's <c>nextCursor</c> as <paramref name="before"/> for the next.</summary>
    public Task<JsonElement> CertificatesAsync(string? status = null, int? limit = null, string? before = null, CancellationToken ct = default)
    {
        var query = new List<string>();
        if (status is not null) query.Add("status=" + Uri.EscapeDataString(status));
        if (limit is not null) query.Add("limit=" + limit);
        if (before is not null) query.Add("before=" + Uri.EscapeDataString(before));
        return JsonAsync(HttpMethod.Get, "api/v1/certificates" + (query.Count > 0 ? "?" + string.Join('&', query) : ""), null, null, ct);
    }

    /// <summary>One certificate with its PEM and chain.</summary>
    public Task<JsonElement> CertificateAsync(string serialNumber, CancellationToken ct = default) =>
        JsonAsync(HttpMethod.Get, $"api/v1/certificates/{Uri.EscapeDataString(serialNumber)}", null, null, ct);

    /// <summary>Renews a certificate: a new one with the same names and a new key. <paramref name="renewal"/> carries the new CSR, or the password for the new P12.</summary>
    public Task<JsonElement> RenewAsync(string serialNumber, object renewal, string? idempotencyKey = null, CancellationToken ct = default) =>
        JsonAsync(HttpMethod.Post, $"api/v1/certificates/{Uri.EscapeDataString(serialNumber)}/renew", renewal, idempotencyKey, ct);

    /// <summary>Revokes a certificate. <paramref name="reason"/> is for example <c>keyCompromise</c> or <c>superseded</c>.</summary>
    public Task<JsonElement> RevokeAsync(string serialNumber, string? reason = null, CancellationToken ct = default) =>
        JsonAsync(HttpMethod.Post, $"api/v1/certificates/{Uri.EscapeDataString(serialNumber)}/revoke",
            reason is null ? null : new { reason }, null, ct);

    /// <summary>The recipes the app may run (<c>GET /api/v1/recipes</c>).</summary>
    public Task<JsonElement> RecipesAsync(CancellationToken ct = default) => JsonAsync(HttpMethod.Get, "api/v1/recipes", null, null, ct);

    /// <summary>Runs a recipe. The zip holds a P12 for each certificate and a <c>manifest.json</c>; it is not kept by the portal.</summary>
    public async Task<RecipeRun> RunRecipeAsync(object run, string? idempotencyKey = null, CancellationToken ct = default)
    {
        using var reply = await SendAsync(HttpMethod.Post, "api/v1/recipes/run", run, idempotencyKey, ct);
        return new RecipeRun(
            await reply.Content.ReadAsByteArrayAsync(ct),
            reply.Headers.GetValues("Recipe-Run-Id").First(),
            reply.Headers.GetValues("Recipe-Complete").First() == "true");
    }

    private async Task<JsonElement> JsonAsync(HttpMethod method, string path, object? body, string? idempotencyKey, CancellationToken ct)
    {
        using var reply = await SendAsync(method, path, body, idempotencyKey, ct);
        return await reply.Content.ReadFromJsonAsync<JsonElement>(ct);
    }

    /// <summary>One call: the token, a new proof, and a refusal turned into a <see cref="PortalApiException"/>.</summary>
    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body, string? idempotencyKey, CancellationToken ct)
    {
        var url = new Uri(portal, path);
        for (var attempt = 0; ; attempt++)
        {
            var token = await TokenAsync(ct);
            using var request = new HttpRequestMessage(method, url);
            // The token goes in as "DPoP", not "Bearer", and a proof made for this request goes beside it.
            request.Headers.Authorization = new AuthenticationHeaderValue("DPoP", token);
            request.Headers.Add("DPoP", Proof(method, url, token));
            if (idempotencyKey is not null)
                request.Headers.Add("Idempotency-Key", idempotencyKey);
            if (body is not null)
                request.Content = JsonContent.Create(body, options: JsonSerializerOptions.Web);

            var reply = await http.SendAsync(request, ct);
            if (reply.IsSuccessStatusCode)
                return reply;

            using (reply)
            {
                // A token can run out between asking and calling: get a new one, once.
                if ((int)reply.StatusCode == 401 && attempt == 0)
                {
                    _token = null;
                    continue;
                }
                throw await RefusalAsync(reply, ct);
            }
        }
    }

    /// <summary>
    /// The access token, asked for when there is none or the one held is about to run out. There is no refresh
    /// token: the app proves itself again each time.
    /// </summary>
    private async Task<string> TokenAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (_token is not null && DateTimeOffset.UtcNow < _tokenGoodUntil)
                return _token;

            if (_tokenEndpoint is null)
            {
                // The portal says where its token endpoint is and what to name as the audience.
                var metadata = await http.GetFromJsonAsync<JsonElement>(new Uri(portal, ".well-known/oauth-authorization-server"), ct);
                _issuer = metadata.GetProperty("issuer").GetString()!;
                _tokenEndpoint = new Uri(metadata.GetProperty("token_endpoint").GetString()!);
            }

            var now = DateTimeOffset.UtcNow;
            var assertion = Jws.Sign(appKey,
                new Dictionary<string, object> { ["typ"] = "client-authentication+jwt", ["kid"] = _keyId },
                new Dictionary<string, object>
                {
                    ["iss"] = clientId,
                    ["sub"] = clientId,
                    ["aud"] = _issuer!,                           // the portal, not the token endpoint
                    ["iat"] = now.ToUnixTimeSeconds(),
                    ["exp"] = now.AddMinutes(2).ToUnixTimeSeconds(),  // five minutes at most
                    ["jti"] = Guid.NewGuid().ToString("N"),        // never the same twice
                });

            using var request = new HttpRequestMessage(HttpMethod.Post, _tokenEndpoint)
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["scope"] = "certificates.issue",
                    ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ["client_assertion"] = assertion,
                }),
            };
            // This proof has no token to name yet. The token that comes back works only with this key.
            request.Headers.Add("DPoP", Proof(HttpMethod.Post, _tokenEndpoint, accessToken: null));

            using var reply = await http.SendAsync(request, ct);
            if (!reply.IsSuccessStatusCode)
                throw await RefusalAsync(reply, ct);
            var answer = await reply.Content.ReadFromJsonAsync<JsonElement>(ct);
            _token = answer.GetProperty("access_token").GetString()!;
            _tokenGoodUntil = now.AddSeconds(answer.GetProperty("expires_in").GetInt32() - 30);
            return _token;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>A DPoP proof (RFC 9449) for one request: which method, which address, when, and for which token.</summary>
    private string Proof(HttpMethod method, Uri url, string? accessToken)
    {
        var claims = new Dictionary<string, object>
        {
            ["htm"] = method.Method,
            ["htu"] = url.GetLeftPart(UriPartial.Path),            // without the query string
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),   // the portal allows a minute
            ["jti"] = Guid.NewGuid().ToString("N"),                // a new one for every request
        };
        if (accessToken is not null)
            claims["ath"] = Jws.Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
        return Jws.Sign(_dpopKey, new Dictionary<string, object> { ["typ"] = "dpop+jwt", ["jwk"] = Jws.PublicJwk(_dpopKey) }, claims);
    }

    private static async Task<PortalApiException> RefusalAsync(HttpResponseMessage reply, CancellationToken ct)
    {
        string? code = null, title = null, detail = null;
        var text = await reply.Content.ReadAsStringAsync(ct);
        try
        {
            var problem = JsonDocument.Parse(text).RootElement;
            // The API's refusals carry code, title and detail; the token endpoint's carry error and error_description.
            code = Text(problem, "code") ?? Text(problem, "error");
            title = Text(problem, "title");
            detail = Text(problem, "detail") ?? Text(problem, "error_description");
        }
        catch (JsonException)
        {
            detail = text.Length > 200 ? text[..200] : text;
        }
        return new PortalApiException((int)reply.StatusCode, code, title, detail, reply.Headers.RetryAfter?.Delta);
    }

    private static string? Text(JsonElement json, string name) =>
        json.ValueKind == JsonValueKind.Object && json.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public void Dispose()
    {
        _dpopKey.Dispose();
        _gate.Dispose();
    }
}
