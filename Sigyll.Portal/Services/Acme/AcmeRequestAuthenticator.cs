#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sigyll.Portal.Data;
using Sigyll.Portal.Data.Entities;

namespace Sigyll.Portal.Services.Acme;

/// <summary>The URLs of the ACME server's resources under one public origin.</summary>
public sealed class AcmeUrls(string origin)
{
    public const string PathPrefix = "/acme";

    private readonly string _base = origin.TrimEnd('/') + PathPrefix;

    public string Directory => $"{_base}/directory";
    public string NewNonce => $"{_base}/new-nonce";
    public string NewAccount => $"{_base}/new-account";
    public string NewOrder => $"{_base}/new-order";
    public string AccountPrefix => $"{_base}/acct/";
    public string Account(Guid id) => $"{AccountPrefix}{id:N}";
    public string AccountOrders(Guid id) => $"{AccountPrefix}{id:N}/orders";
    public string Order(Guid id) => $"{_base}/order/{id:N}";
    public string Finalize(Guid id) => $"{_base}/order/{id:N}/finalize";
    public string Authorization(Guid id) => $"{_base}/authz/{id:N}";
    public string Challenge(Guid id) => $"{_base}/chall/{id:N}";
    public string Certificate(Guid id) => $"{_base}/cert/{id:N}";
}

/// <summary>Which key reference a request must carry in its protected header (RFC 8555 section 6.2).</summary>
public enum AcmeKeyReference
{
    /// <summary>The full key (<c>jwk</c>): newAccount only.</summary>
    Jwk,

    /// <summary>The account URL (<c>kid</c>): every other request.</summary>
    Kid,
}

/// <summary>A request whose signature, URL and nonce have been checked.</summary>
/// <param name="Key">The key that signed it.</param>
/// <param name="Account">The account it came from; null on newAccount.</param>
/// <param name="Payload">The JSON object sent; null for POST-as-GET.</param>
public sealed record AcmeRequest(AcmeJwk Key, AcmeAccount? Account, JsonElement? Payload)
{
    public bool IsPostAsGet => Payload is null;

    /// <summary>The account, for requests that are signed by one.</summary>
    public AcmeAccount RequireAccount() =>
        Account ?? throw AcmeProblem.Malformed("This request must be signed by an existing account.");
}

/// <summary>
/// Verifies an ACME request (RFC 8555 sections 6.2 to 6.5): a flattened JWS signed with ES256, ES384 or RS256,
/// naming the URL it was sent to, carrying a nonce this server issued and has not seen used, and identifying its
/// key by <c>jwk</c> (newAccount) or by account URL (everything else).
/// </summary>
public class AcmeRequestAuthenticator(PortalDbContext db, AcmeNonceService nonces)
{
    public static readonly string[] SignatureAlgorithms = ["ES256", "ES384", "RS256"];

    public async Task<AcmeRequest> AuthenticateAsync(
        ReadOnlyMemory<byte> body, string requestUrl, AcmeUrls urls, AcmeKeyReference keyReference,
        CancellationToken ct = default)
    {
        var jws = AcmeJws.Parse(body.Span);

        var alg = jws.HeaderText("alg");
        if (alg is null || !SignatureAlgorithms.Contains(alg))
            throw BadAlgorithm($"The signature algorithm \"{alg}\" is not accepted.");

        if (!string.Equals(jws.HeaderText("url"), requestUrl, StringComparison.Ordinal))
            throw AcmeProblem.Unauthorized($"The JWS url does not match the URL the request was sent to ({requestUrl}).");

        var hasJwk = jws.Header.TryGetProperty("jwk", out var jwkElement);
        var kid = jws.HeaderText("kid");
        if (hasJwk == jws.Header.TryGetProperty("kid", out _))
            throw AcmeProblem.Malformed("The JWS must carry exactly one of jwk and kid.");
        if (keyReference == AcmeKeyReference.Jwk && !hasJwk)
            throw AcmeProblem.Malformed("This request must carry the account key as jwk, not kid.");
        if (keyReference == AcmeKeyReference.Kid && hasJwk)
            throw AcmeProblem.Malformed("This request must identify the account by kid, not jwk.");

        // The nonce is spent whether or not the rest of the request holds up.
        if (!await nonces.ConsumeAsync(jws.HeaderText("nonce"), ct))
            throw AcmeProblem.BadNonce("The nonce is missing, unknown, expired or already used.");

        AcmeJwk key;
        AcmeAccount? account = null;
        if (hasJwk)
        {
            key = AcmeJwk.Parse(jwkElement);
        }
        else
        {
            if (kid is null || !kid.StartsWith(urls.AccountPrefix, StringComparison.Ordinal)
                || !Guid.TryParseExact(kid[urls.AccountPrefix.Length..], "N", out var accountId))
                throw AcmeProblem.Malformed("The JWS kid is not an account URL of this server.");
            account = await db.AcmeAccounts.FirstOrDefaultAsync(a => a.Id == accountId, ct)
                ?? throw new AcmeProblemException("accountDoesNotExist", "No account exists at the JWS kid.");
            key = AcmeJwk.FromCanonicalJson(account.KeyJson);
        }

        if (!key.Supports(alg))
            throw BadAlgorithm($"The signature algorithm {alg} does not fit the account key.");
        if (!key.Verify(alg, jws.SigningInput, jws.Signature))
            throw AcmeProblem.Malformed("The JWS signature does not verify.");

        if (account is not null && account.Status != AcmeAccountStatus.Valid)
            throw AcmeProblem.Unauthorized($"The account is {account.Status.ToString().ToLowerInvariant()}.");

        if (jws.Payload.Length == 0)
            return new AcmeRequest(key, account, null);

        JsonElement payload;
        try
        {
            payload = JsonSerializer.Deserialize<JsonElement>(jws.Payload);
        }
        catch (JsonException)
        {
            throw AcmeProblem.Malformed("The JWS payload is not JSON.");
        }
        if (payload.ValueKind != JsonValueKind.Object)
            throw AcmeProblem.Malformed("The JWS payload is not a JSON object.");
        return new AcmeRequest(key, account, payload);
    }

    private static AcmeProblemException BadAlgorithm(string detail)
    {
        var problem = new AcmeProblemException("badSignatureAlgorithm", detail);
        problem.Extensions["algorithms"] = new JsonArray(SignatureAlgorithms.Select(a => (JsonNode)a).ToArray());
        return problem;
    }
}
