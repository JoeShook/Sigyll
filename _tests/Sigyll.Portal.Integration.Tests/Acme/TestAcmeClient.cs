#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sigyll.Portal.Integration.Tests.Acme;

/// <summary>What the ACME server answered.</summary>
public sealed record AcmeReply(HttpStatusCode Status, HttpResponseHeaders Headers, string? ContentType, string Body)
{
    public JsonNode? Json => string.IsNullOrEmpty(Body) || Body[0] != '{' ? null : JsonNode.Parse(Body);

    /// <summary>The error name after <c>urn:ietf:params:acme:error:</c> when the answer is a problem document.</summary>
    public string? Problem => ContentType == "application/problem+json"
        ? Json?["type"]?.GetValue<string>().Replace("urn:ietf:params:acme:error:", "")
        : null;

    public string? Location => Headers.Location?.ToString();
    public string? Nonce => Headers.TryGetValues("Replay-Nonce", out var values) ? values.Single() : null;
    public string Text(string member) => Json![member]!.GetValue<string>();
}

/// <summary>How to bend one request away from what a correct client sends.</summary>
public sealed class Bend
{
    /// <summary>Send this nonce instead of a fresh one.</summary>
    public string? Nonce { get; init; }

    /// <summary>Put this in the protected header's url instead of the URL posted to.</summary>
    public string? Url { get; init; }

    /// <summary>Put this in the protected header's alg.</summary>
    public string? Alg { get; init; }

    /// <summary>Identify the key with jwk when kid is expected, or the other way round.</summary>
    public bool SwapKeyReference { get; init; }

    /// <summary>Flip a bit of the signature.</summary>
    public bool BreakSignature { get; init; }

    public string ContentType { get; init; } = "application/jose+json";
}

/// <summary>
/// A small ACME client (RFC 8555) for the tests: ES256 or RS256 account keys, external account binding, orders,
/// http-01 key authorizations, finalize and certificate download, and ways to send requests a server must refuse.
/// </summary>
public sealed class TestAcmeClient(HttpClient http, AsymmetricAlgorithm key) : IDisposable
{
    public AsymmetricAlgorithm Key { get; } = key;
    public JsonNode Directory { get; private set; } = null!;

    /// <summary>The account URL, once the account exists: the kid of every later request.</summary>
    public string? AccountUrl { get; set; }

    public static async Task<TestAcmeClient> ConnectAsync(HttpClient http, AsymmetricAlgorithm? key = null)
    {
        var client = new TestAcmeClient(http, key ?? ECDsa.Create(ECCurve.NamedCurves.nistP256));
        var response = await http.GetAsync("/acme/directory");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        client.Directory = JsonNode.Parse(await response.Content.ReadAsStringAsync())!;
        return client;
    }

    public string Url(string directoryMember) => Directory[directoryMember]!.GetValue<string>();

    public async Task<string> NewNonceAsync()
    {
        using var response = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, Url("newNonce")));
        return response.Headers.GetValues("Replay-Nonce").Single();
    }

    /// <summary>The account key as a JWK with its members in RFC 7638 order.</summary>
    public string JwkJson => Key switch
    {
        ECDsa ec => ec.ExportParameters(false) is var p
            ? $$"""{"crv":"{{(p.Q.X!.Length == 48 ? "P-384" : "P-256")}}","kty":"EC","x":"{{B64(p.Q.X!)}}","y":"{{B64(p.Q.Y!)}}"}"""
            : "",
        RSA rsa => rsa.ExportParameters(false) is var p
            ? $$"""{"e":"{{B64(p.Exponent!)}}","kty":"RSA","n":"{{B64(p.Modulus!)}}"}"""
            : "",
        _ => throw new NotSupportedException(),
    };

    public string Thumbprint => B64(SHA256.HashData(Encoding.UTF8.GetBytes(JwkJson)));

    /// <summary>The key authorization for a challenge token (RFC 8555 section 8.1).</summary>
    public string KeyAuthorization(string token) => $"{token}.{Thumbprint}";

    /// <summary>Signs and posts. A null <paramref name="payload"/> is POST-as-GET.</summary>
    public async Task<AcmeReply> PostAsync(string url, object? payload, Bend? bend = null)
    {
        bend ??= new Bend();
        var useJwk = (AccountUrl is null) != bend.SwapKeyReference;
        var alg = bend.Alg ?? (Key is RSA ? "RS256" : Key.KeySize == 384 ? "ES384" : "ES256");
        var header = new JsonObject
        {
            ["alg"] = alg,
            ["nonce"] = bend.Nonce ?? await NewNonceAsync(),
            ["url"] = bend.Url ?? url,
        };
        if (useJwk)
            header["jwk"] = JsonNode.Parse(JwkJson);
        else
            header["kid"] = AccountUrl ?? "https://localhost/acme/acct/" + Guid.NewGuid().ToString("N");

        var protectedB64 = B64(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var payloadB64 = payload is null ? "" : B64(Encoding.UTF8.GetBytes(payload as string ?? JsonSerializer.Serialize(payload)));
        var signature = Sign(Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}"));
        if (bend.BreakSignature)
            signature[^1] ^= 1;

        var body = new JsonObject { ["protected"] = protectedB64, ["payload"] = payloadB64, ["signature"] = B64(signature) };
        using var content = new StringContent(body.ToJsonString(), Encoding.UTF8);
        content.Headers.ContentType = new MediaTypeHeaderValue(bend.ContentType);
        using var response = await http.PostAsync(url, content);
        return new AcmeReply(response.StatusCode, response.Headers, response.Content.Headers.ContentType?.MediaType,
            await response.Content.ReadAsStringAsync());
    }

    private byte[] Sign(byte[] input) => Key switch
    {
        ECDsa ec => ec.SignData(input, ec.KeySize == 384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        RSA rsa => rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        _ => throw new NotSupportedException(),
    };

    /// <summary>An externalAccountBinding object (RFC 8555 section 7.3.4) made with a credential's MAC key.</summary>
    public JsonObject ExternalAccountBinding(string keyId, string macKeyBase64Url, string? url = null)
    {
        var protectedB64 = B64(Encoding.UTF8.GetBytes(new JsonObject
        {
            ["alg"] = "HS256",
            ["kid"] = keyId,
            ["url"] = url ?? Url("newAccount"),
        }.ToJsonString()));
        var payloadB64 = B64(Encoding.UTF8.GetBytes(JwkJson));
        var mac = HMACSHA256.HashData(Base64Url.DecodeFromChars(macKeyBase64Url), Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}"));
        return new JsonObject { ["protected"] = protectedB64, ["payload"] = payloadB64, ["signature"] = B64(mac) };
    }

    /// <summary>newAccount; remembers the account URL when the server gives one.</summary>
    public async Task<AcmeReply> NewAccountAsync(JsonObject? externalAccountBinding = null, bool onlyReturnExisting = false)
    {
        var payload = new JsonObject { ["termsOfServiceAgreed"] = true, ["contact"] = new JsonArray("mailto:ops@example.test") };
        if (onlyReturnExisting)
            payload = new JsonObject { ["onlyReturnExisting"] = true };
        if (externalAccountBinding is not null)
            payload["externalAccountBinding"] = externalAccountBinding;

        var kid = AccountUrl;
        AccountUrl = null;   // newAccount is signed with jwk
        var reply = await PostAsync(Url("newAccount"), payload.ToJsonString());
        AccountUrl = reply.Status is HttpStatusCode.Created or HttpStatusCode.OK ? reply.Location : kid;
        return reply;
    }

    public Task<AcmeReply> NewOrderAsync(params string[] dnsNames) => PostAsync(Url("newOrder"), new JsonObject
    {
        ["identifiers"] = new JsonArray(dnsNames.Select(n => (JsonNode)new JsonObject { ["type"] = "dns", ["value"] = n }).ToArray()),
    }.ToJsonString());

    public Task<AcmeReply> FinalizeAsync(string finalizeUrl, byte[] csrDer) =>
        PostAsync(finalizeUrl, new JsonObject { ["csr"] = B64(csrDer) }.ToJsonString());

    /// <summary>A DER CSR for <paramref name="dnsNames"/> with a new P-256 key, or <paramref name="key"/>.</summary>
    public static byte[] Csr(string[] dnsNames, string? subject = null, ECDsa? key = null, Action<SubjectAlternativeNameBuilder>? moreNames = null)
    {
        using var generated = key is null ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        var name = subject is null ? new X500DistinguishedName([0x30, 0x00]) : new X500DistinguishedName(subject);
        var request = new CertificateRequest(name, key ?? generated!, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var dns in dnsNames)
            san.AddDnsName(dns);
        moreNames?.Invoke(san);
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSigningRequest();
    }

    public static string B64(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);

    public void Dispose()
    {
        Key.Dispose();
        http.Dispose();
    }
}
