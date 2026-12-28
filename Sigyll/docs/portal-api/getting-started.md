# Getting started

From nothing to a first certificate. You need an account on the portal and OpenSSL 3.

All examples use `https://portal.example.org` for the portal. Use your portal's address.

## 1. Make a key for the app

The app proves who it is with a private key. Make one, with a self-signed certificate that carries the public half
and says when the key expires:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -keyout app-key.pem -out app-cert.pem -days 365 -subj "/CN=my-app"
```

- `app-key.pem` is the private key. It stays with the app. Never upload it.
- `app-cert.pem` is what you register. Only its public key and its end date are used.
- **Every key expires, and at most one year after you register it.** `-days 365` is the longest that is accepted.
  A longer one is refused, not shortened.

RSA keys of 2048 to 8192 bits and EC keys on P-256 or P-384 are accepted. A JWK or JWK Set with an `exp` member
works in place of the certificate.

## 2. Register the app

1. Sign in to the portal and open **API Access**.
2. Choose **Register an app**, name it, and paste the contents of `app-cert.pem`.
3. The portal shows the app's **client ID** (`api-…`) and, under the key, its **key ID**. You need both.

The app is now *Pending*. Ask the portal's staff to approve it and to grant it what it needs: a trust domain with
a certificate profile, or a trust domain with a recipe. The app's page shows its status and its grants.

## 3. Get a token

The app asks `POST /connect/token` for an access token. Two signed JWTs go with the request:

- a **client assertion**, signed with `app-key.pem`, that says which app is asking
- a **DPoP proof**, signed with a key of the app's choosing, that the token is then bound to

[Authentication](authentication.md) gives both in full. The answer:

```json
{
  "access_token": "CfDJ8…",
  "token_type": "DPoP",
  "expires_in": 600
}
```

A token lasts 10 minutes. There is no refresh token; sign a new assertion for a new token.

## 4. See what the app may ask for

```http
GET /api/v1/profiles HTTP/1.1
Host: portal.example.org
Authorization: DPoP CfDJ8…
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…
```

```json
{
  "profiles": [
    {
      "trustDomain": "Example Test Community",
      "profile": "UDAP Client",
      "description": "Client certificates for UDAP",
      "certificateType": "EndEntityClient",
      "sanTypes": ["uri"],
      "maxValidityDays": 365,
      "serverMadeKey": true,
      "p12IncludesRoot": true,
      "keyAlgorithms": ["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384"],
      "allowedKeys": ["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384"],
      "defaultKey": "RSA-2048",
      "formerNames": [],
      "uriPrefixes": []
    }
  ],
  "limits": { "certificatesPerHour": 20, "certificatesPerDay": 100, "requestsPerMinute": 120 }
}
```

An empty `profiles` list means staff have not granted the app anything yet, or the CA no longer offers what was
granted.

## 5. Ask for a certificate

With a CSR, so the private key never leaves the app:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -keyout cert-key.pem -out request.csr -subj "/CN=https://app.example.org/client"
```

```http
POST /api/v1/certificates HTTP/1.1
Host: portal.example.org
Authorization: DPoP CfDJ8…
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…
Content-Type: application/json
Idempotency-Key: 3f1c9a52-7c0e-4a55-9d0a-1e0f6d6a2b11

{
  "trustDomain": "Example Test Community",
  "profile": "UDAP Client",
  "subjectAltNames": [ { "type": "uri", "value": "https://app.example.org/client" } ],
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\nMIIB…\n-----END CERTIFICATE REQUEST-----\n"
}
```

```http
HTTP/1.1 201 Created
Location: /api/v1/certificates/4A1F0C9B2D77E310
Content-Type: application/json
```

```json
{
  "id": "1042",
  "serialNumber": "4A1F0C9B2D77E310",
  "thumbprint": "9B1D…",
  "trustDomain": "Example Test Community",
  "profile": "UDAP Client",
  "subject": "CN=https://app.example.org/client",
  "subjectAltNames": [ { "type": "uri", "value": "https://app.example.org/client" } ],
  "keyAlgorithm": "ECDSA-P256",
  "serverMadeKey": false,
  "notBefore": "2027-01-15T18:30:00Z",
  "notAfter": "2028-01-15T18:30:00Z",
  "status": "issued",
  "requester": null,
  "createdAt": "2027-01-15T18:30:02Z",
  "revokedAt": null,
  "revocationReason": null,
  "revocable": true,
  "replaces": null,
  "recipe": null,
  "certificate": "-----BEGIN CERTIFICATE-----\nMIIC…\n-----END CERTIFICATE-----\n",
  "chain": "-----BEGIN CERTIFICATE-----\nMIID…\n-----END CERTIFICATE-----\n",
  "pkcs12": null,
  "pkcs12IncludesRoot": null,
  "recipeEntry": null,
  "warning": null
}
```

The values above are made up; the shape is exact. To have the CA make the key instead, send `keyAlgorithm` and
`p12Password` in place of `csr`: see [Certificates](certificates.md#ask-for-a-certificate).

## A client in C#

This is the whole of an app's side: one assertion, one DPoP key, a proof on every request. It uses
`Microsoft.IdentityModel.JsonWebTokens`.

```csharp
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

const string portal = "https://portal.example.org";
const string clientId = "api-…";          // from the app's page
const string keyId = "…";                 // the key ID shown under the key

// The registered key proves who the app is. The DPoP key is any key the app holds; keep it for the token's life.
using var appKey = ECDsa.Create();
appKey.ImportFromPem(File.ReadAllText("app-key.pem"));
using var dpopKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var jwt = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };

string Assertion()
{
    var now = DateTime.UtcNow;
    return jwt.CreateToken(new SecurityTokenDescriptor
    {
        Issuer = clientId,
        Audience = portal + "/",                       // the portal's address, not the token endpoint's
        Claims = new Dictionary<string, object> { ["sub"] = clientId, ["jti"] = Guid.NewGuid().ToString("N") },
        IssuedAt = now,
        Expires = now.AddMinutes(2),                   // at most 5 minutes
        TokenType = "client-authentication+jwt",
        SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(appKey) { KeyId = keyId }, SecurityAlgorithms.EcdsaSha256),
    });
}

string Proof(string method, string url, string? accessToken)
{
    var p = dpopKey.ExportParameters(false);
    var claims = new Dictionary<string, object>
    {
        ["htm"] = method,
        ["htu"] = url,                                 // no query string, no fragment
        ["jti"] = Guid.NewGuid().ToString("N"),        // a new one for every request
    };
    if (accessToken is not null)
        claims["ath"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
    return jwt.CreateToken(new SecurityTokenDescriptor
    {
        Claims = claims,
        IssuedAt = DateTime.UtcNow,
        TokenType = "dpop+jwt",
        AdditionalHeaderClaims = new Dictionary<string, object>
        {
            ["jwk"] = new Dictionary<string, object>
            {
                ["kty"] = "EC", ["crv"] = "P-256",
                ["x"] = Base64UrlEncoder.Encode(p.Q.X), ["y"] = Base64UrlEncoder.Encode(p.Q.Y),
            },
        },
        SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(dpopKey), SecurityAlgorithms.EcdsaSha256),
    });
}

using var http = new HttpClient();

// 1. The token.
using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, portal + "/connect/token")
{
    Content = new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "client_credentials",
        ["scope"] = "certificates.issue",
        ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ["client_assertion"] = Assertion(),
    }),
};
tokenRequest.Headers.Add("DPoP", Proof("POST", portal + "/connect/token", null));
using var tokenReply = await http.SendAsync(tokenRequest);
tokenReply.EnsureSuccessStatusCode();
var token = (await tokenReply.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;

// 2. A call.
using var call = new HttpRequestMessage(HttpMethod.Get, portal + "/api/v1/profiles");
call.Headers.Authorization = new AuthenticationHeaderValue("DPoP", token);
call.Headers.Add("DPoP", Proof("GET", portal + "/api/v1/profiles", token));
using var reply = await http.SendAsync(call);
Console.WriteLine(await reply.Content.ReadAsStringAsync());
```

## Next

- [Certificates](certificates.md): every field of an order, listing, revoking and renewing
- [Recipes](recipes.md): a whole set of test certificates in one call
- [Errors](errors.md): what each refusal means and what to do about it
