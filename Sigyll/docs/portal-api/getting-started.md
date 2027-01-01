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
3. Choose the **organization the app acts for**, from the organizations your account is a member of. This is
   permanent: it is not changed after the app is registered, and an app registered for no organization never gains
   one. A trust domain that follows TEFCA issues only to an app that acts for an organization the portal's staff
   have authorized for it. If your organization is not in the list, ask the portal's staff to add your account to
   it before you register.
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
      "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
      "trustDomain": "Example Test Community",
      "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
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
      "policyOids": [],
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
  "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
  "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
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
  "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
  "trustDomain": "Example Test Community",
  "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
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

[`samples/Sigyll.Portal.ApiSample`](../../../samples/Sigyll.Portal.ApiSample) is the whole of an app's side in
three short files, using nothing outside .NET:

| File | What is in it |
|---|---|
| `Jws.cs` | Signing a JWT with an elliptic curve key, a public key as a JWK, and its thumbprint: the pieces an assertion and a DPoP proof are made of |
| `PortalApiClient.cs` | Discovery, the token request, a proof on every call, a call for every route, and a refusal as an exception that carries its `code` |
| `Program.cs` | A command line over it: list what the app may ask for, order a certificate for a key made on the spot, list, revoke |

```bash
# What the app may ask for, and its limits
dotnet run --project samples/Sigyll.Portal.ApiSample -- https://portal.example.org <client-id> app-key.pem

# A certificate for a key made here; writes <serial>.key.pem and <serial>.pem
dotnet run --project samples/Sigyll.Portal.ApiSample -- https://portal.example.org <client-id> app-key.pem \
    order td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f https://app.example.org/client
```

It is not a library to depend on: copy what is useful. The portal's own tests run this client against a portal on
every build (token, order, list, read, renew, revoke, a recipe run, refusals), so it works with the version it
sits beside.

For any other language, start from [openapi.json](openapi.json) and the
[signing steps](authentication.md#signing-step-by-step-in-any-language).

## Next

- [Certificates](certificates.md): every field of an order, listing, revoking and renewing
- [Recipes](recipes.md): a whole set of test certificates in one call
- [Errors](errors.md): what each refusal means and what to do about it
