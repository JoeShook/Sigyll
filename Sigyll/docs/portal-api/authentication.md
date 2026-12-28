# Authentication

An app authenticates with OAuth 2.0 **client credentials**, proving itself with a JWT it signs with its own key
(`private_key_jwt`, RFC 7523). There are no client secrets. The access token it gets is **bound to a key** with
DPoP (RFC 9449), so a copied token is no use without that key.

Two keys are involved. They may be the same key, but need not be:

| Key | Signs | Registered with the portal? |
|---|---|---|
| The app's **registered key** | the client assertion | Yes: its public half, on the app's page |
| The app's **DPoP key** | every DPoP proof | No. The app chooses it and holds it for the life of the token |

## Discovery

`GET /.well-known/oauth-authorization-server` returns the server's metadata (RFC 8414): the `issuer`, the
`token_endpoint`, `token_endpoint_auth_methods_supported` (only `private_key_jwt`) and
`dpop_signing_alg_values_supported`.

## The token request

`POST /connect/token`, `application/x-www-form-urlencoded`, with a `DPoP` header:

| Field | Value |
|---|---|
| `grant_type` | `client_credentials` |
| `scope` | `certificates.issue` |
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | the [client assertion](#the-client-assertion) |

```http
POST /connect/token HTTP/1.1
Host: portal.example.org
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7…

grant_type=client_credentials&scope=certificates.issue&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=eyJ0eXAiOiJjbGllbnQtYXV0aGVudGljYXRpb24rand0Iiwi…
```

```json
{ "access_token": "CfDJ8…", "token_type": "DPoP", "expires_in": 600 }
```

- The token lasts **10 minutes**. There is no refresh token: sign a new assertion for a new token.
- The token is opaque. Do not parse it.
- A request with a client secret, without an assertion, or with any other grant type is refused.

## The client assertion

A JWT signed with one of the app's registered keys.

**Header**

| | |
|---|---|
| `typ` | `client-authentication+jwt` |
| `alg` | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256` or `ES384`, to match the key |
| `kid` | the key ID shown under the key on the app's page |

**Claims**

| | |
|---|---|
| `iss`, `sub` | both the app's client ID (`api-…`) |
| `aud` | the portal's address as discovery gives it in `issuer`, for example `https://portal.example.org/`. Not the token endpoint's address |
| `exp` | at most 5 minutes ahead |
| `jti` | required. Each assertion works once |

```json
{ "typ": "client-authentication+jwt", "alg": "ES256", "kid": "2b7e151628aed2a6" }
{
  "iss": "api-3dI17pErHWLIX06oLLVuXQ",
  "sub": "api-3dI17pErHWLIX06oLLVuXQ",
  "aud": "https://portal.example.org/",
  "iat": 1800037800,
  "exp": 1800037920,
  "jti": "5f0c2a7e9d3b4c1e8a6f"
}
```

## DPoP proofs

A proof is a JWT the app signs with its DPoP key. One goes in the `DPoP` header of the token request and of
**every** API call, and each proof is used once.

**Header**

| | |
|---|---|
| `typ` | `dpop+jwt` |
| `alg` | `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384` or `RS512` |
| `jwk` | the DPoP key's public half: an EC key, or an RSA key of 2048 bits or more. Never a private key |

**Claims**

| | |
|---|---|
| `htm` | the request's method, for example `POST` |
| `htu` | the request's address without query string or fragment, for example `https://portal.example.org/api/v1/certificates` |
| `iat` | now. A proof older than 60 seconds is refused |
| `jti` | a value not used before |
| `ath` | on an API call only: the base64url SHA-256 of the access token |

The portal sends no `DPoP-Nonce`.

## Calling the API

Send the token and a new proof on every call:

```http
GET /api/v1/certificates?status=issued HTTP/1.1
Host: portal.example.org
Authorization: DPoP CfDJ8…
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…
```

Note the scheme is `DPoP`, not `Bearer`, and `htu` for this call is `https://portal.example.org/api/v1/certificates`.

The app's approval is checked on every call. A suspended app is refused at once, whatever token it holds.

## Signing, step by step, in any language

The [OpenAPI document](openapi.json) describes every request and answer, but not how to make the two signed JWTs.
These are the steps, the same in every language. `Jws.cs` in the
[sample client](../../../samples/Sigyll.Portal.ApiSample) does exactly this in about eighty lines.

**A signed JWT** is `base64url(header) + "." + base64url(claims) + "." + base64url(signature)`:

1. Write the header and the claims as JSON, UTF-8.
2. base64url each: ordinary base64, then `+` becomes `-`, `/` becomes `_`, and the `=` padding is removed.
3. Sign the ASCII bytes of `header.claims` (the two parts and the dot) with the private key: ES256 is ECDSA over
   P-256 with SHA-256.
4. base64url the signature and append it after a second dot.

**Once, at start:** make the DPoP key (P-256 is enough). Read `issuer` and `token_endpoint` from
`/.well-known/oauth-authorization-server`.

**For a token:**

1. Sign the client assertion with the app's **registered** key. Header: `typ` `client-authentication+jwt`, `alg`,
   `kid`. Claims: `iss` and `sub` the client ID, `aud` the `issuer` exactly as discovery gives it, `iat` now,
   `exp` a minute or two later, `jti` a new random value.
2. Sign a DPoP proof with the **DPoP** key. Header: `typ` `dpop+jwt`, `alg`, `jwk` (the DPoP public key). Claims:
   `htm` `POST`, `htu` the token endpoint, `iat` now, `jti` a new random value. No `ath`.
3. `POST` the form to the token endpoint with the proof in a `DPoP` header. Keep `access_token`, and ask again
   shortly before `expires_in` seconds have passed.

**For each call:**

1. Sign a new DPoP proof with the same DPoP key: `htm` the method, `htu` the address without its query string,
   `iat` now, a new `jti`, and `ath`: the base64url SHA-256 of the access token's ASCII bytes.
2. Send `Authorization: DPoP <access_token>` and `DPoP: <proof>`.

What goes wrong most often:

| Mistake | What the portal answers |
|---|---|
| The ECDSA signature is DER, as OpenSSL, Java and Go produce by default. JWS wants `r` and `s` as two fixed-length numbers end to end (64 bytes for ES256) | `invalid_client` for an assertion, `invalid_dpop_proof` for a proof |
| `aud` is the token endpoint, or lacks the trailing slash the `issuer` has | `invalid_client` |
| `htu` includes the query string, or names another host than the one the portal is reached at | `invalid_dpop_proof` |
| The same proof, or the same `jti`, is sent twice | `invalid_dpop_proof` |
| The token is sent as `Bearer` | `401`, `invalid_token` |
| `ath` is missing on an API call, or was made from something other than the token as received | `401`, `invalid_dpop_proof` |
| The machine's clock is more than a minute off | `invalid_dpop_proof` |
| `kid` is not the key ID the portal shows. For a key registered as a certificate or a JWK without a `kid`, it is the JWK thumbprint (RFC 7638) | `invalid_client` |

## When it is refused

**At the token endpoint** the answer is a standard OAuth error, `400` with JSON:

| `error` | Why |
|---|---|
| `invalid_client` | The assertion was not accepted: unknown client, the app is pending or suspended, wrong `aud`, a reused `jti`, a bad signature, or the key expired. `error_description` says which; for an expired key it names the key and the date |
| `invalid_dpop_proof` | The proof is missing or was not accepted |
| `unsupported_grant_type`, `invalid_scope`, `invalid_request` | The request is not what this page describes |

**On an API call** the answer is `401` with a `WWW-Authenticate: DPoP` header and a problem body:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: DPoP error="invalid_token", error_description="…", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512"
Content-Type: application/problem+json
```

| Problem `code` | Why | What to do |
|---|---|---|
| `invalid-token` | No token, an expired token, or one that is not this portal's | Get a new token |
| `invalid-dpop-proof` | The proof is missing, stale, already used, signed with another key than the token is bound to, or its `htm`, `htu` or `ath` do not match the request | Make a new proof for this exact request |

A `403` with code `client-not-approved` means the token is good and the app is not approved any more.

## Keys expire

A registered key past its expiry gets no token. The app's other keys keep working, so replace a key without a gap:

1. Make a new key and add it on the app's page. An app holds up to 5.
2. Switch the app to the new key (and its new key ID).
3. Remove the old key.

The app's page shows each key's expiry and calls it out from 30 days before.
