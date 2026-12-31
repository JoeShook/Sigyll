# Sigyll Portal API

The Sigyll certificate request portal has an HTTP API for apps. An app that a person registered in the portal, and
that staff approved, can:

- ask for a certificate, with its own CSR or with a key the CA makes
- list the certificates it was issued, read one, revoke one and renew one
- run a **recipe**: a named set of test certificates made in one call, some of them wrong on purpose

This is the reference for people writing such an app. It describes what the portal answers, not how the portal is
built or run; that is in the [operator guide](../guide/README.md).

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | From nothing to a first certificate: make a key, register, get a token, call the API |
| [Authentication](authentication.md) | The token request, the signed assertion, DPoP proofs, and what a refusal looks like |
| [Certificates](certificates.md) | `GET /profiles`, ordering, listing, reading, revoking and renewing certificates |
| [Recipes](recipes.md) | `GET /recipes`, running a recipe, the zip and its manifest, versions and fingerprints |
| [Errors](errors.md) | The problem format and every code |
| [Limits and repeats](limits-and-idempotency.md) | Rate limits, `Retry-After`, and sending a request again safely |
| [Changelog](changelog.md) | What changed in each version of the API |
| [openapi.json](openapi.json) | The whole contract as an OpenAPI 3.1 document: every route, field, header and refusal |
| [Sample client](../../../samples/Sigyll.Portal.ApiSample) | A small C# client that uses nothing outside .NET. The portal's tests run it |

## At a glance

| | |
|---|---|
| Base address | The portal's own address, for example `https://portal.example.org`. Every route below is under it |
| Token endpoint | `POST /connect/token` |
| API routes | Under `/api/v1` |
| Discovery | `GET /.well-known/oauth-authorization-server` |
| OpenAPI document | `GET /api/v1/openapi.json`, open to anyone |
| Authentication | OAuth 2.0 client credentials with a signed assertion (`private_key_jwt`, RFC 7523). No client secrets |
| Token binding | DPoP (RFC 9449), required |
| Scope | `certificates.issue` |
| Request and answer bodies | JSON (`application/json`), UTF-8. A recipe run answers with a zip |
| Field names | camelCase |
| Dates | ISO 8601 in UTC, for example `2027-01-15T18:30:00Z` |
| Errors | RFC 9457 problem documents (`application/problem+json`) with a stable `code` |

## Routes

| Method and path | |
|---|---|
| `POST /connect/token` | [Get an access token](authentication.md#the-token-request) |
| `GET /api/v1/profiles` | [What the app may ask for](certificates.md#what-the-app-may-ask-for) |
| `POST /api/v1/certificates` | [Ask for a certificate](certificates.md#ask-for-a-certificate) |
| `GET /api/v1/certificates` | [List the app's certificates](certificates.md#list-certificates) |
| `GET /api/v1/certificates/{serialNumber}` | [Read one certificate](certificates.md#read-one-certificate) |
| `POST /api/v1/certificates/{serialNumber}/revoke` | [Revoke a certificate](certificates.md#revoke-a-certificate) |
| `POST /api/v1/certificates/{serialNumber}/renew` | [Renew a certificate](certificates.md#renew-a-certificate) |
| `GET /api/v1/recipes` | [The recipes the app may run](recipes.md#list-recipes) |
| `POST /api/v1/recipes/run` | [Run a recipe](recipes.md#run-a-recipe) |
| `GET /api/v1/openapi.json` | [The OpenAPI document](#the-openapi-document). No token needed |

## The OpenAPI document

Every portal serves the contract of its own version at `GET /api/v1/openapi.json`, without a token. The copy in
this folder, [openapi.json](openapi.json), is the same document for the version of the code it sits beside: the
portal makes it from its routes and the types they answer with, and a test fails when the two differ. So the
document cannot say one thing while the portal does another.

It is OpenAPI 3.1. It describes all nine routes, the token endpoint included, every field of every request and
answer, the `DPoP` and `Idempotency-Key` headers, and each refusal a route can answer with. Give it to a code
generator or an AI assistant to write a client in any language; the pages here say why things are as they are,
and [Authentication](authentication.md#signing-step-by-step-in-any-language) lists the signing steps a generator
cannot work out from a schema.

## What an app can and cannot do

An app acts only for itself. It sees and changes only the certificates it was issued; another app's serial number
is answered `404`.

Three things decide what an app may ask for, and staff of the portal set all three:

1. **Approval.** A new app is *Pending* and gets no token until RA staff or a portal admin approve it. A suspended
   app is refused on its next call, also while it holds a token that has not expired.
2. **Grants.** For single certificates, a grant is one trust domain with one certificate profile. For recipes, a
   grant is one trust domain with one recipe. An app with no grants can ask for nothing.
3. **A name rule**, optionally: URI prefixes that every name the app asks for must start with.

`GET /api/v1/profiles` and `GET /api/v1/recipes` say what holds for the app at that moment. Read them rather than
assuming: staff, and the CA behind the portal, can change what is offered at any time.

## Private keys and passwords

- The portal never has the app's **authentication key**. The app registers the public half only; anything holding
  private key material is refused at upload and never stored.
- When the app sends a **CSR**, the certificate's private key never leaves the app.
- When the app asks the CA to **make the key**, the key and certificate come back once as a PKCS #12 file (P12)
  under a password the app sends in that request. Neither the portal nor the CA keeps the key, the P12 or the
  password, so a P12 cannot be fetched a second time. The portal never makes up or defaults a password.

## Versioning

- The path carries the major version: `/api/v1`. Within it, changes are additive: new routes, new optional request
  fields, new fields in answers, new problem codes. **Ignore fields you do not know** and treat an unknown problem
  `code` by its HTTP status.
- A field that an older portal or an older CA behind it cannot fill is present and `null`. The reference says so
  wherever it applies.
- A route that the portal does not have yet answers `404` without a `code`. See [Errors](errors.md#a-route-that-does-not-exist).
- A trust domain, a certificate profile, a recipe and each entry of a recipe have an id that never changes (`td_…`,
  `prof_…`, `rcp_…`, `rce_…`). Keep and send ids; names and labels are for people to read and can change at the CA.
- The portal's own version is shown on its System page and in the [changelog](changelog.md).
