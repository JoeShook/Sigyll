# Errors

Every refusal from a route under `/api/v1` is an RFC 9457 problem document:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/problem+json
```

```json
{
  "type": "urn:sigyll:problem:name-not-allowed",
  "title": "The client may not ask for that name.",
  "status": 403,
  "detail": "…",
  "code": "name-not-allowed"
}
```

| Field | |
|---|---|
| `code` | What to branch on. It does not change between versions |
| `type` | `urn:sigyll:problem:` followed by the `code` |
| `title` | One sentence that is the same for every refusal of that code |
| `detail` | The specifics of this refusal, for people: which name, which limit, the CA's own reason |
| `status` | The HTTP status |
| `serialNumber`, `serialNumbers` | With `p12-not-retained`: the certificate or certificates the first request made |
| `retryAfterSeconds` | With `rate-limited` and `request-in-progress`: the same as the `Retry-After` header |

Branch on `code`, show `detail` to a person, and treat a code you do not know by its status. New codes may be
added.

The token endpoint is the exception: it answers with standard OAuth errors. See
[Authentication](authentication.md#when-it-is-refused).

## Codes

| Status | `code` | Meaning | What to do |
|---|---|---|---|
| 400 | `invalid-request` | The request is malformed; `detail` says what | Fix the request |
| 400 | `key-not-allowed` | The profile does not allow that key algorithm; `detail` lists the ones it allows | Use one of them |
| 400 | `name-type-not-allowed` | A name is of a type the profile does not list; `detail` gives the types it takes and the names refused | Send only names of the types in the profile's `sanTypes` |
| 400 | `issuance-refused` | The CA would not issue it; `detail` is the CA's reason. In a trust domain that follows TEFCA the reasons include: a name carries an exchange purpose (such as `T-TRTMNT`) the app is not authorized for; a name carries a code TEFCA does not list; a client certificate has no URI name that carries an exchange purpose | Fix what the reason names, or ask the portal's staff |
| 400 | `revocation-refused` | The CA would not revoke it | Ask the portal's staff |
| 400 | `recipe-failed` | The CA made none of a recipe's certificates; nothing was issued | `detail` is its reason, or each certificate's |
| 401 | `invalid-token` | No token, or one that is expired or not this portal's | Get a new token |
| 401 | `invalid-dpop-proof` | The DPoP proof was not accepted | Make a new proof for this exact request |
| 403 | `client-not-approved` | The app is pending or suspended | Ask the portal's staff |
| 403 | `not-granted` | The app holds no grant for that trust domain and profile (or that recipe in that trust domain), the ids are not ones the CA has, or the trust domain no longer offers the profile | Send a pair that `GET /api/v1/profiles` or `GET /api/v1/recipes` lists. For one that is missing, ask the portal's staff |
| 403 | `recipe-not-offered` | The trust domain no longer offers the recipe | Read `GET /api/v1/recipes` again |
| 403 | `recipe-refused` | The CA does not let the recipe be run there; `detail` is its reason | Ask the portal's staff |
| 403 | `name-not-allowed` | A name is not a URI under one of the app's prefixes; `detail` names the prefixes and the name | Ask for a name under a prefix |
| 403 | `server-made-key-not-allowed` | The trust domain takes CSRs only | Send a CSR. A recipe cannot be run there |
| 404 | `not-found` | The app has no certificate with that serial number | |
| 409 | `request-in-progress` | A request with this `Idempotency-Key` is still being answered | Wait `Retry-After` seconds and send it again |
| 409 | `p12-not-retained` | The request was answered before, and its P12 is not kept | See [Limits and repeats](limits-and-idempotency.md#sending-a-request-again) |
| 409 | `not-revocable` | The certificate was signed by a CA made for it and thrown away, so nothing can revoke it | Nothing: no one trusts it as it is |
| 409 | `entry-gone` | The recipe no longer has the entry the certificate was made from. Another entry that has its label now does not count | Read `GET /api/v1/recipes` again |
| 422 | `idempotency-key-reused` | This `Idempotency-Key` was used for a different request | Send a new key with a new request |
| 429 | `rate-limited` | The app reached a limit; `detail` names it | Wait `Retry-After` seconds |
| 502 | `ca-unavailable` | The CA could not be reached | Try again later. See below |

## When the CA could not be reached

`502` `ca-unavailable` means the portal did not get an answer from the CA.

- For a revocation: nothing was revoked.
- For an order or a renewal: no certificate can be handed over. If the CA issued one before it stopped answering,
  the portal does not know its serial number; staff can find it on the CA.
- For a recipe: the same, for every certificate of the run.

It is safe to send the request again, with the same `Idempotency-Key` if you sent one: a request that failed
frees its key.

## A route that does not exist

A route the portal does not have, for example one added in a later version than the portal runs, answers `404`
without a `code`: the body is not a problem document. `404` **with** the `not-found` code means the route exists
and the certificate does not.
