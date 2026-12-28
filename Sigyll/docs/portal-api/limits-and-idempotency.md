# Limits and repeats

## Limits

Each app is counted on its own.

| Limit | Default | Counts |
|---|---|---|
| `certificatesPerHour` | 20 | Requests for certificates in any hour |
| `certificatesPerDay` | 100 | The same in any 24 hours |
| `requestsPerMinute` | 120 | Calls of any kind |

The defaults are the portal's and may be set differently where you are. A portal admin can also give one app its
own hourly and daily numbers. **Read the limits that hold for the app** from `limits` in `GET /api/v1/profiles` or
`GET /api/v1/recipes`; a `null` there means no limit.

**What counts as one request for certificates**

| | Counts |
|---|---|
| A certificate asked for on its own | 1 |
| A run of a recipe, however many certificates it makes | 1 |
| A renewal, also of a certificate from a recipe's set | 1 |
| A request that failed, or that made nothing | 0 |
| Listing, reading and revoking | 0 |

Renewing ten certificates of a set therefore counts as ten, where running the recipe again counts as one.

**At a limit** the answer is `429` `rate-limited`:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 1840
Content-Type: application/problem+json
```

```json
{
  "type": "urn:sigyll:problem:rate-limited",
  "title": "The client has reached its limit.",
  "status": 429,
  "detail": "At most 20 requests for certificates in any hour. A run of a recipe counts as one, and so does a renewal.",
  "code": "rate-limited",
  "retryAfterSeconds": 1840
}
```

`Retry-After` is when the oldest request leaves the window. Wait that long; do not retry sooner.

## Sending a request again

A request that issues certificates can carry an `Idempotency-Key` header: 1 to 128 printable ASCII characters
without spaces, of the app's own choosing (a UUID works). It applies to ordering, renewing and running a recipe.
The portal remembers a key for 24 hours.

Send one whenever the app might send the same request twice, for example after a timeout.

| The same key, with | Answer |
|---|---|
| The same request, first answered with a certificate from a CSR | `200 OK`, the first answer again, with `Idempotency-Replayed: true` |
| The same request, first answered with a P12 or a zip | `409` `p12-not-retained`, with `serialNumber` (or `serialNumbers` for a recipe): what the first request made |
| The same request, still being answered | `409` `request-in-progress`, with `Retry-After` |
| A different request | `422` `idempotency-key-reused` |
| A request that failed the first time | It is tried again: a failed request frees its key |

Nothing is issued twice under one key.

The password is not part of what makes two requests the same.

### When a P12 was lost

A P12 and a recipe's zip are answered once and kept nowhere. If the answer did not arrive, send the request again
with the same key: `409` `p12-not-retained` tells you the certificate was issued and gives its serial number.
Then either

- [renew](certificates.md#renew-a-certificate) it with `"revokeReplaced": true`, which makes a new key and
  certificate with the same names and revokes the one whose key was lost; or
- revoke it and ask again with a new `Idempotency-Key`.

### A request that was cut off

A request the portal never finished answering, for example because it restarted, is given up after 10 minutes. It
then stops counting towards the limits and its `Idempotency-Key` works again. The CA may still have issued; staff
can see that.
