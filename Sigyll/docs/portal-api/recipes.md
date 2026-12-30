# Recipes

A recipe is a named set of test certificates the CA makes in one call, keys included. Some of them can be wrong
on purpose (expired, revoked, signed by a CA no one trusts) so that an app can test how the other side treats
them. An operator of the CA writes the recipe; an app runs it.

An app may run a recipe only when all of these hold:

- staff granted the app that recipe in that trust domain
- the trust domain still offers the recipe
- the trust domain makes keys for API clients

A recipe is its own grant: the app needs no grant for the profiles inside it.

## List recipes

`GET /api/v1/recipes`

What the app may run now, with everything a run takes and everything it makes.

```json
{
  "recipes": [
    {
      "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
      "trustDomain": "Example Test Community",
      "recipeId": "rcp_0e340b8e87744d60ac212d570460328d",
      "recipe": "Client test suite",
      "description": "Client certificates that work and some that should be refused.",
      "version": 3,
      "changedAt": "2027-01-10T16:02:11Z",
      "issuer": "5C1E0B7A9D3F42E6A8B07C9D1E2F3A4B5C6D7E8F",
      "p12IncludesRoot": true,
      "uriPrefixes": [],
      "inputs": {
        "subjectAltNames": { "min": 1, "max": 50, "types": ["uri"], "requiredTypes": ["uri"] },
        "p12Password": { "required": true, "maxLength": 256 },
        "requester": { "required": false, "maxLength": 256 },
        "subject": { "required": false }
      },
      "certificates": [
        {
          "label": "good-ec",
          "fileName": "good-ec.p12",
          "description": "A good one.",
          "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
          "profile": "UDAP Client",
          "certificateType": "EndEntityClient",
          "keyAlgorithm": "ECDSA-P384",
          "validityDays": 30,
          "sanTypes": ["uri"],
          "expectedToWork": true,
          "fault": null,
          "revocable": true,
          "namePatterns": null,
          "fingerprint": "a41c07e29b3d5f68"
        },
        {
          "label": "expired",
          "fileName": "expired.p12",
          "description": null,
          "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
          "profile": "UDAP Client",
          "certificateType": "EndEntityClient",
          "keyAlgorithm": "ECDSA-P256",
          "validityDays": 30,
          "sanTypes": ["uri"],
          "expectedToWork": false,
          "fault": { "code": "expired", "description": "The certificate's validity ended a day before it was made." },
          "revocable": true,
          "namePatterns": { "uri": "{name}/expired", "dns": "expired.{name}", "email": "{local}+expired@{domain}" },
          "fingerprint": "0d9e6b12c7a4f385"
        }
      ]
    }
  ],
  "limits": { "certificatesPerHour": 20, "certificatesPerDay": 100, "requestsPerMinute": 120 }
}
```

**The recipe**

| Field | Type | |
|---|---|---|
| `trustDomainId`, `recipeId` | string | The pair to send in a run. An id never changes: keep the ids, not the names |
| `trustDomain`, `recipe` | string | What they are called now, for people to read. Either can be renamed at the CA |
| `version` | integer or null | Goes up by one each time the recipe is changed, from 1. See [What changed](#what-changed-in-a-recipe) |
| `changedAt` | date-time or null | When the recipe was last changed |
| `issuer` | string or null | SHA-1 thumbprint of the CA that signs in this trust domain. Null when none is chosen |
| `p12IncludesRoot` | boolean | Whether each P12 holds the root certificate as well as the issuing CAs |
| `uriPrefixes` | array | The app's name rule; empty when it has none |
| `inputs` | object | What a run takes. `subjectAltNames.requiredTypes` are the types a run must include at least one name of; `types` are the ones it may include |

**Each certificate**

| Field | Type | |
|---|---|---|
| `label` | string | The certificate's name in the recipe: lowercase letters, digits and hyphens. It does not change when the certificate is renewed |
| `fileName` | string | Its P12 in the zip: `<label>.p12` |
| `profile`, `certificateType`, `keyAlgorithm`, `validityDays`, `sanTypes` | | What it is made from |
| `expectedToWork` | boolean | False for a certificate that is wrong on purpose |
| `fault` | object or null | `{code, description}`. `code` does not change; `description` is a sentence for people |
| `revocable` | boolean | False only for the `untrusted` fault |
| `namePatterns` | object or null | How a faulted certificate's names are made from the names sent; null when it carries them as sent |
| `fingerprint` | string or null | 16 hex characters. See [What changed](#what-changed-in-a-recipe) |

`version`, `changedAt`, `issuer` and `fingerprint` are null when the CA behind the portal is older than 1.70.0.

## Faults

A certificate with a fault is wrong in exactly one way, so a test that it is refused tests one thing.

| `code` | The certificate |
|---|---|
| `expired` | Its validity ended a day before it was made |
| `revoked` | Is revoked as soon as it is issued, and is on its CA's next CRL |
| `wrongName` | Is good in every way but one: its names are not the ones the app asked for |
| `untrusted` | Is signed by a CA made for this one certificate and thrown away, so no one trusts it. Its `chain` is that throwaway CA, which is also in the P12; nothing can revoke it |

The CA holds the list and may add to it; `GET /api/v1/recipes` gives each fault's `description`. Treat an unknown
`code` as "expected not to work".

**A faulted certificate's names say which it is.** So that no one mistakes it for a good one, each of its names is
the name sent with its label added: `https://app.example.org/client` becomes
`https://app.example.org/client/expired`. `namePatterns` shows the rule per type. A name made this way from a URI
stays under the app's URI prefixes.

## Run a recipe

`POST /api/v1/recipes/run`

| Field | Type | |
|---|---|---|
| `trustDomainId`, `recipeId` | string | Required. A pair from `GET /api/v1/recipes` |
| `subjectAltNames` | array | Required. 1 to 50 of `{"type", "value"}`: the names of the certificates that are expected to work |
| `p12Password` | string | Required, up to 256 characters. One password, the app's own, for every P12 of the run |
| `requester` | string | Optional, up to 256 characters |
| `subject` | object | Optional, as for [a certificate](certificates.md#ask-for-a-certificate). Used for every certificate of the run |

```json
{
  "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
  "recipeId": "rcp_0e340b8e87744d60ac212d570460328d",
  "subjectAltNames": [ { "type": "uri", "value": "https://app.example.org/client" } ],
  "p12Password": "the app's own password",
  "requester": "someone@example.org"
}
```

The answer is `200 OK`, `application/zip`, `Cache-Control: no-store`, with two headers:

| Header | |
|---|---|
| `Recipe-Run-Id` | The run's number, also in the manifest |
| `Recipe-Complete` | `true` when every certificate was made as the recipe describes it, otherwise `false` |

The zip holds `<label>.p12` for every certificate that was made, and `manifest.json`.

**The zip is answered once.** Neither the portal nor the CA keeps a key, a P12 or the password. The manifest and
the P12s are everything there is to keep.

A run counts as **one request** towards the app's limits, however many certificates it makes. Running a recipe
again makes a new set and leaves the old one alone.

### The manifest

```json
{
  "runId": "218",
  "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
  "trustDomain": "Example Test Community",
  "recipeId": "rcp_0e340b8e87744d60ac212d570460328d",
  "recipe": "Client test suite",
  "recipeVersion": 3,
  "description": "Client certificates that work and some that should be refused.",
  "requester": "someone@example.org",
  "createdAt": "2027-01-15T18:30:02Z",
  "complete": true,
  "p12IncludesRoot": true,
  "certificates": [
    {
      "label": "good-ec",
      "description": "A good one.",
      "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
      "profile": "UDAP Client",
      "certificateType": "EndEntityClient",
      "keyAlgorithm": "ECDSA-P384",
      "validityDays": 30,
      "sanTypes": ["uri"],
      "expectedToWork": true,
      "fault": null,
      "revocable": true,
      "namePatterns": null,
      "fingerprint": "a41c07e29b3d5f68",
      "fileName": "good-ec.p12",
      "status": "issued",
      "error": null,
      "warning": null,
      "subjectAltNames": [ { "type": "uri", "value": "https://app.example.org/client" } ],
      "serialNumber": "4A1F0C9B2D77E310",
      "thumbprint": "9B1D…",
      "subject": "CN=https://app.example.org/client",
      "notBefore": "2027-01-15T18:30:00Z",
      "notAfter": "2027-02-14T18:30:00Z",
      "revokedAt": null,
      "revocationReason": null,
      "certificate": "-----BEGIN CERTIFICATE-----\n…",
      "chain": "-----BEGIN CERTIFICATE-----\n…"
    }
  ]
}
```

Each certificate has the fields `GET /api/v1/recipes` gives for it, as they were when it was made, and what was
made:

| Field | |
|---|---|
| `status` | `issued`; `revoked` for the `revoked` fault (`revokedAt` and `revocationReason` are set); or `failed` |
| `error` | Why a `failed` one was not made. Its `fileName` and certificate fields are then null |
| `warning` | A problem that did not stop the certificate being issued: for example it should have come back revoked and was not |
| `subjectAltNames` | The names the certificate has |
| `certificate`, `chain` | PEM. For the `untrusted` fault, `chain` is the throwaway root that signed it, for a client to present |

`complete` is false when a certificate failed, or one that should have come back revoked was issued and not
revoked. The others are still in the zip. When no certificate at all could be made, the answer is a problem
instead (`recipe-failed`) and nothing was issued. A run whose names the CA refuses outright, such as a name that
carries an exchange purpose the app is not authorized for, is answered `issuance-refused` with the CA's reason,
and nothing was issued either.

### After a run

Every certificate of a run is one of the app's certificates. It is in
[`GET /api/v1/certificates`](certificates.md#list-certificates) with
`"recipe": {"runId", "label", "fault", "version", "fingerprint"}` and is revoked or renewed like any other.

## What changed in a recipe

A set of certificates outlives the recipe that made it: an operator can edit the recipe, or a profile it uses,
the next day. Three values let an app tell.

| Value | Moves when |
|---|---|
| `version` | The recipe is edited: its name, its description, or anything about what it makes |
| `fingerprint` (per certificate) | That certificate would come out differently: its entry in the recipe changed (key, validity, fault) **or** its profile changed what it puts in a certificate |
| `issuer` | Another CA takes over signing in the trust domain |

Each value appears twice: **as it is now** in `GET /api/v1/recipes`, and **as it was when a certificate was
made** in the manifest (`recipeVersion`, each certificate's `fingerprint`) and on each certificate's record
(`recipe.version`, `recipe.fingerprint`).

To find the certificates of a set that are out of date, compare by `label`:

```text
for each certificate the app holds from this recipe:
    now = the entry with the same label in GET /api/v1/recipes
    if there is no such entry        -> the recipe no longer makes it
    if now.fingerprint != held one   -> out of date: renew it
```

The fingerprint is the precise test. `version` alone says only that something in the recipe changed, and it does
not move when a profile is edited.

## Keeping a set current

Renew single certificates instead of running the recipe again:
[`POST /api/v1/certificates/{serialNumber}/renew`](certificates.md#renew-a-certificate) makes one certificate of
the set again from the recipe as it is now, with the names it had, and leaves the rest of the set alone. Typical
reasons:

- it is about to expire (`notAfter`)
- its `fingerprint` no longer matches the recipe's

A certificate whose label the recipe no longer has cannot be renewed (`409` `entry-gone`). An entry that was
added to the recipe after the set was made is only made by a new run.
