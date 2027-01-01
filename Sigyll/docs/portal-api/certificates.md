# Certificates

Every route here needs an access token and a DPoP proof ([Authentication](authentication.md)). Refusals are
problem documents ([Errors](errors.md)).

## The certificate object

Every route that answers with a certificate answers with this object. A list leaves out the fields marked
*full only*.

| Field | Type | |
|---|---|---|
| `id` | string | The portal's number for the record. Use `serialNumber` to address a certificate |
| `serialNumber` | string | Uppercase hex. The certificate's address: `/api/v1/certificates/{serialNumber}` |
| `thumbprint` | string | SHA-1 thumbprint, hex |
| `trustDomainId`, `profileId` | string or null | The ids of the trust domain it was issued in and the profile it was issued from. Null only for a certificate from before 1.73.0 whose trust domain or profile the CA no longer has |
| `trustDomain`, `profile` | string | What those were called when the certificate was asked for |
| `subject` | string | The distinguished name in the certificate |
| `subjectAltNames` | array of `{type, value}` | The names in the certificate, in order. `type` is `uri`, `dns`, `email`, `ip` or `npi` |
| `keyAlgorithm` | string or null | For example `ECDSA-P256` |
| `serverMadeKey` | boolean | True when the CA made the key and returned a P12; false when the app sent a CSR |
| `notBefore`, `notAfter` | date-time | The certificate's validity |
| `status` | string | `issued` or `revoked` |
| `requester` | string or null | Who the app said it was asking for |
| `createdAt` | date-time | When the app asked |
| `revokedAt` | date-time or null | |
| `revocationReason` | string or null | See [Revoke a certificate](#revoke-a-certificate) |
| `revocable` | boolean | False only for a recipe's `untrusted` certificate: there is no CA that could revoke it |
| `replaces` | string or null | The serial number of the certificate this one renewed; null when it renewed none |
| `recipe` | object or null | For a certificate a [recipe](recipes.md) made: `{runId, entryId, label, fault, version, fingerprint}`. `entryId` is null for one made before 1.80.0. Null for one asked for on its own |
| `certificate` | string | *Full only.* The certificate, PEM |
| `chain` | string | *Full only.* Its issuing CAs, PEM, the issuer first |
| `pkcs12` | string or null | *Full only.* Base64 P12. Only in the answer that issues a certificate whose key the CA made; null everywhere else |
| `pkcs12IncludesRoot` | boolean or null | *Full only.* Whether that P12 holds the root certificate as well as the issuing CAs |
| `recipeEntry` | object or null | *Full only.* Only in the answer to a [renewal](#renew-a-certificate) of a recipe's certificate |
| `warning` | string or null | *Full only.* Only in the answer to a renewal: what went wrong after the certificate was issued |

## What the app may ask for

`GET /api/v1/profiles`

Lists the trust domain and profile pairs staff granted the app that the CA still offers. Ask for certificates
from these and no others.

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
      "keyAlgorithms": ["RSA-2048", "ECDSA-P256", "ECDSA-P384"],
      "allowedKeys": ["RSA-2048", "ECDSA-P256", "ECDSA-P384"],
      "defaultKey": "RSA-2048",
      "policyOids": ["2.16.840.1.113883.3.7204.1.5.1"],
      "uriPrefixes": ["https://app.example.org/client/"]
    }
  ],
  "limits": { "certificatesPerHour": 20, "certificatesPerDay": 100, "requestsPerMinute": 120 }
}
```

| Field | |
|---|---|
| `trustDomainId`, `profileId` | The pair to send in an order. An id never changes and is never given to another trust domain or profile: keep the ids, not the names |
| `trustDomain`, `profile` | What they are called now, for people to read. Either can be renamed at the CA |
| `certificateType` | `EndEntityClient` or `EndEntityServer` |
| `sanTypes` | The types of name the profile lists, lowercase. An order carries at least one of each and no other type, except that a trust domain that follows TEFCA also takes an `npi`. Empty: any type is taken |
| `maxValidityDays` | The longest `validityDays` an order may ask for, and what it gets when it asks for none |
| `serverMadeKey` | Whether this trust domain lets the CA make the key. When false, send a CSR |
| `p12IncludesRoot` | Whether a P12 made here holds the root certificate too |
| `keyAlgorithms` | The keys the CA will make from this profile. Empty when `serverMadeKey` is false |
| `allowedKeys` | Every key the profile allows, which is what a CSR may carry; the default first. Null when the CA is too old to say |
| `defaultKey` | The profile's default key. Null as `allowedKeys` is |
| `policyOids` | The certificate policy OIDs the CA writes into every certificate from this profile (the certificatePolicies extension), in the profile's order. Empty when the profile names none |
| `uriPrefixes` | The app's [name rule](#names-an-app-may-ask-for), the same in every entry. Empty when it has none |
| `limits` | The [limits](limits-and-idempotency.md) that hold for the app now. A number, or null for no limit |

A grant is kept when the CA stops offering its pair, and counts again if the CA offers it again. Until then the
pair is not listed.

**Ids, not names.** A grant, an order and a certificate refer to a trust domain and a profile by id. Renaming
either at the CA changes the name in these answers and nothing else. When the CA merges one profile into
another, the id of the one that went away keeps working and means the one that stayed; `GET /api/v1/profiles`
lists the one that stayed.

### Names an app may ask for

Staff can give an app URI prefixes. Every name in the app's orders must then be a `uri` that starts with one of
them, exactly as written. Any other name, and any name of another type, is refused with `name-not-allowed`
before the CA is asked.

## Ask for a certificate

`POST /api/v1/certificates`

One certificate per call.

| Field | Type | |
|---|---|---|
| `trustDomainId` | string | Required. With `profileId`, a pair from `GET /api/v1/profiles` |
| `profileId` | string | Required |
| `subjectAltNames` | array | Required. 1 to 50 of `{"type", "value"}`. Written to the certificate as sent, in the order sent |
| `csr` | string | A PKCS #10 request, PEM. The app keeps its private key |
| `keyAlgorithm` | string | In place of `csr`: the CA makes the key. One of the profile's `keyAlgorithms` |
| `p12Password` | string | Required with `keyAlgorithm`, up to 256 characters: the password for the P12 that comes back |
| `subject` | object | Optional: `{commonName, organization, organizationalUnit, locality, stateOrProvince, country}` |
| `validityDays` | integer | Optional. 1 to the profile's `maxValidityDays` |
| `requester` | string | Optional, up to 256 characters: who the app is asking for. Recorded and shown to staff, not checked |

**Send exactly one of** `csr`, or `keyAlgorithm` with `p12Password`.

Key algorithms the CA can make: `RSA-2048`, `RSA-3072`, `RSA-4096`, `ECDSA-P256`, `ECDSA-P384`, `ECDSA-P521`, `ML-DSA-44`,
`ML-DSA-65`, `ML-DSA-87`, less what the profile does not allow.

**The subject.** With `subject`, those fields are used; `commonName` defaults to the first name in
`subjectAltNames`. Without it, the CSR's own subject is used; a CSR with an empty subject, or a key the CA makes,
gets `CN=<first name>`.

**With a key the CA makes:**

```json
{
  "trustDomainId": "td_3f9a1c2e5b7d4e6f8a0b1c2d3e4f5a6b",
  "profileId": "prof_7c1d9e2f4a6b4c8d9e0f1a2b3c4d5e6f",
  "subjectAltNames": [ { "type": "uri", "value": "https://app.example.org/client/1" } ],
  "keyAlgorithm": "ECDSA-P256",
  "p12Password": "the app's own password",
  "subject": { "commonName": "Example client", "organization": "Example Org", "country": "US" },
  "validityDays": 90,
  "requester": "someone@example.org"
}
```

The answer is `201 Created` with `Location: /api/v1/certificates/{serialNumber}`, `Cache-Control: no-store`, and
the [certificate object](#the-certificate-object) in full. `pkcs12` is the P12, base64: the certificate, its key,
the issuing CAs, and the root too when `pkcs12IncludesRoot` is true.

**This is the only time the P12 exists.** Neither the portal nor the CA keeps the key, the P12 or the password.
If it is lost, revoke the certificate and ask for another.

Common refusals: `not-granted`, the four [organization codes](errors.md#the-apps-organization), `name-not-allowed`, `key-not-allowed`, `name-type-not-allowed`, `server-made-key-not-allowed`,
`issuance-refused` (the CA's own reason is in `detail`), `rate-limited`. See [Errors](errors.md).

## List certificates

`GET /api/v1/certificates`

The app's own certificates, newest first.

| Query | |
|---|---|
| `status` | `issued` or `revoked`. Left out: both |
| `limit` | 1 to 200. Left out: 50 |
| `before` | The `nextCursor` of the answer before, for the next page |

```json
{
  "certificates": [ { "id": "1042", "serialNumber": "4A1F0C9B2D77E310", "status": "issued", "…": "…" } ],
  "nextCursor": "1012"
}
```

`nextCursor` is null on the last page. Entries are certificate objects without the *full only* fields.

## Read one certificate

`GET /api/v1/certificates/{serialNumber}`

The certificate object in full, with `certificate` and `chain`. It never holds a P12. `404` `not-found` for a
serial number the app was not issued.

## Revoke a certificate

`POST /api/v1/certificates/{serialNumber}/revoke`

The body is optional:

```json
{ "reason": "keyCompromise" }
```

`reason` is one of `unspecified` (when left out), `keyCompromise`, `affiliationChanged`, `superseded`,
`cessationOfOperation` or `privilegeWithdrawn`.

The CA revokes the certificate and publishes a new CRL. The answer is `200 OK` with the certificate object, now
`revoked`. Revoking it again answers the same and changes nothing.

A certificate with `"revocable": false` cannot be revoked: `409` `not-revocable`.

The portal's staff can revoke an app's certificate too: one of them, or, when an exchange purpose is withdrawn from
the organization the app acts for, every certificate of that organization that carries it. The app is not notified.
Such a certificate reads `"status": "revoked"`, for a withdrawn purpose with
`"revocationReason": "privilegeWithdrawn"`, and is on its CA's CRL.

## Renew a certificate

`POST /api/v1/certificates/{serialNumber}/renew`

Makes a new certificate in place of one of the app's own: **the same names, a new key**. The app sends no names;
the portal has them. Since version 1.70.0.

| Field | Type | |
|---|---|---|
| `p12Password` | string | Required when the certificate being renewed has `"serverMadeKey": true`. The CA makes the new key and returns a P12 under this password |
| `csr` | string | Required instead when it has `"serverMadeKey": false`: a new CSR, PEM |
| `subject` | object | Optional. Left out: the subject asked for last time. For a certificate made before 1.70.0 the portal has none on record, and the result is `CN=<first name>` |
| `requester` | string | Optional. Left out: the requester of the certificate being renewed |
| `revokeReplaced` | boolean | Optional, default `false`. `true` revokes the certificate being renewed, with reason `superseded`, once the new one is issued |

```json
{ "p12Password": "the app's own password", "revokeReplaced": false }
```

**What the new certificate is made from**

- **A certificate asked for on its own** is asked for again from the same trust domain and profile, with the same
  key algorithm, valid for as long as the one it replaces or the profile's `maxValidityDays` if that is now less.
- **A certificate a recipe made** is made again from its entry *as the recipe is now*: profile, key, validity and
  fault. So a renewal picks up a change to the recipe. It stays in its set: `recipe.runId` and `recipe.entryId` are
  those of the certificate it replaces, `recipe.label` is what the entry is labelled now, and `recipe.version` and
  `recipe.fingerprint` say what it was made from.
  One that is wrong on purpose is made wrong in the same way and keeps the names it had: an `expired` one comes
  back expired, a `revoked` one comes back revoked, an `untrusted` one gets a new throwaway CA. Those names have the
  label the entry had when the set was made, also after the entry was given another.

**The answer** is `201 Created` with `Location` and `Cache-Control: no-store`: the certificate object in full,
with `pkcs12` when the CA made the key, and

- `replaces`: the serial number of the certificate renewed
- `recipeEntry`: for a recipe's certificate, the same object as its entry in a run's
  [manifest](recipes.md#the-manifest). Null otherwise
- `warning`: null, or what went wrong after the certificate was issued

**The certificate renewed stays valid** until it expires or is revoked, unless `revokeReplaced` is `true`. This
lets the app put the new certificate into use before the old one stops working. With `revokeReplaced`, the old
one is revoked only after the new one is issued; if that revocation fails, the new certificate still stands and
`warning` says the old one was not revoked. An old certificate that is already revoked, or not revocable, is left
as it is.

A certificate may be renewed at any time, also after it expired or was revoked. **Each renewal counts as one
request** towards the app's limits, also for a certificate of a recipe's set.

| Status | `code` | |
|---|---|---|
| 400 | `invalid-request` | `p12Password` missing for a key the CA makes, `csr` missing for a certificate issued from one, or the wrong one of the two sent |
| 400 | `key-not-allowed` | A certificate asked for on its own: its profile no longer allows its key algorithm. Ask for a new certificate with another |
| 400 | `name-type-not-allowed` | A certificate asked for on its own: it has a name of a type its profile does not list. Ask for a new certificate without it |
| 400 | `issuance-refused` | The CA would not issue it; its reason is in `detail`. Also when the CA behind the portal is too old to renew one certificate of a recipe |
| 403 | `not-granted` | The app may no longer run that recipe, or use that profile, in that trust domain |
| 403 | `recipe-not-offered` | The trust domain no longer offers the recipe |
| 403 | `organization-required`, `organization-disabled`, `owner-not-member`, `organization-not-authorized` | What the app's organization must be no longer holds: see [The app's organization](errors.md#the-apps-organization) |
| 403 | `name-not-allowed` | The app's name rule no longer covers the certificate's names |
| 404 | `not-found` | The app has no certificate with that serial number |
| 409 | `entry-gone` | The recipe no longer has the entry the certificate was made from, even if another entry has its label now |
| 429 | `rate-limited` | See [Limits](limits-and-idempotency.md) |

A portal older than 1.70.0 does not have this route and answers `404` without a `code`.
