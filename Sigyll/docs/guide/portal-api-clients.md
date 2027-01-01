# API clients of the portal

An app can call the certificate request portal on its own, with OAuth 2.0 client credentials and `private_key_jwt`
client authentication. There are no client secrets: the app keeps a private key, the portal keeps the matching
public key. An approved app asks for certificates from the Trust Domains and Certificate Profiles staff granted it,
lists the ones it was issued and revokes them.

This page is the side of the people who run the portal: registering an app, its keys, approving it, what staff
grant it, its limits, and the records staff see. Everything an app sends and gets back is in the reference for
client developers, [portal-api/](../portal-api/README.md): getting started, authentication, every route with
examples, errors, limits and a changelog.

## Registering an app

- A signed-in portal account opens **API Access** (`/api-access`): a list of its apps, each with its status and its
  nearest key expiry. **Register an app** (`/api-access/new`) lists the steps, with the OpenSSL command that makes
  a key and its certificate; the account names the app, uploads its public key and chooses the organization the
  app acts for, and the portal makes the `client_id` (`api-…`)
- Each app has a page of its own (`/api-access/{id}`) with its keys, what was uploaded for each, and the trust
  domains and certificate profiles staff granted it. Another account's app is not shown
- An account registers up to 10 apps
- A new app is **Pending** and cannot get a token. RA staff and portal admins approve or suspend it under
  **API Clients** (`/ra/api-clients`). Only an approved app is known to the token endpoint
- Registering, adding and removing keys, approving and suspending go to the portal's audit trail
  (`api-client.*` actions)

## An app's keys

- Accepted uploads: a self-signed certificate as PEM, with or without its `BEGIN CERTIFICATE` and `END CERTIFICATE`
  lines; a JWK; or a JWK Set. RSA keys of 2048 to 8192 bits and EC keys on P-256 or P-384
- **Every key has an expiry, and the upload sets it**: the certificate's end date (`notAfter`), or the JWK's `exp`
  member (seconds since 1970-01-01 UTC, as in a JWT). A key with no expiry is refused: a bare PEM public key, or a
  JWK without `exp`. An expiry more than one year after the upload is refused too, not shortened (5 minutes of
  clock difference are allowed). So is a key that has already expired
- A certificate must be signed by its own key (RSA PKCS #1 or ECDSA, with SHA-256, SHA-384 or SHA-512); one issued
  by another key is refused. Only its key and end date are used
- A key past its expiry gets no token: the token endpoint answers `invalid_client` and its `error_description` says
  which key expired and when. The app's other keys keep working. `/api-access` shows each key's expiry and calls a
  key out from 30 days before it; **API Clients** shows the same to staff
- Anything holding private key material is refused and never stored: a PEM private key, or a JWK with `d`, `p`,
  `q`, `dp`, `dq`, `qi`, `oth` or `k`. The page also clears the field
- An app holds up to 5 keys, so a key is replaced without a gap: add the new one, switch the app, remove the old
  one. An expired key stays listed until its owner removes it. The last key cannot be removed
- A key the app already holds, uploaded again with another expiry, takes that expiry and keeps its key ID
- What was uploaded for a key is kept as it was (the certificate as PEM, or the JWK) and shown under the key with
  the certificate's subject, dates, serial number and SHA-256 fingerprint, for the owner and for staff to check
- What a button on the page did is said beside that button

## Tokens

The token request, the signed assertion and DPoP proofs are described for client developers in
[Authentication](../portal-api/authentication.md). What a deployment decides:

- The issuer is the portal's public address (`Portal:PublicUrl`), or `ApiAccess:Issuer` where that is set
  (see [The portal's own address](portal-staff.md#the-portals-own-address)). A DPoP proof's `htu` is checked
  against the issuer's address, not against the host the request names
- Access tokens are protected with the portal's Data Protection keys (kept in the database), so they work on every
  instance; no row is kept per token
- An app's access token is bound to a key the app holds, with DPoP (RFC 9449). A copied token is then no use
  without that key. Each proof works once: accepted proofs are kept until they are too old to be accepted, so this
  holds on every instance
- **DPoP is required**: a token request without a proof is refused, and so is a token that is not bound to a key. A
  portal that must still serve apps without DPoP sets `ApiAccess:RequireDpop` to `false`; it then gives a plain
  `Bearer` token to a request without a proof and takes it as `Authorization: Bearer`
- That an app is still approved is checked on every call, so a suspended app is refused at once even while it
  holds a token that has not expired

## What staff grant an app

All of this is on **API Clients** (`/ra/api-clients`), for RA staff and portal admins. The page shows each app as
its own panel: name, status, client ID (with a Copy button), who registered and approved it, its keys, and then
what it may issue from, listed by Trust Domain with that domain's Certificate Profiles under it.

### Grants

- An approved app can ask for nothing until staff grant it something. Staff add and remove **grants**: one Trust
  Domain with one Certificate Profile, picked from what the CA offers. The form lists, for a trust domain, only the
  profiles that trust domain offers, and a grant for any other pair is refused. A profile is added under a trust
  domain the app already has, or together with a new trust domain
- Grants go to the audit trail (`api-client.grant-added`, `api-client.grant-removed`)
- When the CA stops offering a profile in a trust domain, a grant for that pair is kept and marked **No longer
  offered** on the page; it counts again if the CA offers the pair again. Until then an order for it is answered
  `issuance-refused` with the CA's reason

### Names an app may ask for

- Staff can give an app URI prefixes on the same page, one per line, each an http or https address ending in a
  slash (such as `https://app.example.org/client/`; at most 10). Every subject alternative name in the app's orders
  must then be a `uri` that starts with one of them, exactly as written; any other name, and any name of another
  type, is answered `name-not-allowed` before the CA is asked
- The owner sees the prefixes on the app's page. Changing them is audited (`api-client.name-rule-changed`)
- The app's name rule applies to the names of a recipe run as it does to an order

### The organization an app acts for

- **The organization comes first, then the app.** Staff add the organization and its people on the Organizations
  page. A person then registers the app and chooses the organization on the Register an app page, from the enabled
  organizations their account is a member of, or "No organization". The choice is in the audit entry of the
  registration (`api-client.registered`)
- **It is not changed afterwards**, by the owner or by staff. An app registered for no organization never gains
  one. An app that should act for another organization is registered again
- **Staff see it and cannot set it**: the API Clients page shows "Organization it acts for" with whether the
  organization is enabled, whether the app's owner is still one of its people, and the exchange purposes it is
  authorized for. It warns when the app holds a grant in a trust domain that follows TEFCA and would be refused
  there all the same. The Organizations page lists the apps registered for each organization
- **Checked on every order, renewal and recipe run**, before the CA is asked. Each refusal has a problem code of
  its own and says in `detail` who has to do what:
  - `organization-disabled`: the organization is disabled. Enable it on the Organizations page
  - `owner-not-member`: the account that owns the app is not one of the organization's people. Add it on the
    Organizations page; removing a person stops their apps
  - `organization-not-authorized`: the trust domain follows TEFCA and the organization is not authorized for it.
    Authorize it on the Organizations page. A grant on the API Clients page does not replace this
  - `organization-required`: the trust domain follows TEFCA and the app acts for no organization. The owner
    registers a new app for the organization
- Outside a trust domain that follows TEFCA, an app that acts for no organization is not held to any of this
- On an order, a renewal and a recipe run the portal tells the CA the exchange purposes the organization is
  authorized for. A name that carries another is refused by the CA (`issuance-refused`, with the CA's reason)
- **A certificate stays with the organization the app acts for.** When an exchange purpose is withdrawn from that
  organization, the app's certificates that carry it are revoked with the rest: see
  [Exchange purposes](portal-staff.md#exchange-purposes)
- Deleting an organization leaves its apps acting for none

### Recipes an app may run

- An app runs a recipe only when staff gave it that recipe in that trust domain (**API Clients**, "Recipes it may
  run"; the owner sees them on the app's page), the trust domain offers it, and the trust domain makes keys for API
  clients. A recipe is its own grant: the app needs no grant for the profiles in it
- Audit: `api-client.recipe-granted`, `api-client.recipe-removed`, `api-client.recipe-run`
- Writing a recipe and offering it in a trust domain are done on the CA: see [Recipes](recipes.md)

## Keys, passwords and subjects on an order

- **The key must be one the profile allows.** A key the app asks the CA to make that the profile does not list is
  answered `400 key-not-allowed` before the CA is asked, with the allowed keys in `detail`. A CSR's key is read by
  the CA: one the profile does not allow is answered `400 issuance-refused` with the CA's sentence, which names the
  keys
- **The password is always the app's.** `p12Password` is required on every call that asks for a key. Sigyll does
  not default, generate, store or log one
- **A key made by the CA** is allowed only in a trust domain whose **Make keys for the portal's API clients**
  setting is on: see [Trust domains](trust-domains.md#settings-for-orders-from-the-portal)
- A Certificate Profile's subject template is not applied to an app's order
- A renewal is audited as `api-client.certificate-renewed`

## Limits

Each app is counted on its own. The defaults for every app are set under `ApiAccess:Limits` in the portal's
configuration; 0 turns one off:

| Setting | Default | |
|---|---|---|
| `CertificatesPerHour` | 20 | requests for certificates in any hour, counted from the records: a certificate asked for on its own is one, and so are a run of a recipe and a renewal |
| `CertificatesPerDay` | 100 | the same in any 24 hours |
| `RequestsPerMinute` | 120 | calls of any kind, counted in memory on each instance of the portal |

- **An app's own limits**: a portal admin can give one app its own hourly and daily number under **Limits** on
  **API Clients**, beside the default. A number replaces the default for that app; an empty box is the default; 0 is
  no limit; the most is 100,000. RA staff see the numbers and cannot change them. The owner sees the limits that
  hold on the app's page, and the app reads them as `limits` in `GET /api/v1/profiles` and `GET /api/v1/recipes`.
  `RequestsPerMinute` is the same for every app
- A change is audited (`api-client.limits-changed`, with the numbers before and after)
- **System** on the portal shows the defaults
- A request the portal never finished answering (it was cut off, for example by a restart) is given up after 10
  minutes: it is marked failed, stops counting toward the limits, and its `Idempotency-Key` works again. Staff see
  it with a note that the CA may still have issued

What an app is answered at a limit, and sending a request again, is in
[Limits and repeats](../portal-api/limits-and-idempotency.md).

## Records and staff

- Every order that reaches the CA leaves a record in the portal's database: the app, the trust domain and profile,
  the requester the app named, the names asked for, whether the CA made the key, the outcome, and for an issued
  certificate its serial number, thumbprint, validity, certificate and chain. A private key, a P12 and a password
  are never among them
- **API Certificates** (`/ra/api-certificates`, RA staff and portal admins) lists them newest first with the app,
  the account that owns the app and the requester; search by serial number, subject, name, requester or app. Staff
  revoke a certificate there with a reason. A recipe's `untrusted` certificate has no Revoke button: the page says
  it cannot be revoked because its issuer was thrown away
- Issuing and revoking go to the portal's audit trail (`api-client.certificate-issued`,
  `api-client.certificate-revoked`) and to the CA's
- A run of a recipe is recorded, and each of its certificates is a record that names the run, its entry's id, what
  the entry was labelled then and its fault, with status Issued, Revoked or Failed

How the portal asks the CA for these certificates is in
[The portal's connection to the CA](portal-ca-connection.md#what-the-portal-asks-the-ca).
