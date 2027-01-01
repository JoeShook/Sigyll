# The portal's connection to the CA

The portal holds no CA key: it asks the CA to issue and revoke over the CA's RA API (`/api/ra/*`), and proves each
call is its own by signing it. This page covers the token, the portal's CA Connection page, the CA's Portal Keys
page, the settings, and what the portal asks the CA. Why it is built this way is in
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#separation-of-duties).

The portal holds a key pair, EC P-256 or ML-DSA; the CA holds only the public half. Nothing that lets a caller in
is shared between the two apps, and the set-up is the same wherever they run: one copy and one paste.

## The token

- Sent in the `X-RA-Token` header, one for each request
- A compact JWS: header `alg` (`ES256`, or `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), `typ` `sigyll-ra+jwt`, `kid`
  the key's id; claims `iss`, `aud`, `iat`, `exp` (60 seconds), `jti`, `htm` (method), `path` (path and query) and
  `bsh` (SHA-256 of the body, base64url)
- The CA refuses a token whose signature is not a known key's, that is for another audience, past its time or
  dated ahead (30 seconds of clock difference allowed), longer-lived than 120 seconds, for another method, path or
  body, or whose id it has taken before
- The key id is the key's RFC 7638 thumbprint, worked out from the key itself on both sides, never taken from
  what was pasted
- **One signature, one algorithm for each key.** A token carries a single signature. Each key is of one algorithm,
  read from the key itself when it is registered and kept with it. The CA takes a token only when its `alg` is on
  the CA's list (`Ra:CallAlgorithms`, by default `ES256` and `ML-DSA-65`), its `kid` names a key that stands, and
  that key's own algorithm is the token's `alg`. So classical and post-quantum keys are taken side by side, a key is
  never used under another algorithm, and leaving an algorithm off the list ends its use without a code change
- An ML-DSA public key travels as a certificate the key signed itself or as a JSON Web Key with `kty` `AKP`, `alg`
  and `pub`; its private half is kept as the 32-byte seed alone
- ML-DSA comes from the machine's cryptography library (on Linux, OpenSSL 3.5 or later). Where it is missing, the
  portal's page offers no ML-DSA key and says why, the CA refuses to register an ML-DSA key and says why, and the
  CA's start-up log and Portal Keys page name each listed algorithm it cannot check. Nothing falls back to another
  algorithm
- Used ids are held in the CA instance's memory until they expire: with several instances a token could be taken
  once by each (see [SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#separation-of-duties))
- Each answer from the RA API says how the call got in (`X-RA-Accepted-By`: `signed-call` or `shared-key`)

## The portal: CA Connection page

The CA Connection page (`/ra/ca-connection`) is for portal admins.

- Progress at the top, a status for each step: key made, registered at the CA, verified, in use, shared key
- **Make a key**: choose the algorithm, ES256 (EC P-256, the default) or ML-DSA-65, good for 365 days. Each key
  shows its algorithm. The private half is stored encrypted with the portal's data protection keys and never shown
- **Register at the CA**: a table of what the CA's page asks for and the value to give, each with a copy button:
  a suggested name, the key as a certificate it signed itself (PEM), the same key as a JSON Web Key (with `exp`),
  its expiry and its key id
- **Verify**: one call to the CA's catalog signed with the key and nothing else to get in by, with the outcome in
  words: taken, refused (not registered, revoked, expired, clocks apart, or an algorithm the CA does not take), let
  in another way, or not reached
- **Start using this key**: from then on every call is signed with it
- **Replacing a key**: *Make a new key* keeps the new one waiting beside the one in use; register it, verify it,
  then *Switch to the new key*, which deletes the old one. The page says when the key in use expires within 30
  days or has expired
- A key waiting can be deleted; the key in use is only ever replaced
- Each change is in the portal's audit trail (`ca-call-key.made`, `ca-call-key.in-use`, `ca-call-key.removed`)

## The CA: Portal Keys page

The Portal Keys page (`/admin/portal-keys`) is for Admins.

- **Register a key** by pasting it and naming it: a PEM certificate the key signed itself, a JSON Web Key (or a
  key set holding one), with or without the BEGIN and END lines. A private key is refused with a warning. The
  key's algorithm is read from it; a key of an algorithm off the CA's list is refused
- The key must say when it expires (the certificate's end date or the JWK's `exp`), in the future and at most
  366 days away; a longer one is refused, not shortened
- Several keys can stand at once. Each shows its algorithm, its state (can sign, expires soon, expired, revoked),
  who registered it, its expiry, when it last signed a call (noted at most every five minutes) and its key id with
  a copy button
- **Revoke** takes effect from the next call. A revoked key stays on record and cannot be registered again
- Registering and revoking are in the audit trail (`ra-caller-key.registered`, `ra-caller-key.revoked`); the
  server log names the key that signed each call
- The top of the page says whether signed calls are on, which signature algorithms are taken, and whether the
  shared key is still taken

## Settings

| Setting | App | Meaning |
|---|---|---|
| `Ra:CallerKeys:<n>:Name`, `:PublicKey` | CA | A key taken without being registered on the page, for a deployment that sets the link up without a person. Any form the page reads, or a bare public key (base64 or PEM) |
| `Ra:CallAlgorithms:<n>` | CA | The signature algorithms taken, by JOSE name. Default `ES256` and `ML-DSA-65`; `ML-DSA-44` and `ML-DSA-87` can be listed. A name it does not know stops the CA from starting |
| `Ra:Audience` | CA | Who a token must be made out to. Default `sigyll-ca` |
| `Ra:SignedCallsOnly` | CA | True takes signed calls alone, whatever `Ra:ApiKey` holds |
| `Ra:ApiKey` | CA | The shared key of earlier releases. Taken beside signed calls while set; remove it once the portal signs |
| `Portal:CaCall:PrivateKey` | Portal | A private key (EC P-256, or ML-DSA with its seed; PKCS #8, PEM or base64) to sign with instead of one made on the page; the page then only shows it |
| `Portal:CaCall:Issuer`, `:Audience` | Portal | The token's `iss` (default `sigyll-portal`) and `aud` (default `sigyll-ca`) |
| `Portal:CaCall:SignedOnly` | Portal | True sends no shared key, whatever `Portal:RaApiKey` holds |
| `Portal:RaApiKey` | Portal | The shared key of earlier releases, sent beside the token while set |

Moving a deployment from the shared key to signed calls is a step-by-step list in
[UPGRADING.md](../UPGRADING.md#moving-from-the-shared-key-to-signed-calls).

### Under the AppHost

`Sigyll.AppHost` makes a key pair for each run and hands the private half to the portal (`Portal:CaCall:PrivateKey`,
a secret parameter) and the public half to the CA (`Ra:CallerKeys:0`), with `SignedCallsOnly` on both: no shared
key, and nothing kept between runs. Two apps started on their own with `dotnet run` still use the Development
shared key until a key is made on the page.

## What the portal asks the CA

- For an API client the portal asks `POST /api/ra/issue-for-client` and `POST /api/ra/revoke-for-client`; a recipe
  run is `POST /api/ra/run-recipe-for-client`, which checks the offer again and answers with every certificate, or
  why one was not made
- **The RA API says what stands behind an order**: `POST /api/ra/issue` requires `route` (`request` or `acme`),
  `requesterRef` and `authorizedExchangePurposes` (an empty list for none), and `POST /api/ra/issue-for-client`
  requires `clientId`, `clientRef` and `authorizedExchangePurposes`; a request without them is refused.
  `POST /api/ra/run-recipe-for-client` requires the same three: a recipe says which certificates are made, but
  their names are the client's, so they are held to the same rule as an order's
- The CA keeps with each certificate that the portal asked for it and which API client it is for (from the order's
  `clientId`). `revoke-for-client` names the client and is refused for a certificate that is not that client's, and
  `revoke-by-exchange-purpose` skips one the portal did not ask for; an operator can revoke either
- **An order says which organization it is for** (`organizationId`, the portal's permanent `org_...` id for it), and
  the CA keeps it with the certificate. It is required as soon as `authorizedExchangePurposes` names any. A purpose is
  withdrawn from one organization, so `revoke-by-exchange-purpose` requires the id too, and skips a certificate on
  record for another organization. One with no organization on record (issued before the id was kept) is revoked on
  the portal's word; the answer (`revokedWithoutOrganization`) and the audit trail say which those were
- The RA API revokes any end-entity certificate by serial number, never a CA certificate. That an app revokes only
  its own is checked by the portal, which holds the records
- The CA that signs an order is decided by the trust domain's settings: see
  [Settings for orders from the portal](trust-domains.md#settings-for-orders-from-the-portal). With none chosen
  there, it is the only intermediate that can sign, or the only CA when there is no intermediate; where several
  could, the order is refused until one is chosen
- The CRL and issuer addresses are written by the issuance core, as for every other request: the issuing CA's
  [published addresses](crls-and-publishing.md#published-addresses), where the profile asks for them. No caller
  sends them. A profile that asks for an address the CA does not have is refused, not issued without it. The
  same holds for `POST /api/ra/issue` and for every certificate of a recipe

### The catalog

- Each of the three orders may carry `origin`: the id and sign-in name of the account answerable, and what the
  organization and the app are called. `POST /api/ra/parties` sends the names of all organizations, apps and
  people at once. The CA keeps the ids with the certificate and the names once
  ([Finding certificates and who asked for them](finding-certificates.md))
- The catalog (`GET /api/ra/catalog`) lists every end-entity profile and, on each trust domain, the ids of the
  ones it offers (`profileIds`). The portal asks it whether a pair is offered, for the request pages, grants,
  `GET /api/v1/profiles` and ACME alike. The CA checks again when it issues, so a pair it has stopped offering is
  refused even if the portal's copy of the catalog (kept for two minutes) still has it
- The catalog carries each trust domain's two API settings and each profile's validity
- The catalog also lists the recipes at least one enabled trust domain offers (`recipes`, each with its
  certificates) and, on each trust domain, the ids of the ones it offers (`recipeIds`)
