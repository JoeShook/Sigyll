# Upgrading Sigyll

What changes when a deployment moves to a newer version, newest first: the order to deploy the CA and the portal
in, settings that must exist, and what data from before becomes. The [operator guide](guide/README.md) says what
Sigyll does now; anything about how it used to behave is here.

Sigyll's version is shown in the System panel of the CA and on the portal's System Status page. Database changes
are Flyway migrations; see [dist/AlloyDB/README.md](../../dist/AlloyDB/README.md).
What changed for apps that call the portal's API is in the API's own
[changelog](portal-api/changelog.md).

## 1.87.5

- **Sigyll and the portal must sign in to PostgreSQL as a role that does not own their tables.** Outside Development
  neither starts as the owner of the audit trail's table, schema or trigger function, or as a superuser; the log
  names the role and why. In Development it is a warning. Why, and which role is which:
  [The app's database role](../../dist/AlloyDB/README.md#the-apps-database-role)
- **Where the migrations already run under an account of their own**, and each app's account is in `role_sigil_write`
  or `role_portal_write`, there is nothing to do but deploy. To check before deploying, connect as the app's account:
  this must answer `f`, `f`, `f`

  ```sql
  SELECT rolsuper, pg_has_role(session_user, c.relowner, 'MEMBER'), pg_has_role(session_user, n.nspowner, 'MEMBER')
  FROM pg_roles, pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE rolname = session_user AND n.nspname = 'sigil' AND c.relname = 'AuditEvents';   -- 'portal' for the portal
  ```

- **Where one role runs both Flyway and the apps**, as the standalone instructions had it (`sigil`), hand the tables
  over before starting the new version. In this order, in the `sigil` database and then in `portal`:
  1. Stop the CA and the portal
  2. As a superuser, connected to that database, give what the role owns to the role that will run Flyway from now
     on (here `postgres`): `REASSIGN OWNED BY sigil TO postgres;`
  3. As that role, grant the app's role what it needs. No password changes:
     `psql -h localhost -U postgres -d sigil -v ON_ERROR_STOP=1 -c "SET sigyll.app_role = 'sigil'" -f dist/AlloyDB/app_role.sql`
  4. Run Flyway as that role (`-user=postgres`), never again as `sigil`
  5. Start the CA and the portal, with the connection strings they had
- The database change of each (`V42` for the CA, `V27` for the portal) makes the database number the audit trail's
  rows, so an `INSERT` that names an `Id` is refused. The CA and the portal can be upgraded in either order
- **Under the AppHost** nothing is needed: on the next start it makes the roles `sigyll_app` and `sigyll_portal_app`,
  with passwords Aspire makes and keeps in the AppHost's user secrets, and leaves the PostgreSQL container as it is
- **The AppHost's Vault no longer has the root token `root-token`.** The next start revokes it; the container, its
  data and its init file are reused as they are. To sign in to that Vault yourself, use the `rootToken` in
  `%LOCALAPPDATA%\Sigyll\vault-vault-init.json`
  ([The Vault the AppHost runs](guide/signing-keys.md#the-vault-the-apphost-runs)). An AppHost of an earlier version
  running at the same time against the same Vault has to be restarted, and makes the old token again

## 1.86.1

- The CA and the portal can be upgraded in either order. Each has one database change, a new column on its accounts
  table, which must have run before the new version starts, as Flyway does; there is nothing else to do
- An authenticator app's code is accepted once. Someone who signs in and is asked for a code again within the same
  30 seconds waits for the app to show the next one

## 1.86.0

- The CA and the portal can be upgraded in either order; the database does not change
- **Export to Vault is https only.** An address that starts with `http://` can no longer be saved, and one saved
  before is refused when someone exports, with a message naming it. An Admin corrects it in Settings → Export to
  Vault
- **Only an Admin chooses a trust domain's Vault namespace**, the first one included. A trust domain that has none
  yet cannot be exported by anyone else until an Admin sets it in Settings or makes its first export
- **The Vault the AppHost runs answers over TLS only** (TLS 1.3, with the development certificate). On the first
  start the `vault-vault` container is made again; its data, unseal state and keys stay on the volume. Its address
  is now `https://localhost:8200` on this machine (the Vault UI too) and `https://vault.dev.internal:8200` from
  another container of the AppHost, which is what to enter as the export address when Sigyll runs in its
  container. Anything else on the machine that reads this Vault needs the https address

## 1.85.1

- The CA and the portal can be upgraded in either order; the database does not change
- A portal request whose domain check passed more than 7 days ago and that was not issued yet has its name checked
  again before it is issued
- A host that resolves to an address from a documentation, benchmarking or other special-purpose range is refused like
  a private one. Where a test network uses such addresses, list the host in `OutboundFetch:AllowedHosts`

## 1.85.0

- **Upgrade the portal first.** The CA keeps with each certificate that the portal asked for it and which API
  client it is for. An older CA takes what the new portal sends, but the new CA refuses the orders, renewals,
  recipe runs and revocations for API clients of a portal that sends no `clientId`
- The database change marks the certificates issued before from the audit trail, and a certificate an older CA
  issues while the upgrade takes over is marked the same way when the portal asks to revoke it
- **`Portal:PublicUrl` must be set.** Outside Development the portal does not start without it. Where only
  `ApiAccess:Issuer` is set, that address is used. See
  [The portal's own address](guide/portal-staff.md#the-portals-own-address)

## 1.83.0

- In a trust domain that follows TEFCA, two more rules hold on every route, an operator's own order included: a
  code in a name must be on TEFCA's list, and a client certificate must carry an exchange purpose in at least one
  URI name. See [TEFCA](guide/trust-domains.md#tefca)

## 1.82.1

- A certificate issued in a trust domain that follows TEFCA is checked against the TEFCA certificate rules straight
  after issuance, whatever its profile is called. Until 1.82.1 that check went by a profile name containing "TEFCA"

## 1.82.0

Frameworks on a trust domain (see [Frameworks](guide/trust-domains.md#frameworks)).

- **Upgrading to frameworks: the CA first, then the portal.** An older portal in front of the new CA checks more
  than it has to and the CA decides. A newer portal in front of an older CA is told of no framework: it hides
  exchange purposes, and withdrawing one finds no certificate to revoke. The database change drops a column the
  older CA reads, so the older CA stops working once it has run, and going back needs that column put back
- The configuration sections `ExchangePurposeSan` and `TefcaConformance` are gone and are ignored if still present.
  The query parameter that can also carry a purpose is TEFCA's one setting, kept per trust domain
- A trust domain that had "Names may carry an exchange purpose" on adopted TEFCA on upgrade, with no query
  parameter: set it again in the editor if one was configured
- A trust domain export from before frameworks is still imported: see
  [ARCHITECTURE.md](ARCHITECTURE.md#trust-frameworks), "Export and import"

## 1.80.0

Each entry of a recipe has an id of its own, and a run of some entries and a renewal go by it.

- From 1.80.0 the entry is asked for by its id, so renewing a recipe's certificate is `400` `issuance-refused`
  while only one of the portal and the CA is on 1.80.0 or later: whichever is upgraded first, renewing a recipe's
  certificate waits for the other. Full runs and certificates asked for on their own go on working
- A CA from before 1.80.0 cannot make some entries alone, so a run with `entryIds` is then `issuance-refused`; one
  without works as ever
- A recipe's certificate made before 1.80.0 has no entry id on record. It is found by its label when it is renewed;
  the one that replaces it has the id

## 1.77.0

- The subject of a requested certificate is vouched for: a request whose CSR subject is anything but empty, or one
  common name equal to a DNS name being validated, goes to the RA queue, and the CA refuses a CSR whose subject is
  not the one a reviewer approved. See
  [What is issued without review](guide/portal-requesters.md#what-is-issued-without-review)
- A CSR for a key the portal's own system cannot check is still taken

## 1.74.0

- The ACME server's certificate profile and trust domain are set by their ids, `Acme:ProfileId` and
  `Acme:TrustDomainId`. The settings were `Acme:ProfileName` and `Acme:TrustDomainName` before 1.74.0, and those
  are no longer read

## 1.70.0

Renewing one certificate through the portal's API.

- A portal from before 1.70.0 has no such call and answers `404` without a problem `code`
- A CA from before 1.70.0 cannot make one certificate of a recipe alone, so renewing a recipe's certificate is then
  `400` `issuance-refused` and nothing is issued
- A CA from before 1.70.0 says nothing of a recipe's `version`, `changedAt`, `issuer`, `recipeVersion` or
  `fingerprint`: they are then null
- For a certificate from before 1.70.0 the portal has no subject on record, so a renewal that sends none gets the
  subject the CA makes from the first name

## 1.61.0

The hash a CA signs with belongs to the CA
(see [The hash a CA signs with](guide/issuing-certificates.md#the-hash-a-ca-signs-with)).

- On upgrade, each CA that was already there is given, once at start-up, the hash its profiles used: where the
  profiles its trust domain offers for certificates a CA signs all named one hash, the CA keeps it; where they
  named different ones, or none, it gets the hash that goes with its key
- Each is recorded in the audit trail (`ca.signature-hash-set`), and the record says which profiles named which
  hash
- Until then a CRL was always signed with SHA-256

## 1.57.0

- Sigyll downloads CRLs and CA certificates only from safe download URLs. The list is empty by default, and with
  nothing listed nothing is downloaded. See
  [Safe download URLs](guide/crls-and-publishing.md#safe-download-urls)
- **Check the addresses** is on the Published addresses section of a CA's page

## 1.56.0

- Where a CRL goes, and the CRL and issuer addresses written into certificates, are the CA's own list of published
  addresses. What a CA from before gets as its first list is in
  [ARCHITECTURE.md](ARCHITECTURE.md#published-addresses-belong-to-the-ca)

## 1.54.0

- The rules for the issuing CA's state, a CSR's days and key size, the CRL and issuer addresses, and the last check
  of the finished certificate against its profile are decided in the issuance core for every route. Why
  certificates without addresses were possible before is in
  [ARCHITECTURE.md](ARCHITECTURE.md#why-certificates-without-addresses-were-possible-before)

## Moving from the shared key to signed calls

The portal signs each call to the CA with its own key
(see [The portal's connection to the CA](guide/portal-ca-connection.md)). Earlier releases used a shared key. To
move a deployment over:

1. Deploy both apps with the shared key still set. Nothing changes yet: the CA's log says `taken with the shared key`
2. Portal, CA Connection: *Make a key*, copy the certificate
3. CA, Portal Keys: paste it, name it, *Register*
4. Portal, CA Connection: *Verify*, then *Start using this key*. The CA's log now says `taken as a signed call`
5. Remove `Ra:ApiKey` from the CA and `Portal:RaApiKey` from the portal

## Earlier changes

These came with no version number in the notes they were taken from.

### Certificate profiles and trust domains

- **The keys a profile allows.** After an upgrade every profile allows exactly the key it had, and nothing else
  until an Admin ticks more. Before the list existed, a CSR or an API client's key was never compared with the
  profile, so an order that used another key than the profile's own is now refused until that key is ticked.
  **Profile check** lists certificates already issued whose key their profile does not allow
- **Merging profiles.** Nothing is merged on upgrade; an Admin decides
- **Ids in place of names.** The lists of earlier names that renamed trust domains and recipes used to answer to
  are gone (`V34__drop_former_names.sql`)
- **Profiles a trust domain offers.** Every trust domain that was already there was given every profile. A trust
  domain export from before trust domains had their own lists names none, and the trust domain then offers every
  profile, like a new one
- **One gate for every route.** The admin site now holds an end-entity certificate to the profile's validity days
  and refuses to issue in a disabled trust domain
- A trust domain was first called a community, and the Trust Domains page was called Certificate Explorer; its old
  `/explorer` address still opens it

### The portal and the RA API

- **The RA API says what stands behind an order.** A call without `route`, `requesterRef` and
  `authorizedExchangePurposes`, or for an API client without `clientId`, `clientRef` and
  `authorizedExchangePurposes`, is refused. A Subject Alternative Name of a type the CA does not know is refused on
  every route (it used to be read as a DNS name on one)
- **An app acts for an organization.** Before that setting nothing checked an app's names for exchange purposes at
  all
- **Organizations.** A row carried over from the older list of names that matched no trust domain authorizes
  nothing
- **Sign-in key.** A key made before sign-in keys had an expiry has no date and is marked so on the Sign-in
  Provider page
- **Session limits.** A session from before the limits does not say when it began and is over at the next request
- **API client keys.** Keys stored before expiry was required were given 30 days from the upgrade
  (`V12__api_key_expiry.sql`)

### Export to Vault

- The time each certificate was written to Vault was backfilled from each trust domain's last backup
