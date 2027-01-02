# Upgrading Sigyll

What changes when a deployment moves to a newer version, newest first: the order to deploy the CA and the portal
in, settings that must exist, and what data from before becomes. The [operator guide](guide/README.md) says what
Sigyll does now; anything about how it used to behave is here.

Sigyll's version is shown in the System panel of the CA and on the portal's System Status page. Database changes
are Flyway migrations; see [dist/AlloyDB/README.md](../../dist/AlloyDB/README.md).
What changed for apps that call the portal's API is in the API's own
[changelog](portal-api/changelog.md).

## 1.92.0

- No database change; the CA and the portal can be upgraded in either order
- The portal has an **All Certificates** page for staff: every certificate it had issued, searched by organization,
  person, app or what the certificate is. See [The portal for staff](guide/portal-staff.md#all-certificates)
- The CA's Certificates page shows the organization and the person in columns of their own

## 1.91.0

- Upgrade the CA's database and the CA first, then the portal (sigil V45). A portal deployed before its CA keeps
  working: orders are issued, and the CA ignores the names until it is upgraded
- **The CA now keeps who asked for each certificate the portal orders**: the person answerable, beside the app
  and the organization it kept already, and what the app said of whom it asked for. See
  [Finding certificates and who asked for them](guide/finding-certificates.md)
- Certificates the portal asked for before this name no person. One issued to an app is shown with the app's
  owner; one from a request on the portal's pages is shown as "who is not on record", and the audit trail's entry
  for the order says who asked
- The portal sends the CA the names of its organizations, its apps, and the people who own an app, made a request
  or hold an ACME account, so the CA's database now holds those people's sign-in names
- Certificates issued earlier show the organization's and the app's names once the upgraded portal has been
  running for about a minute

## 1.90.0

- Upgrade the portal's database and the portal together (portal V30). The CA is not affected
- **The organization an app acts for is now chosen by its owner when the app is registered**, and not changed
  afterwards. Staff no longer set it: the editor on the API Clients page is gone and shows what was chosen
- An app that already acts for an organization keeps it, and **the account that owns it is made a member of that
  organization** by the migration, unless it already is one. Look at the people of each organization afterwards:
  a member can also ask for certificates for the organization on the web pages
- An app is now refused when its organization is disabled or its owner is no longer one of the organization's
  people, in every trust domain
- **In a trust domain that follows TEFCA, check before upgrading** that each app that orders there acts for an
  organization and that the organization is authorized for that trust domain on the Organizations page. Without
  the first the app is refused (`organization-required`) and has to be registered again; without the second it is
  refused (`organization-not-authorized`) until staff authorize the organization. The API Clients page marks such
  apps after the upgrade
- The audit action `api-client.organization-changed` is no longer written; entries from before stay

## 1.89.0

- Upgrade the CA's database before the CA: a CA certificate now records the certificate profile it was made with
  (`CaCertificates.ProfileId`, sigil V44). The portal is not affected
- CA certificates made before this show "Not on record" for their profile; issued certificates have always
  recorded theirs and show it straight away
- A CA certificate made from a profile now counts as a use of it: such a profile is moved to another, not deleted
- An export carries each CA certificate's profile; an export made before imports as it did
- "Confirm it's you" with a passkey kept in a password manager's browser extension now works from the prompt;
  before, the extension's box could not be clicked until the prompt was cancelled

## 1.88.0

- Upgrade the portal's database and the portal together: the list of an organization's domains moves from one
  column of `Organizations`, which is dropped, to a table of its own (`OrganizationDomains`, portal V29). A portal
  from before cannot read organizations once the database is upgraded
- Each domain in an old list becomes a row in lower case, without a wildcard; nothing is lost, and the CA is not
  affected
- Staff now keep an organization's domains on the Organizations page

## 1.87.9

- The CA and the portal can be upgraded in either order; the database does not change
- A revoked CA certificate can no longer be deleted until its issuer's current CRL lists it (where Sigyll makes that
  CRL). Generate the issuer's CRL first
- A request that failed because the CA could not be reached now says only that; the cause is in the portal's log
- The portal's audit trail takes at most 20 refused ACME orders an hour for one ACME account
  (`Acme__MaxRefusalRecordsPerAccountPerHour`); further ones are refused the same way and go to the log

## 1.87.8

- The CA and the portal can be upgraded in either order; the database does not change
- The folder browser beside a trust domain's publishing path now opens at the folders named in
  `Publishing:AllowedRoots` and stays inside them. Nothing to set

## 1.87.7

- The CA and the portal can be upgraded in either order; the database does not change
- **Folder import is off until the CA is given an import folder.** To keep using the Import page, set `Import__Folder`
  on the CA to the full path of one folder kept for imports, move what is to be imported there, and restart. A path
  outside that folder is refused. Dropping files on the Trust Domains page needs no setting
- **CSR from File takes an upload only.** The box for a file path on the server is gone
- **A portal whose sign-in provider is at a private or loopback address** must list the provider's host before the
  upgrade, or nobody can sign in through it: `OutboundFetch__AllowedHosts__0` = `accounts.internal.example`, and
  the next number for each further host (one that serves its keys or tokens under another name, say). A number already
  used in that list must not be used again. If it was missed, set it and restart the portal; until then the
  emergency sign-in is the way in, opened with `Auth__Provider__EmergencyAdminSignIn` = `true`
- A portal whose provider is at a public address has nothing to do, with one exception: the portal now connects to the
  provider directly and no longer uses a proxy set with `HTTPS_PROXY`. Its network must let it reach the provider
- Under the AppHost there is nothing to do for sign-in. For folder import, set `Sigyll:ImportFolder` in the AppHost's
  user secrets

## 1.87.6

- **Upgrade the portal first, then the CA**, each after its own database script (portal `V28`, CA `V43`). An older CA
  takes everything the new portal sends. An older portal against the new CA has an order refused when the subscriber
  is authorized for any exchange purpose ("does not say which organization they are authorized for"), and cannot
  revoke by exchange purpose; both work again once the portal is upgraded. Nothing is issued or revoked wrongly meanwhile
- **The CA keeps with each certificate which organization of the portal it is for**, by a permanent id each
  organization is given (`org_...`), and an exchange purpose withdrawn from one organization no longer revokes a
  certificate the CA has on record for another. Certificates issued before both apps are upgraded have none on
  record: they are revoked on the portal's word, as before, and the answer and both audit trails say which they were
- **Revoking for a withdrawn exchange purpose now covers the certificates of the organization's apps**, by order,
  renewal and recipe; before, it covered only what people had asked for on the web pages. **After upgrading, look at
  the purposes withdrawn before**: enter each code again under "Revoke certificates carrying" on the Exchange
  Purposes page and revoke what is found
- The portal's script fills in which organization each app's certificate is for from the audit trail. Where that does
  not say, the certificate counts for the organization its app acts for now
- **An ACME client gets a fixed sentence and an ACME error type for each kind of refusal**, no longer the CA's own
  words; those are in the portal's audit trail as `acme.certificate-refused`. Until the CA is upgraded too, every
  order it refuses is `serverInternal` to the client. Orders refused before the upgrade keep the error they have. See
  [the ACME server](guide/acme.md#what-a-client-is-told-and-what-staff-see)
- **Two setup forms sent at the same moment on a new install create one operator, not two.** Nothing to do. If an
  install was set up by more than one person at once, look on the Operators page for a first operator nobody knows
- **A staff role taken away in the portal stops counting at once** for approving, rejecting, revoking and every other
  change, also on a page the person has open. Nothing to do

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
  3. As that role, grant the app's role what it needs. Its password stays as it is:
     `psql -h localhost -U postgres -d sigil -v ON_ERROR_STOP=1 -c "SET sigyll.app_role = 'sigil'" -f dist/AlloyDB/app_role.sql`
  4. Run Flyway as that role (`-user=postgres`), never again as `sigil`
  5. Start the CA and the portal, each with its own connection string, which still signs in as `sigil`. If that role
     still has the default password of earlier releases, change it first, as [1.87.4](#1874) says
- The database change of each (`V42` for the CA, `V27` for the portal) makes the database number the audit trail's
  rows, so an `INSERT` that names an `Id` is refused. The CA and the portal can be upgraded in either order
- **Under the AppHost** nothing is needed: on the next start it makes the roles `sigyll_app` and `sigyll_portal_app`,
  with passwords Aspire makes and keeps in the AppHost's user secrets, and leaves the PostgreSQL container as it is
- **The AppHost's Vault no longer has the root token `root-token`.** The next start revokes it; the container, its
  data and its init file are reused as they are. To sign in to that Vault yourself, use the `rootToken` in
  `%LOCALAPPDATA%\Sigyll\vault-vault-init.json`
  ([The Vault the AppHost runs](guide/signing-keys.md#the-vault-the-apphost-runs)). An AppHost of an earlier version
  running at the same time against the same Vault has to be restarted, and makes the old token again

## 1.87.4

- The CA and the portal can be upgraded in either order; the database does not change. Before starting the new
  version, in this order:
  1. **Set each app's connection string**, where that is not done already: `ConnectionStrings__SigyllDb` for the CA,
     `ConnectionStrings__PortalDb` for the portal. The settings files no longer hold one to fall back on, and an app
     without one stops at start-up and says so
  2. **If the database user still has the default password of earlier releases, change it**, in PostgreSQL and then in
     the connection string. That password was public; outside Development an app that is given it stops at start-up
  3. A connection string to a server on another machine needs a password, a `Passfile` or an `SSL Certificate` in it;
     a password in the `PGPASSWORD` variable or a default password file alone is not looked at. One to a server on the
     same machine, such as a database proxy that signs in with a service account, may go without
  4. **Give each app a master key**, where it has none: base64 of 32 random bytes (`openssl rand -base64 32`), a
     different one for each app, in the deployment's secret store and handed over as `KeyProtection__MasterKey`. The CA
     can take its key from Vault instead (`Vault__KeyProtectionPath`). Outside Development neither app starts without
     one. Never replace a key that is already set: what it encrypted could not be read again
- **An app that had no master key before** stored these in plain text. At its first start with one, the CA encrypts the
  passwords of its private keys. The keys behind sign-in cookies that either app already has stay as they are and keep
  working; those made from then on are encrypted. Database backups from before still hold the plain text
- **Running from source without the AppHost**: set the connection string once in user secrets, as the
  [README](../../README.md#3-run-sigyll-standalone) shows. Under the AppHost nothing changes
- The images and `dotnet publish` no longer include `appsettings.Development.json`. An image run as Development by
  hand needs that file mounted at `/app/appsettings.Development.json`, as the AppHost does

## 1.87.3

- The CA and the portal can be upgraded in either order; the database does not change
- **Operators confirm it's them before changing their own second factors** (passkeys, authenticator app, recovery
  codes), with a factor they already have. A recovery code signs in but does not confirm, so an operator who has
  lost their phone or passkey needs another Admin to reset their second factor. Have at least two Admins
- The CA does not start when `Auth:Session:AccountCheckInterval` is negative or longer than half of
  `Auth:Session:IdleTimeout`. The defaults, one minute and 30 minutes, are fine
- **Portal staff can't sign in with a code by email.** Someone given a staff role from now on has it turned off with
  the role. Staff who still have it on from before can't use the portal's own sign-in: a portal admin takes the role
  away and gives it again on the Staff page, and their next sign-in asks for an authenticator app or a passkey. If
  that is the only portal admin, they set up an authenticator app or a passkey before the upgrade. Sign-in through a
  sign-in provider is not affected

## 1.87.2

- The CA and the portal can be upgraded in either order; the database does not change. Until the portal is upgraded
  too, an app is told `issuance-refused` where the new portal says `name-type-not-allowed`
- **Only an Admin moves a CA or a certificate between trust domains.** A CaOperator could before. A CA takes every
  CA under it along, and a CA that another CA issued moves only to a trust domain that has its issuer. Before, it
  moved alone and was cut off from its issuer; moving such a CA to the trust domain its issuer is in joins them again
- **A certificate carries only the types of name its profile lists**, on every route. A profile that lists none
  still takes any type. Before upgrading, look at what is issued from each profile that lists types: one whose
  certificates carry another type as well needs that type checked (each checked type is then required), or a
  profile of its own. After upgrading, the Profile check page lists the certificates already issued that carry a
  type their profile does not list; those stay valid, and renewing one is refused until its profile takes the type
- An NPI beside the URI names, which TEFCA makes optional, is taken without being listed only in a trust domain that
  adopted the TEFCA framework. Where certificates with an NPI are issued from a TEFCA profile and the trust domain
  has not adopted TEFCA, adopt it, or use a profile that lists NPI
- **A certificate that is neither revoked nor expired cannot be deleted.** Revoke it first, or archive it to take
  it out of the tree

## 1.87.1

- The CA and the portal can be upgraded in either order; the database does not change
- **Registering on the portal asks for an email address only.** The person chooses a password after following the
  mailed link. An account registered before and not confirmed yet loses its password when it is confirmed, and its
  owner chooses a new one
- Accounts confirmed before keep what they have. Someone who doubts theirs resets the password, which now removes a
  requester's passkeys too; staff keep theirs and are shown them
- A staff role can no longer be given to an account whose address is not confirmed. A role given to one before stays:
  look through the Staff page
- The link that confirms a changed address works only in a browser signed in to the account that asked for it
- **The status app's sign-in asks the operator first**, each time the app is signed in. An app signed in already
  stays signed in. The app itself needs no new version

## 1.87.0

- The CA and the portal can be upgraded in either order. The CA has one database change, a new table, which must have
  run before the new version starts, as Flyway does; the portal's database does not change
- **KeyCustodian takes two Admins.** The Admin who created an account, set its password or reset its second factor
  can't grant it KeyCustodian, and a new operator can't be created with it. See
  [Operators and roles](guide/operators.md#keycustodian-takes-two-admins)
- **Nothing changes for operators who hold KeyCustodian now**, until an Admin sets their password or resets their
  second factor: they then lose it, and another Admin has to grant it again
- Sigyll does not know who set up the accounts it already has, so for those any Admin but the operator themselves can
  grant it. Check who is Admin and who is KeyCustodian on the Operators page after the upgrade
- With one or two Admins, read [An install with one Admin](guide/operators.md#an-install-with-one-admin) before
  resetting anyone's sign-in
- **Start-up no longer gives KeyCustodian to the account in `Auth:BootstrapAdmin:Email`** when nobody holds it. A new
  install's first operator still gets it at setup. Where nobody holds it and nobody can grant it, name an Admin in
  `Auth:KeyCustodianRecovery:Email`, restart, and remove the setting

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
