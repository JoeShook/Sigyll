# Sigyll Security Architecture

Sigyll is a Certificate Authority (CA) with a separate Registration Authority (RA). This page describes how it
protects the things a CA exists to protect: its signing keys, the integrity of what it issues and revokes, and
the record of who did what. For how these controls line up with the criteria CA audits use, see
[AUDIT-READINESS.md](AUDIT-READINESS.md). To report a vulnerability, see [SECURITY.md](../../SECURITY.md).

## Components

For the same parts drawn as a running service, with the people and programs that reach them, see
[ARCHITECTURE.md](ARCHITECTURE.md).

```
                 requesters                                  relying parties
                     |                                              |
                     v                                              v
   +------------------------------+                  +---------------------------+
   |  Sigyll.Portal  (RA)         |                  | publication point: a web  |
   |  passkey sign-in, requests,  |                  | server or bucket for AIA  |
   |  domain validation, RA queue |                  | certs and CRLs            |
   |  holds no CA keys            |                  +---------------------------+
   +------------------------------+                                ^
                     | RA API (mTLS or API key)                     | publishes
                     v                                              |
   +-------------------------------------------------------------------------+
   |  Sigyll  (CA)  - operator UI, issuance, revocation, CRLs, audit trail   |
   |  operators sign in (password + authenticator app, or passkey); roles    |
   +-------------------------------------------------------------------------+
          |                         |                           |
          v                         v                           v
   +-------------+      +------------------------+     +-------------------+
   | PostgreSQL  |      | Signing providers      |     | HashiCorp Vault   |
   | CA state,   |      | local keys, Vault      |     | Transit keys, KV  |
   | audit trail |      | Transit, GCP Cloud KMS |     | master key, KV    |
   | (Flyway)    |      +------------------------+     | certificate export|
   +-------------+                                     +-------------------+
```

| Component | Role | Trust |
|---|---|---|
| **Sigyll** (`Sigyll`, `Sigyll.Common`, `Sigyll.UI`) | The CA: operator UI, issuance, renewal, revocation, CRL generation, audit trail | Holds or controls the CA signing keys; operators only |
| **Sigyll.Portal** | The RA: requester accounts, certificate requests, http-01 domain validation, RA approval queue | Never holds CA keys; asks the CA to sign through the RA API |
| **Sigyll.Certificate.Server** | A lab tool that serves and lists what Sigyll publishes (AIA certificates, CDP CRLs) | Read-only; not part of a production deployment |
| **Signing providers** (`Sigyll.Vault`, `Sigyll.Gcp`) | Sign certificates and CRLs with keys held outside the application | Keys never leave Vault Transit or Cloud KMS |
| **PostgreSQL** | CA state and the audit trail | Schema owned by Flyway migrations, not the application |

## Separation of duties

**CA and RA are separate applications.** The RA vets requesters and requests; only the CA signs. The RA reaches
the CA through the endpoints under `/api/ra`, and acts as a system identity that holds two permissions.
`IssueFromRa` lets it ask for end-entity certificates. `RevokeFromRa` lets it revoke end-entity certificates that were
issued through it: for an API client only the ones issued to that client, and for an exchange purpose withdrawn from
an organization only the ones the CA has on record for that organization. A certificate from before the CA kept the
organization is revoked for a withdrawn purpose on the RA's word, and the audit trail says so. It can do nothing else.

**The RA signs every call it makes to the CA.** The portal holds a key pair of its own, EC P-256 (ES256) or
ML-DSA; the CA holds only the public half. A key is of one algorithm, kept with it when it is registered, and the
CA takes a token only when its algorithm is on the CA's list (`Ra:CallAlgorithms`) and is the very one its key was
registered with, so a key is never used under another. Each call carries a token made for that one request: it names the key, the CA it is
for, the method, the path and a SHA-256 hash of the body, is good for 60 seconds, and has an id the CA takes
once. The CA checks the signature against a key it knows, then the audience, the times (30 seconds of clock
difference allowed), the method, the path and the body as it arrived, and refuses an id it has seen. A token
lifted off the wire is therefore of no use for another request, and of no use for the same one twice. Nothing
that lets a caller in is shared between the two apps, and nothing in the CA's database or settings can sign a call.

- **The CA's side.** An Admin registers the portal's public key on the Portal Keys page by pasting it (a
  certificate the key signed itself, or a JSON Web Key). A key must say when it expires and that may be a year
  away at most; several keys can stand at once, so a key is replaced without a gap; a key is revoked on the same
  page and refused from the next call. Registering and revoking are in the audit trail, each call's key is in the
  server log, and the page shows when each key last signed. A deployment can name keys in its settings instead
  (`Ra:CallerKeys`).
- **The portal's side.** A portal admin makes the key on the CA Connection page. The private half is stored
  encrypted with the portal's data protection keys, like its sign-in key, and is never shown. The page gives the
  public half to copy, checks that the CA takes a call signed with it, and puts it in use; a new key waits beside
  the one in use until the admin switches to it.
- **What is remembered where.** The ids of the tokens a CA instance has taken are held in that instance's memory
  until they expire. With several CA instances, a captured token could be replayed once against each other
  instance within its 60 seconds, for the same method, path and body; a shared store would close that and is not
  built.
- **The shared key of earlier releases.** While `Ra:ApiKey` is still configured the CA also takes the
  `X-RA-ApiKey` header, compared in constant time, so a deployment moves over without a gap; outside Development
  Sigyll refuses to start with the published placeholder or a key shorter than 32 characters. Remove the setting,
  or set `Ra:SignedCallsOnly`, and only signed calls get in. The log says which of the two let each call in.

Client-certificate (mutual TLS) authentication for the RA API is not built: `Ra:UseMtls` exists, but nothing
issues the certificate or asks for it ([AUDIT-READINESS.md](AUDIT-READINESS.md)).

**Operators hold roles, and roles map to permissions in one place** (`Sigyll.Common/Security/SigyllRoles.cs`):

| Role | Permissions | Intent |
|---|---|---|
| Auditor | View | Read everything, change nothing |
| CaOperator | View, Operate | Issue, renew, revoke, import, publish CRLs, run jobs |
| Admin | View, Operate, Administer | Configuration, trust domains, moving CAs between them, profiles, operators, destructive actions |
| KeyCustodian | View, ExportKeys | Export private keys; Admin does **not** include this |

**KeyCustodian takes two independent Admins.** Whoever sets an account's sign-in can sign in as it, so operator
creation, role changes, password set and second-factor reset go through one service (`OperatorAccountService`), which
keeps for each account the Admins behind its sign-in (`OperatorCredentialSetters`, by account id) and refuses to let
one of them grant it KeyCustodian. An account that holds the role loses it, in the same database transaction, when an
Admin sets its password or resets its second factor.

- **A second Admin account is not a second Admin.** An Admin can make or take over another Admin account and act as
  both, so the Admins behind the acting account are copied to the account it sets up, and a grant is refused when the
  same Admin is behind the granting and the receiving side. The record keeps the ids of deleted Admins
- **An Admin who held KeyCustodian at the time is not counted in that comparison** (they still can't grant it to an
  account they set up): they had key export already. Without this nobody could ever grant it, as every account goes
  back to the first operator. It leaves one thing to do by hand: when you take KeyCustodian from an Admin you no longer
  trust, review the Admin accounts they created while they held it
- **What it can't see.** Accounts set up before version 1.87.0 have no record of who did it. Two people who agree to
  get around the rule can. So can someone with write access to the database or the deployment's configuration:
  `Auth:KeyCustodianRecovery:Email` grants the role at start-up while nobody holds it (`KeyCustodianRecovery.cs`),
  the way back when no independent Admin is left

An install with one Admin has no such separation: the first operator holds both roles. What it can and can't do is in
the [operator guide](guide/operators.md#an-install-with-one-admin).

**Every service call checks the caller.** Each public method on a service that touches the CA database demands a
permission, or carries an attribute stating why it needs none. A test (`ServiceBoundaryTests`) fails the build if
a new method does neither, so a page or endpoint can't reach CA data by forgetting a check.

## Key protection

| Where the key lives | How it is protected |
|---|---|
| **HashiCorp Vault Transit** | The CA key is generated in Vault and never leaves it; Sigyll sends a digest and gets a signature back |
| **Google Cloud KMS** | Same model, with Cloud KMS keys. Sigyll creates them in Cloud HSM (FIPS 140-2 Level 3) unless `GcpKms:ProtectionLevel` is `SOFTWARE`, and records each key's protection as Cloud KMS reports it |
| **PKCS #11 token (HSM)** | Keys are generated on the token as sensitive and never extractable, and every signature is made there, through the HSM vendor's PKCS #11 library (`Sigyll.Pkcs11`). A key is recorded as HSM-held only when `Pkcs11:HardwareProtected` is set, the token is not SoftHSM, and the key's attributes show it was made on the token and can never leave it. The token's user PIN comes from a secret store, never from appsettings |

A trust domain can require HSM-held CA keys (an Admin setting, audited). New roots and intermediates in it then need
an HSM key, checked against the signing provider's configuration before the key is made and against the key service's
answer after; CAs whose keys are held elsewhere can't issue or re-sign, though they still sign CRLs so existing
certificates keep a revocation status.
| **Local (PKCS #12 in the database)** | Each key's password is wrapped with a 256-bit master key (AES-GCM envelope encryption). The master key is read at startup from Vault KV through an AppRole with a read-only policy or, without Vault, from the deployment's secret store (`KeyProtection:MasterKey`); it is never stored in the database or in a settings file. Outside Development the CA does not start without one |

Keys signed remotely can't be exported at all. Exporting a local private key requires the KeyCustodian role, and
the export is written to the audit trail *before* the key is released: if the audit record can't be stored, the
key isn't returned.

The keys that protect sign-in cookies and anti-forgery tokens are not CA keys, but they decide who is signed in.
Both the CA and the portal keep them in their own database (`DataProtectionKeys`), so a restart or a second
instance reads the same keys and nobody is signed out. They are encrypted with the master key (AES-256-GCM); the
portal takes its own in `KeyProtection:MasterKey`, and encrypts its own signing keys (for its calls to the CA and to
a sign-in provider) with the keys it protects. Outside Development neither app starts without a master key. In
Development they start, store these keys as they are and say so in the log.

## Database sign-in

No connection string or database password is in the repository or the images. The AppHost hands each app its own, a
run on a developer's machine takes it from user secrets, and a deployment supplies it from its secret store. An app
without one stops at start-up. Outside Development it also stops when the connection string still has the default
password of earlier releases (compared by hash), or has no way to sign in to a server on another machine: no
password, `Passfile` or `SSL Certificate`. A server on the same machine may go without, because that is how a database
proxy beside the app is reached, which signs in as the app's own service account (`DatabaseConnection.cs`).

The settings for Development (`appsettings.Development.json`), with the demo sign-ins of a developer's machine, are
not published and so are in no image; the AppHost mounts the file into the container it runs.

## Operator authentication

Operators sign in with ASP.NET Core Identity: a password plus an authenticator app (time-based codes, RFC 6238, from
any authenticator app), or a passkey (WebAuthn/FIDO2). The CA has no self-registration; an Admin creates operator
accounts.

- **First sign-in on a new install.** When the database has no operators, start-up creates a *setup account* from
  `Auth:BootstrapAdmin:Email`/`Password`, like an HSM's default credential. It holds no roles and can reach one page,
  `/Account/Setup`, where it creates the first operator (Admin and KeyCustodian: nobody grants roles to themselves, and KeyCustodian takes a second Admin).
  The setup account is then retired for good: its password no longer signs in, whatever its lockout, so it can stay
  in the deployment's secrets. Retiring it is one conditional update, made before the operator is and undone with it if
  the operator is refused, so of two setup forms sent at the same moment one creates an operator and the other is told
  setup is complete. Both steps are in the audit trail (`BootstrapSetup.cs`). Installs whose first admin
  was created before this keep that account as it is.
- **A second factor is required.** Until an operator has an authenticator app or a passkey, every page sends them
  to set one up, and API calls are refused; they can't remove their last one (`OperatorMfa.cs`). Outside
  Development this can't be turned off.
- **A passkey must be unlocked to count.** User verification is required: the authenticator has to check the
  operator (PIN, password manager unlock, fingerprint) each time it signs, and a passkey used without that check is
  refused, both when it is added and at sign-in (`OperatorIdentityServices.cs`).
- **An authenticator code is accepted once.** The account keeps the time step of the last code accepted for it, and a
  code from that step or an earlier one is refused like a wrong code, at sign-in, when setting up the app and when
  confirming it's you. Of several requests with the same code at the same moment, one is accepted. The portal does
  the same for its own accounts (`SingleUseAuthenticatorTokenProvider.cs`).
- **Confirm before a key leaves or is destroyed.** Exporting a private key (P12 or PEM download, a Vault export or
  backup that includes keys, refreshing P12 files in Vault) and deleting anything that destroys one (a certificate
  holding its key, a key held remotely, an external request, a trust domain with certificates) need the operator to
  have confirmed it's them in the last 5 minutes, not only to be signed in: with their passkey, or a fresh
  authenticator code if they have no passkey. `/Account/Confirm` stamps the session, keeping its start; the services
  check it (`RecentVerification.cs`), so the download endpoints are covered too. A stolen session cookie can't take a
  key out or destroy one. Background jobs and machine clients are exempt. Each confirmation, and each refusal, is in
  the audit trail. The prompt that opens in place on the operator's page is `ConfirmItsYou.razor` (`Sigyll.UI`),
  with `KeyActionConfirmation`, `ConfirmInPlaceEndpoints` and `ConfirmationTickets` (`Sigyll`); a confirmation is
  recorded against its one-time ticket in the `OperatorConfirmations` table
  ([the operator's side](guide/audit-and-confirmation.md#confirm-its-you)).
- **Confirm before changing a second factor.** An operator who has a second factor confirms the same way before
  adding or removing a passkey, setting up or resetting the authenticator app, turning it off, or making new recovery
  codes. The pages check it, and so does the endpoint that starts a passkey's registration
  (`OperatorConfirmation.NeededToChangeFactorsAsync`), so a stolen session can't add a factor of its own and confirm
  with that. An operator with none yet sets up the first one without it. The authenticator's key is shown only until
  the app is turned on. The portal has no such check for its own accounts.
- **Lockout:** five failed passwords or codes in a row lock the account for 15 minutes.
- **Session limits:** a session ends after 30 minutes without activity and 8 hours after sign-in, however active
  (`Auth:Session`). The server enforces both, for requests and for open interactive pages; nothing is remembered
  between browser sessions, and there is no "remember this machine". The portal holds everyone who signs in to it to
  the same two limits, with its own `Auth:Session` settings (`PortalSession.cs`).
- **Admin recovery:** an Admin can unlock an account, or reset an operator's second factor when they lose it, which
  signs them out; both are recorded in the audit trail. A reset, or a password set by an Admin, also takes
  KeyCustodian away until another Admin grants it. A role change also ends the operator's open sessions.
  Every session is checked against its account once a minute (`Auth:Session:AccountCheckInterval`), so these, a
  changed password and a removed account take effect within that long on every request, downloads included. Sigyll
  does not start with an interval longer than half the idle timeout, which would never come round. An open page is
  checked as it opens and then as often (at least once a minute), its roles as well as its security stamp
  (`IdentityRevalidatingAuthenticationStateProvider.cs`). While a second factor is required, a request whose account
  is gone is signed out at once (`OperatorMfa.cs`).
- **What portal staff change goes by the role they have now, not the one their page was opened with.** Every change
  (a decision on a request, a revocation, a grant, an organization, an exchange purpose, an ACME binding credential,
  a staff role, a key or setting) reads the account's roles from the database by its id when it is asked for, in the
  service and not the page, and is refused when the role is gone. Approving and rejecting a request also name the
  role in the statement that claims the request, so one taken away a moment before still counts. The session must
  carry the role as well, which it does only with a second factor. Lists and settings are shown by the session's
  roles, so an open page can show them for up to a minute more (`StaffAuthority.cs`).
- **A code by email is a requester's factor only.** On the portal's own sign-in, a code is mailed at sign-in, and
  accepted, only for an account that turned codes by email on and is not staff. The sign-in manager holds the rule,
  whichever page asks (`EmailCodes.MaySignInAsync`, `PortalSignInManager.cs`).

- **An app is signed in only when the operator allows it.** Sigyll's status app signs in through the browser and
  gets a token that reads the status report and nothing else. An app on a device has no way to prove which program
  it is, so `/Account/AllowApp` shows the receiver's address and asks, every time: the answer is not remembered,
  since what would be stored names the client and not the receiver. The answer needs the page's anti-forgery token,
  and the page's content security policy lets its form end at that one receiver (`AppSignIn.cs`).

Download endpoints that return private keys require the KeyCustodian policy.

## Portal accounts

The portal takes registrations from anyone when it signs people in itself, so an account is not trusted until its
email address is proven (`EmailProof.cs`):

- An account with an unconfirmed address can't sign in with a password, a passkey or a provider, so it can't add
  anything to itself either, and it can't be given a staff role (`StaffService.cs`).
- Registering sets no password. Whatever credentials an unconfirmed account holds are removed before the address is
  marked confirmed; the owner of the address then sets a password through the password-reset page and token. Nothing
  makes a confirmed address unconfirmed, so "unconfirmed" also means "has never signed in" and no separate record
  is kept.
- An account that came from a provider that does not vouch for the address is confirmed only when the browser that
  opens the link has just signed in at that provider as the same person.
- A changed address needs both the link mailed to it and a session of the account that asked.
- A password reset removes a requester's passkeys. Staff keep theirs: a passkey is their second factor, and removing
  it would let whoever reads their mail set up a new one.

## Audit trail

Every CA operation and operator change is recorded in the `AuditEvents` table: issuance (with success or failure),
import, scans of the import folder, revocation with its reason, deletion, archiving, moves, CRL generation and import, private-key export,
Vault writes, request lifecycle, trust-domain deletion, and operator creation, role changes, password resets and
deletion. Each record holds the actor, whether it was a person or a scheduled job, the target (type, id, name,
subject, thumbprint, trust domain) and a detail line.

The table is **append-only in the database**, not just in the application: the database numbers each row, a trigger
stamps the time from the database clock and rejects every UPDATE, DELETE and TRUNCATE, and the application's write
role has those privileges revoked (`V8__audit_trail.sql` and `V42__audit_trail_identity.sql` in
`dist/AlloyDB/sigil/sigil/tables`; `V3` and `V27` for the portal's own trail).

The table's owner, or a superuser, could disable those triggers. So the schema belongs to the role that runs the
migrations, and the CA and the portal sign in as roles that own nothing. Each checks its role when it starts
(`Sigyll.ServiceDefaults/AuditTrailOwnership.cs`) and, outside Development, refuses to run as a superuser or as an
owner of the audit table, its schema or its trigger function. What this does not cover is a database administrator:
whoever holds the owner's or a superuser's account can change the record, and access to those is the deployment's to
control.

The table has no foreign keys, so records outlive the certificates they describe. Auditors
read them on the Audit Trail page, filtered by action, actor or certificate.

## Files on the server

No page takes a path to a single file on the server: files come in as uploads. Folder import (Admin) is the one place
an operator names a folder to read, and it is held to one import folder that the deployment names (`Import:Folder`;
off when unset). `ImportFolder` (`Sigyll.Common/Services`) makes the path full, compares its spelling with the import
folder before touching the file system, then follows every symbolic link and junction in it and compares again. The
service checks the path at the scan, at the import and for each folder and file inside, so nothing depends on the page.
What is outside is refused in the same words whether or not it exists. Every scan is recorded
(`import-folder.scanned`), a refused one included, and so is every import and every import that is turned away
(`tree.imported`). Whoever can write in the import folder decides what is in it, so give that right to nobody else.

The folders a trust domain publishes to are a separate setting; see [Publication](#publication).

## Certificate lifecycle integrity

- **Revocation** records the RFC 5280 reason code, regenerates the issuing CA's CRL, and keeps the serial in
  `CertificateRevocations`.
- **CRLs** carry monotonically increasing CRL numbers and are renewed by a scheduled job before `nextUpdate`.
- **Archive** retires a certificate and keeps it, and a revoked one stays on the CRL; hard delete is limited to
  Admins and recorded with whether Sigyll held its private key and where a remote key lived.
- **Revoke before delete.** An issued certificate that is neither revoked nor expired is not deleted, since its
  serial could not be revoked afterwards. A revoked one is deleted only once the CA's current CRL lists it (where
  the CA has a key here to sign one), and the newest CRL is not deleted while it alone records a revocation
  (`CertificateManagementService.DeleteAsync`). Deleting a childless CA, or a whole trust domain, is not held to this.
- **Moves between trust domains** are for Admins: a trust domain's rules decide what its CAs may issue. A CA moves
  with everything under it and never away from its issuer, so its own revocation always has a CRL to go on
  (`CertificateManagementService.MoveAsync`).
- **Renewal lineage** (`Version`, `RenewalOfId`) is kept across re-key and re-sign, and is only recorded when the
  subject is unchanged.

## Publication

Sigyll writes CA certificates (AIA) and CRLs (CDP) through its publishing providers, to a file system path or a
Google Cloud Storage bucket, and the operator serves them from a static web host. Relying parties fetch the exact
AIA and CDP URLs written into each certificate.

`Sigyll.Certificate.Server` is a lab tool for that role: it lists the published folders and serves only
`.cer`, `.crt`, `.crl`, `.p7c` and `.pem` files with their RFC 2585 media types, over GET and HEAD.

A trust domain's publishing folder is set by an Admin, but the folders it may point into are set by the deployment
(`Publishing:AllowedRoots`), so a database change alone can't make Sigyll write elsewhere. Published file names are
the CA's name and must be plain names that stay inside the folder (`PublishingPathPolicy`).

A publishing location can also be a Google Cloud Storage bucket, written `gs://bucket/prefix`, and it is held to
the same rule: the bucket and prefix must be listed in `Publishing:AllowedRoots`. Sigyll writes as the identity the
deployment runs as (Application Default Credentials), which needs no more than permission to create and replace
objects in that bucket. A CRL is stored with a five-minute cache lifetime, so a revocation is seen soon after it is
published. The hourly CRL job writes each CA's current CRL again on every run, so a file lost from the folder or
the bucket comes back.

Where a file goes under the publishing location follows the certificates. A CA's CRL is written to the path
its issued certificates name as their CRL distribution point, and its certificate to the path they name under
authority information access, for the addresses that are under the trust domain's base URL. A profile's
address templates therefore decide both what certificates say and where the files are written. A CA that has
issued nothing yet uses `crls/<CA name>.crl` and `certs/<CA name>.cer`. A path taken from a certificate is held
to the same rule as any other: plain folder and file names, inside the allowed location.

### Running the jobs from an outside scheduler

Sigyll runs its recurring jobs itself, checking every 30 seconds. Where the host only runs while it serves a
request, that check can't be relied on, so a deployment can turn on a job trigger (`Jobs:Trigger`) and have a
scheduler call `POST /api/jobs/run-due` on a timer. The call returns when the due jobs have finished.

The trigger is off unless configured. The caller sends an OpenID Connect identity token, and Sigyll checks its
signature against the issuer's published keys, its issuer, its audience (`Jobs:Trigger:Audience`) and that it
names the one allowed caller (`Subject` or a verified `Email`). The call carries no input: it can only start
what the schedules in the database say is due, and the jobs run as the same limited scheduler identity as
before. It signs nobody in.

## Outbound requests

The CA downloads AIA certificates and CRLs from URLs written in certificates, including imported ones, and the RA
portal fetches http-01 challenges from requesters' hosts and talks to the sign-in provider a portal admin enters.

**Safe download URLs (CA).** The CA downloads a CRL or a CA certificate only from an address that lies under a safe
download URL an Admin has listed (Safe download URLs in the menu, table `SafeDownloadUrls`). The list is empty
until an Admin adds to it, and with an empty list nothing is downloaded. An entry is a scheme, a host, a port and a
folder; an address is covered when host and port match and its path is in the folder. An https entry also covers
the http address of the same host, which is then fetched over https; an http entry covers http only. An address
with a user name, or with an encoded slash, backslash or dot in its path, is covered by nothing. Every download
goes through one class, `SafeDownloader` (`Sigyll.Common/Services/Downloads`): chain validation and "Validate
online", the TEFCA conformance check's reachability probe, and the check of a CA's published addresses. It follows
a redirect only to an address that is itself listed, three at most, reads no more than `OutboundFetch:MaxResponseBytes`
whether or not the server states a length, and gives up after five seconds. A refused address is reported as not
listed, with where to list it; it is never asked. Listing and removing a URL need the Admin role and are in the
audit trail (`safe-download-url.added`, `safe-download-url.removed`).

**Connection policy (CA and portal).** Under that, every such request goes through one policy
(`Sigyll.ServiceDefaults/OutboundFetch.cs`), checked when each connection is made, after DNS resolution and on every
redirect: link-local (cloud metadata), multicast and unspecified addresses are always refused; private, loopback and
carrier-grade NAT addresses, and ranges kept for documentation and other special purposes, are refused unless the
host is listed in `OutboundFetch:AllowedHosts`; an IPv6 address that stands for an IPv4 one (NAT64, 6to4) is judged
by that IPv4 address; responses are capped in size and redirects in number. A safe download URL does not lift this: a listed host that resolves to a
private address is still refused unless it is also an allowed host.

**The sign-in provider (portal).** Everything the portal asks an OpenID Connect provider for goes through the
connection policy: its discovery document, the keys and token address that document names, and any redirect, both when
an admin verifies an address and at each sign-in. The OpenID Connect handler's own back channel is built on the policy's
handler (`ProviderSignIn.AddProviderSignIn`), and the check on the Sign-in provider page and in System Status uses
the same one. A provider inside the network is reached only with its host in `OutboundFetch:AllowedHosts`, a
deployment setting no portal admin can change; the refusal names the host and the setting. The limits on response
size here are the OpenID Connect handler's own (10 MB), not `OutboundFetch:MaxResponseBytes`.

**Post-quantum key exchange on outbound connections (CA and portal).** With `Tls:PostQuantumOnly` set to true,
every TLS connection the process opens uses TLS 1.3 with a hybrid ML-KEM key exchange (X25519MLKEM768,
SecP256r1MLKEM768 or SecP384r1MLKEM1024), and a connection to a server that offers none of them fails. .NET has no
setting for key exchange groups, so on Linux the app points OpenSSL at a configuration of its own before anything
opens a connection (`Sigyll.Contracts/PostQuantumTls.cs`); it needs OpenSSL 3.5 or newer. That configuration covers
the whole process: there is no exception per host, and TLS connections the process accepts follow the same rule. An
`OPENSSL_CONF` already set by the deployment is left alone and only checked. On Windows and macOS the groups belong
to the operating system and the setting only checks. The check does not trust the configuration: the process opens a
TLS connection to itself, reads the versions and groups it offered, and with the setting on does not start unless
they are post-quantum only. The same reading is shown as "Outbound TLS" in the CA's System panel and the portal's
System status, whether the setting is on or off. The setting is off by default. It governs key exchange only;
servers are still authenticated with their classical certificates.

## Platform and web hardening

- **Containers** run as an unprivileged user (uid 1654), from base images pinned by digest.
- **Browser responses** carry `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a same-origin referrer and
  opener policy, a Permissions-Policy that disables camera, microphone, location, payment and USB, and HSTS for a
  year outside Development. Requests are redirected to HTTPS.
- **Content Security Policy** allows only the application's own scripts (`script-src 'self'`). The CA enforces it;
  the RA portal runs it report-only until its pages are checked. Violations are logged either way; each app's
  `SecurityHeaders:EnforceContentSecurityPolicy` setting picks the mode.
- **Errors** outside Development show a generic page with a request ID; exception details stay in the log.

## Secure development

Every push and pull request runs ([`.github/workflows`](../../.github/workflows)):

| Check | What it does |
|---|---|
| Build and test | Release build and the full test suite on Linux |
| Vulnerable packages | Fails on any direct or transitive NuGet package with a published advisory |
| CodeQL | Static analysis of the C# code with the security-extended queries; also weekly |
| Container scan | Builds the image, fails if it runs as root, and scans it with [Grype](https://github.com/anchore/grype); fails on high or critical vulnerabilities that have a fix |
| SBOM | A CycloneDX software bill of materials for each deployable application |
| Licences | Fails on a package without a permissive licence, and writes `THIRD-PARTY-NOTICES.txt` (each shipped package's licence, copyright and notice files) from what the applications publish; fails if a licence text can't be found. The image must contain it |
| SQL style | Every schema migration follows the Flyway style rules |

A release needs a person as well as a tag: the job that publishes runs in the GitHub environment `release`, which must
have a required reviewer, and pushes the very image the checks and the scan passed, attested by its digest
(`release.yml`; [Making a release](../../README.md#making-a-release)).

Every GitHub Action is pinned to a commit, workflow tokens are read-only except where CodeQL uploads results, and
Dependabot proposes
updates to NuGet packages, the Actions and the container base images every week.
