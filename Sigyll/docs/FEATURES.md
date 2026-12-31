# Sigyll — Implemented Features

**Stack**: .NET 10, Blazor Server (InteractiveServer), FluentUI v5, PostgreSQL, BouncyCastle, Serilog, Aspire
**Location**: `examples/CA/` in udap-dotnet repo (see Architecture section for full project structure)

---

## Phase 1: Foundation (Complete)

### Trust Domains
- A trust domain (first called a community) is an independent PKI namespace with its own CA tree
- The **Trust Domains** page (`/trust-domains`) holds them all: each trust domain is the top node of a tree of its
  CAs, certificates and CRLs. The page was called Certificate Explorer; its old `/explorer` address still opens it
- The trust domain picker in the page header switches between them. **Add Trust Domain**, next to
  **New Root CA**, creates one (Admin role) and selects it; it is there with no trust domain selected, which is how
  the first one is made
- The selected trust domain is the top node of the tree, with its root CAs under it. Selecting it shows its settings
  in the details panel: name, description, CRL validity, enabled, the certificate server base URLs with their
  publishing paths, whether CA keys must be held in an HSM, the post-quantum chain policy, and its root CA and total
  certificate counts. It is what the panel shows until a certificate or CRL is selected
- Its right-click menu: **Edit…** (name, description, CRL validity, base URLs and publishing paths with a folder
  browser, a list of the locations this deployment may publish to (click one to use it) and a **Test** button that
  writes a small file there, reads it back and removes it; a path outside those locations can't be saved; the HSM rule and the post-quantum chain policy; saving needs the Admin role), **Export…**,
  **Back up to Vault** (when full backup is on for it) and **Delete…** (Admin role; lists what goes with it, and
  asks the operator to confirm it's them first when it holds certificates). The details panel has Edit and Delete
  buttons too
- **Each trust domain has its own list of Certificate Profiles.** A certificate is issued in a trust domain only
  from a profile the trust domain offers: a root, an intermediate or an end-entity certificate, made by an operator
  or asked for by the portal. Anything else is refused with *Certificate Profile 'X' is not offered in Trust Domain
  'Y'. Add it in the trust domain's settings.* The list is narrowed, not built up: a new trust domain starts with
  every profile and a new profile is offered in every trust domain, so a trust domain issues from everything until
  an Admin unticks what it should not issue
- The list is in the trust domain's **Edit…** dialog, under **Certificate profiles offered in this trust domain**:
  a checklist grouped by certificate type (root CA, intermediate CA, end-entity client, end-entity server), each
  group with **Select all** and **Clear**. Saving needs the Admin role and adds `trust-domain.profiles-changed` to
  the audit trail, naming the profiles added and taken away. The Issue Certificate, New Root CA and Direct pair
  dialogs list only the trust domain's profiles
- `TrustDomainProfiles` (Sigyll.Common/Services) is the one place that answers whether a trust domain offers a
  profile; `CertificateIssuanceService` asks it for every certificate it makes or signs from a CSR. The rows are in
  `TrustDomainCertificateProfiles` (`V19__trust_domain_certificate_profiles.sql`, which gave every trust domain that
  was already there every profile)

### Trust Domains Page
- **Tree view** of the certificate authorities only: Trust Domain → Root CA → Intermediate CA. A tree with every certificate in it stops being readable at a few dozen
- **A CA's details hold what it issued**: its CRLs in one line (the latest two, earlier ones behind "N earlier"), then its certificates as a table with name, status and expiry. The table sorts by name or expiry, narrows to expiring, expired or revoked with one click, and has a search box once there are more than six. A name opens the certificate; right-click gives the menu
- **Searching shows what was asked for**: the filter above the tree lists the matching certificates, CAs and CRLs themselves, each with the CA it is under, in place of the tree; text in a CA's table search hides that CA's own details below the table until the box is cleared
- **A certificate or CRL shows the path to it** (trust domain / root / issuing CA) above its details; each step is a way back, and so is a click on the CA in the tree
- **Tree rows** mark only the exceptions: a valid CA carries no badge, an expired, expiring or revoked one does. A name is in the row's tooltip in full. A CA's row ends with how many certificates are under it and how many have expired (or, with none expired, are about to)
- **Detail panel** with draggable splitter (FluentSplitter) between tree and details; in a window narrower than 1100 pixels (a phone, or a window made small) the tree moves above the details as the window is resized, no taller than half the screen, and the page scrolls
- With no trust domain chosen, the page lists every trust domain with what it holds and whether anything in it needs attention; a row opens that trust domain
- Color-coded status badges: Valid, Expiring, Expired, Revoked, Untrusted
- CRL time status badges: Valid, Expiring Soon, Expired
- Collapsible tree items (InitiallyExpanded)

### Certificate Detail Panel
- **Action row**: the main action (Issue Certificate on a CA that can sign), the downloads, Copy Cert and Publish CRL stand in the row; everything else opens from **More**, grouped as Issue and renew, CRL and AIA, Export, Organize and Permanent, with Revoke and Delete last and coloured. The trust domain and CRL panels use the same menu
- General information: Subject, Issuer, Serial, Thumbprint, Validity, Algorithm, Key info, Private key status
- Subject Alternative Names display
- Chain validation with trust anchor detection
- Extension table with resizable columns (JS interop column drag)
- ASN.1 structure viewer (collapsible tree with OID friendly names)
- Operational/Trust Only badges based on private key availability

### Issuer Navigation
- Clickable link icon on the Issuer field to load issuer certificate details
- Issuer detail panel appears below the primary cert details with blue left border
- Chain walking: click issuer's issuer to navigate up the chain
- Issuer lookup via AKI → SKI matching with DN fallback
- **Tree highlighting** via JS shadow DOM styling:
  - Green highlight on selected cert's tree item
  - Blue highlight on issuer cert's tree item
  - Highlights target the `positioning-region` inside FluentTreeItem's shadow DOM
- Detail panel title bars color-coded to match tree highlights

### Certificate Import
- Drag & drop file upload (.pfx, .p12, .cer, .crt, .pem, .der, .crl)
- Folder upload with recursive file discovery (up to 500 files)
- **Auto-detection** of certificate role (Root CA, Intermediate CA, End-entity) via BasicConstraints
- PEM fallback for .cer files containing PEM text
- **Batch import** with role-detection pre-sort (Root → Intermediate → End-entity → CRL) and retry pass
- A PKCS #12 file that carries its issuing CA certificates brings them in too, without keys, so its certificate
  finds its issuer in a trust domain that doesn't hold the CAs yet
- Password dialog queue for PFX files
- Confirm import dialog with parsed cert preview
- **Chain matching** via AKI/SKI, with DN + BouncyCastle signature verification fallback
- **CA selection dialog** for unmatched/untrusted certs (for test harness scenarios)
- Duplicate detection and merge (public-only → PFX upgrade; a certificate whose key is in Vault Transit, KMS or an HSM keeps only that key)
- A CA's key in a file is refused where the trust domain requires CA keys held in an HSM; its certificate alone can come in

### CRL Handling
- CRL import, only for the CA whose key signed the CRL: that CA's next CRL continues from its number and keeps its revocations. A CRL that merely names the CA is refused
- CRL number tracking and next update dates
- A new CRL is numbered after the highest one already out: before signing, Sigyll reads the CRL at each place the
  CA publishes. When that CRL is signed by the same CA and is ahead of the stored one (a CA brought in from another
  system that kept publishing), the new CRL takes the next number after it and keeps its revocations. Publishing
  never puts an older CRL over a newer one, and leaves a location alone when it can't read what is there
- Where a CRL goes is the CA's own list of published addresses (1.56.0): the CRL is written at every CRL address
  on the list that lies under a publishing location of the trust domain, and the CA certificate at every
  certificate address. An address only old certificates carry stays on the list as "also published at", so it
  keeps being published after newer certificates name another. Nothing is written at a place no address names
- **Published addresses** on a CA's page: the CRL and certificate addresses, each marked "Written into
  certificates" or "Also published at", whether Sigyll writes the file there or someone else must, and whether a
  certificate in use names it; a copy button on each. An Admin edits the list (add, remove, change which are
  written, add the default layout); removing an address a certificate in use names asks first. Saving writes the
  CA certificate and current CRL at any new address Sigyll publishes to
- **Signature hash** on a CA's page (1.61.0): the hash the CA signs with belongs to the CA, so every certificate
  and CRL one CA signs uses the same one, whatever Certificate Profile a certificate came from. A CA with none
  chosen uses the hash that goes with its key (RSA and P-256: SHA-256, P-384: SHA-384, P-521: SHA-512); a
  post-quantum CA uses none. An Admin can choose SHA-256, SHA-384 or SHA-512 after a confirmation, and the change
  is in the audit trail (`ca.signature-hash-changed`); certificates and CRLs already signed stay as they are. A
  certificate that signs itself (a new root) uses the hash that goes with its own key. On upgrade, each CA that
  was already there is given, once at start-up, the hash its profiles used: where the profiles its trust domain
  offers for certificates a CA signs all named one hash, the CA keeps it; where they named different ones, or
  none, it gets the hash that goes with its key. Each is recorded (`ca.signature-hash-set`), and the record says
  which profiles named which hash. Until then a CRL was always signed with SHA-256. A trust domain export
  carries each CA's hash
- **Check the addresses** (1.57.0), on the same section: downloads each published address the way a relying party
  would and says what is there: this CA's certificate or a CRL it signed (with its next update), another file, no
  answer, or "Not on the safe list" for an address under no safe download URL, which is not asked. On demand;
  nothing is stored
- Revocation entry parsing with reason codes
- CRL detail panel with revoked certificate list

### Chain Validation
- Full chain validation with revocation checking
- **Safe download URLs** (1.57.0; `/admin/safe-downloads`, Admin): the only places Sigyll downloads CRLs and CA
  certificates from. Empty by default, and with nothing listed nothing is downloaded. An https URL also covers the
  http addresses of its host, which are then fetched over https. The page lists a URL from what is typed or with one
  click from a trust domain's base URL, removes one, copies one, and has a "Try an address" box that says whether
  an address is covered and how it would be fetched, without downloading. A chain whose CRL address is not covered
  says so and where to list it. Redirects are followed only to listed addresses; changes are in the audit trail
- **Online CRL resolution** via CDP (CRL Distribution Points) extension
- CRL downloads give up after 5 seconds and are reused for 5 minutes
- Pre-computed validation results during tree load (batch validation)
- On-demand revalidation button ("Revalidate" — uses stored CRLs from database)
- **Online-only validation** ("Validate Online" — resolves intermediates via AIA, CRLs via CDP only, no database CRLs)
  - Simulates external relying party behavior
  - Issuer resolution via AIA `caIssuers` OID (1.3.6.1.5.5.7.48.2)
  - "Issuer resolved via AIA" annotation in chain display
  - CRL check runs after issuer resolution (CRL signature verified against issuer's public key)
- CRL status indicators: CRL OK, Revoked, No CRL, CRL Expired, CRL Fetch Failed
- Downloaded CRL source URL display
- Key algorithm on each certificate in the chain, and a warning when a post-quantum certificate sits under a classical
  CA ([PQC-CHAINS.md](PQC-CHAINS.md)); the chain stays valid

### Download Endpoints
- `GET /api/ca/{id}/download/cer` — PEM-encoded CA certificate
- `GET /api/ca/{id}/download/p12` — CA certificate with private key (P12, `?chain=true` adds the issuing CA certificates)
- `GET /api/ca/{id}/download/pem` — PEM format (.pem extension)
- `GET /api/issued/{id}/download/cer` — PEM-encoded end-entity certificate
- `GET /api/issued/{id}/download/p12` — End-entity with private key (P12, `?chain=true` adds the issuing CA certificates)
- `GET /api/issued/{id}/download/pem` — PEM format (.pem extension)
- `GET /api/crl/{id}/download` — DER-encoded CRL
- The P12 download dialog takes an optional password for that one file (typed twice). Sigyll does not keep it and the stored key keeps its own password; left empty, the file opens with the stored password. The typed password never goes in an address: the file is built in the operator's session and handed to the browser. The audit record says which kind of password protected the file, never the password

### Key algorithm pickers
- A profile's **Key Algorithm** list says what each one is for ("ML-DSA: signing only (post-quantum)", "ML-KEM:
  encryption only, cannot sign (post-quantum)"), with the signing algorithms first and ML-KEM last. The CSR
  pickers show the same line under the selected algorithm
- A warning appears under the picker as soon as a post-quantum algorithm and the key usages disagree: ML-KEM with a
  signing usage or on a CA profile, or a signature algorithm with an encryption usage. RSA and elliptic-curve keys
  do both jobs and are never flagged

### What the host can do
- The **System** panel in the header shows the operating system, the .NET runtime, the cryptography library with
  its version (OpenSSL on Linux, Windows CNG on Windows), and whether the post-quantum algorithms work on this
  host. A profile refused as "not available here" is explained there
- The same panel shows the **Build** (the version from `Directory.Build.props`, the source commit the image was
  built from, and when it was compiled) and
  when the process **Started**, so a deployment can be confirmed from the page. A container image gets the commit
  from the `SOURCE_REVISION` build argument; without one it reads "local build"

### Telling instances apart
- The header shows the Sigyll icon beside the name
- **Instance label**: set `Instance:Label` (for example `GCP demo`) and the header shows it as a coloured pill
- **Phone-width screens**: at 640 px and narrower the header keeps to icons, the menu is hidden until the header's menu button opens it over the page, and closes when a link is followed or the page behind it is tapped; a wide table scrolls inside its card; and the status panel, settings panel and dialogs keep to the screen width
- **Status API**: `GET /api/status` returns the running version, whether the database is reachable, counts, each trust domain's health, the newest CRL of every CA (number, dates, overdue or not), certificates expiring or expired, and each job's last outcome. Read-only, needs the View permission, and carries no keys or certificate bodies
- **Sign-in for apps**: a Sigyll app signs an operator in through the system browser (OAuth 2.0 authorization code with PKCE, `/connect/authorize` and `/connect/token`) and is given a 15-minute access token and a refresh token. A token reads the status API and nothing else, whatever the operator's role, and only while the account can still sign in and still has the View permission. Codes and tokens are protected with the database-held sign-in keys, so they outlive a restart. `AppSignIn:Issuer` names the issuer when the sign-in page and the token endpoint are reached by different host names
- **Status app** (`Sigyll.Status.App`, .NET MAUI): shows the status report on Windows and Android, signing in through the system browser; it reads and does nothing else
  with a stripe along the top, so a deployed Sigyll can't be mistaken for a local one. `Instance:Color` is the
  colour, a hex value; left out, it is amber. With no label the header is plain

### Dashboard (Home Page)
- **What needs you**: the page opens with one line, "Nothing needs you today" or a count, followed by each thing
  that does: overdue CRLs, expired certificates, certificates expiring within 60 days, and a CRL that someone has
  to replace by hand within seven days. Each links to its list or trust domain. Under it, one sentence gives the
  number of trust domains, CAs, issued certificates and certificate profiles
- **CRL runway**: the next seven days, one line per trust domain. The bar ends when the trust domain's
  soonest-ending CRL stops being valid, and a diamond marks when the renewal job replaces it (24 hours before).
  A CA whose key Sigyll does not hold gets an amber bar and no diamond; a CRL already past its next update time
  gets a red striped bar. **Renew now** on a line signs and publishes a new CRL for every CA of that trust
  domain whose key Sigyll holds; it needs the Operate permission
- **Trust domain list**: one row per trust domain with its CA, certificate and CRL counts, anything expired,
  overdue or expiring, and a Healthy / Expiring / Action needed tag. The row opens the trust domain
- **Phone widths**: below 720 px the runway and the rows stack into one column
- **Expiring certificates table**: Certs within 60 days of expiry (not yet expired), sorted by NotAfter
- **Expired certificates table**: Most recent 20 expired certs
- **Expiry Warning (per certificate)**: a box in the certificate's details, on by default. Sigyll does not renew
  certificates by itself; the box only decides whether an expiring or expired certificate counts as a warning.
  Switched off, the certificate is listed under **Left to Expire** on the Dashboard, and its tree row and badge
  turn grey in place of red or orange (the stored flag is still named `AutoRenew`)
- **Overdue CRLs table**: CRLs past NextUpdate, sorted by days overdue
- **Revoked certificate count**
- **Deep-linking**: Clickable names navigate to `/trust-domains/{communityId}?thumbprint={thumbprint}` for auto-selection
- All tables filter out archived items

### Certificate Management
- **Rename**: Inline rename of certificate display name (pencil icon, Enter to save, Escape to cancel)
- **Archive** (soft-delete): Hides certificate/CRL from tree, preserves in database with `IsArchived` + `ArchivedAt` timestamp. A revoked certificate stays on its CA's CRL when it is archived
- **Permanent delete**: Full removal from database with cascade cleanup (CRLs, revocations)
  - Safety check: CAs with children or issued certs cannot be deleted until dependents are removed/moved
- **Move**: Relocate certificates between trust domains. A CA takes what it issued along; an end-entity certificate moves only to a trust domain that has a CA whose name and key issued it

### Pre-issuance Validation
- **CDP/AIA URL validation**: HEAD requests to verify endpoints are reachable (5s timeout)
- Warns about missing CDP/AIA when profile has them enabled
- Warns about unreachable endpoints with HTTP status or error details
- User can proceed anyway or cancel to fix URLs
- **Profile URL token expansion**: `{CAName}` replaced with issuing CA name in CDP/AIA URL templates

### Issuer Verification (Backend)
- **Signature verification guard** (`CertificateIssuanceService.VerifyIssuedBy`): BouncyCastle DN match + signature verification
- Validates before saving in: issuance, re-sign, manual CA assignment during import, and confirmed import
- Prevents certificates from being linked to a CA that didn't sign them

### UI
- Dark/light theme toggle (FluentUI theme service)
- **One frame in both themes**: the header and the side menu are ink navy; the page is light paper with white cards in the light theme, and deeper navy with raised cards in the dark theme
- **A person's own pages in the portal**: signed in, the home address (`/`) is theirs: what needs them (a request
  waiting on their domain proof, a certificate within 30 days of its end), their certificates in use, their requests
  under way, and for RA staff how many requests wait for review. Someone with nothing yet gets the three steps to a
  first certificate. **Certificates** (`/certificates`) lists every certificate issued to them, in use first, then
  expired or revoked, each with its certificate and chain downloads. A visitor still gets the page that says what
  Sigyll is, which stays at `/about` for anyone. The side menu is grouped: Home, Certificates and Requests for
  everyone, then For apps, Review (RA staff) and Administration (portal admins). The name in the header opens the
  account menu: account settings, the sign-in provider when one is in use, About, Sign out. Every page uses the same
  words for where a request stands (`RequestWording`); `RequesterOverviewService` reads the lists
- **Asking for a certificate starts from what is on offer** (`/requests/new`): every Certificate Profile in the CA's
  catalog, grouped by who it is for (a server; a client or an app), each with its description, how long it is valid,
  the names it takes and how it is issued (on domain proof, or after a reviewer approves). Choosing one opens the
  request for it (`/requests/new?profile=<the profile's id>`), which states what was chosen, with its certificate
  policy OIDs when it has any, and, when there is only one trust
  domain, states that too instead of asking. `Offering` (Sigyll.Portal/Services) puts a profile into these words.
  A profile is listed only when a trust domain offers it, and the request for it can be made only in the trust
  domains that do; a request for any other pair is not taken
- **The portal wears the same look**: the same fonts, ink frame, indigo accent and dark theme as the admin app (`Sigyll.Portal/wwwroot/css/look.css`); its account forms sit on a card; on a phone-width screen its menu opens from a header button, and the header keeps to icons. The offer to sign in with another service shows only when one is set up
- Collapsible navigation menu (FluentNavMenu)
- Draggable splitter between tree and detail panels
- Copyable toast notifications (icon-only copy button on error/warning toasts, 15s timeout)
- Communication toasts for success messages (5s timeout)
- **Loading indicator**: Progress ring with "Loading certificates..." shown during tree load
- **Deep-link auto-selection**: Thumbprint query parameter consumed once, then cleared from URL to prevent stale state

---

## Phase 2: Certificate Issuance & Profiles (Complete)

### Certificate Profiles
- CRUD page with FluentDataGrid + Add/Edit/Clone/Delete dialog
- **4 preset profiles** (seeded on startup, non-deletable):
  - Root CA (RSA-4096, 10yr, CertSign+CrlSign)
  - Intermediate CA (RSA-4096, 5yr, DigSig+CertSign+CrlSign, CDP+AIA)
  - UDAP Client (RSA-2048, 2yr, DigSig, TLS Client Auth EKU, CDP+AIA, URI SANs)
  - SSL Server (RSA-2048, 1yr, DigSig, TLS Server Auth EKU, CDP, DNS SANs)
  - mTLS Client (RSA-2048, 2yr, DigSig + KeyEncipherment, critical TLS Client Auth EKU, CDP+AIA, any SANs)
  - mTLS Server (RSA-2048, 2yr, DigSig + KeyEncipherment, critical TLS Server Auth EKU, CDP+AIA, DNS SANs)
- Clone preset profiles to customize
- Configurable fields:
  - General: Name, Description, Certificate Type, Validity Days
  - Keys: a default key (RSA 2048/3072/4096, ECDSA P-256/P-384/P-521, or a post-quantum parameter set), the
    other keys the profile allows. The hash a certificate is signed with is not the profile's: it is the
    issuing CA's (see "Signature hash" on a CA's page)
  - Extensions: Key Usage (checkbox flags), Key Usage criticality, BasicConstraints (CA + path length), BasicConstraints criticality
  - **EKU picker**: Checkboxes for 10 common OIDs with friendly names (TLS Client/Server Auth, Code Signing, S/MIME, etc.) plus custom OID text field
  - Distribution: CDP URL template, AIA URL template
  - SAN type hints: URI, DNS, Email, IP (guides issuance UI)

### The keys a profile allows
A profile says what a certificate is for (key usage, extended key usage, names, validity, policies). More than one
kind of key can serve that purpose, so a profile is not tied to one algorithm.
- A profile has a **default key**, the one Sigyll makes when nobody asks for another, and a list of **other keys
  allowed**. Keys go by the names API clients send: `RSA-2048`, `RSA-3072`, `RSA-4096`, `ECDSA-P256`, `ECDSA-P384`,
  `ECDSA-P521`, and a post-quantum parameter set by its own name (`ML-DSA-65`, `ML-KEM-1024`, `SLH-DSA-SHA2-128s`,
  a composite's id). The Certificate Profiles grid shows each profile's keys, the default in bold
- **Every way of issuing is held to the list** (`ProfileKeys`, called from `CertificateIssuanceService`): a key
  Sigyll makes on the Issue dialog, a requester's CSR, an API client's order with a CSR or with a key made by the
  CA, and a recipe's entry. A key not on the list is refused with the list in the message:
  `Certificate Profile 'UDAP Client' does not allow a ECDSA-P256 key. It allows: RSA-2048, ECDSA-P384.`
  The last check before a certificate is stored (`ProfileConformance`) looks at the key as well
- **Issue dialog**: when the chosen profile allows more than one key, a **Key** picker appears, on the default
- **One profile, one kind of certificate.** An ML-KEM key only encrypts, so a profile for it lists ML-KEM keys
  only; a key that signs has a profile of its own. A key that cannot do what the profile's key usages ask (ML-DSA
  with key encipherment, say) cannot be ticked. The form says so and the save is refused
- **After an upgrade** every profile allows exactly the key it had, and nothing else until an Admin ticks more.
  Before the list existed, a CSR or an API client's key was never compared with the profile, so an order that used
  another key than the profile's own is now refused until that key is ticked. **Profile check** lists certificates
  already issued whose key their profile does not allow
- A new install's general profiles start with a list: UDAP Client and SSL Server allow RSA 2048/3072/4096, ECDSA
  P-256/P-384 and ML-DSA-44/65/87; mTLS Client and mTLS Server, which ask for key encipherment, allow the RSA and
  ECDSA ones. TEFCA profiles keep RSA-2048 only
- A trust domain export carries each profile's list (`AllowedKeys`)

### Merging two profiles into one

Profiles that were made once per key ("Client (RSA)", "Client (ML-DSA-87)") can become one profile that allows
those keys. **Delete** on a profile's row (Admin only), then **Move to another profile**, does it:

- Choose the profile that stays, among those of the same certificate type. The dialog says what would move before
  anything does: issued certificates in the profile's history, recipe entries, the trust domains that offer it
  (and how many would newly offer the one that stays), and SAN lists the one that stays does not have yet.
- Two profiles that make different certificates are not merged, and the dialog lists what differs: certificate
  type, key usage and its criticality, extended key usage and its criticality, certificate policies, the CA flag,
  basic-constraints criticality and path length, SAN types, subject template, whether the CRL and issuer addresses
  are included, the two portal flags (issued without review, needs RA approval), and keys that sign against keys
  that only encrypt. A different validity alone can be accepted with a tick box; the one that stays keeps its own.
- A tick box, on by default, lets the one that stays also allow the keys the other allowed. Without it, a recipe
  entry that asks for such a key stops the merge, and earlier certificates with such a key show on Profile check.
- The profile that stays **answers to the other's id** from then on (table `CertificateProfileFormerNames`), and
  to any the other answered to. A grant, request, order, certificate or ACME setting that holds the merged
  profile's id goes on working and means the profile that stays. The merged profile's name is kept only as a
  record: another profile may take it, and a preset that was merged is not made again at start-up.
- **Ids.** A trust domain, a certificate profile and a recipe each get a public id when they are made (`td_`,
  `prof_`, `rcp_` and 32 hex digits; column `PublicId`). It never changes and is never given to another, and it
  shows with a copy button where each is edited. The catalogue the portal reads carries the ids, and everything
  in the portal (grants, requests, orders, certificates, ACME settings, organizations) refers to all three by id.
  The CA's API for the portal takes ids only: a call that names a trust domain, profile or recipe without its id
  is refused. A name is what people read, and a rename changes nothing else; the lists of earlier names that
  renamed trust domains and recipes used to answer to are gone (`V34__drop_former_names.sql`).
  Each entry of a recipe has an id of the same kind (`rce_`); see Recipes below.
- All of it happens in one save or not at all, and is in the audit trail (`certificate-profile.merged`) with the
  counts. The merged profile is removed, a preset included. Nothing is merged on upgrade; an Admin decides.

### Recipes
A recipe is a named set of test certificates Sigyll makes in one go for an API client of the portal, keys
included. Some can be wrong on purpose, to show software that should refuse them.
- **Recipes** (`/recipes`, under Certificate Profiles in the menu) lists them; an Admin makes, changes and deletes
  them. A recipe has a name, a description and up to 25 certificates. Each certificate has a label (lowercase
  letters, digits and hyphens: it names the P12, as `<label>.p12`), a description, an end-entity certificate
  profile, the key to make (the keys the CA makes for an API client that the entry's profile allows), how long it is
  valid (the profile's when left out) and at most one fault. A recipe is not saved with a key its profile does not
  allow, and a recipe whose profile was narrowed afterwards is not run: the run is refused before anything is issued
- Each certificate of a recipe is an entry with an id of its own (`rce_` and 32 hex digits,
  `CertificateRecipeEntries.PublicId`, `V36__recipe_entry_ids.sql`). It stays with the entry when anything about it
  is edited (label, order, profile, key, validity, fault, description) and is never given to another: one taken out
  and put back, even under the same label, is a new entry with a new id. The portal and its API clients refer to an
  entry by it; the label is what people read and what names the P12. The list has a button that copies it
- A run makes every entry, only those named by id (`entryIds`: in the recipe's order, named as in a full run), or one
  that replaces a certificate (`onlyEntryId`: under exactly the names sent). An id the recipe does not have stops
  the run before anything is made
- Faults are a list in code (`RecipeFault.All`); one more is one more entry there:

  | Fault | What the certificate is |
  |---|---|
  | `expired` | valid for its days, ending a day ago |
  | `revoked` | revoked straight after it is issued (reason cessationOfOperation), on the CA's next CRL |
  | `wrongName` | named for something other than what the client sent |
  | `untrusted` | signed by a CA made for this one certificate and thrown away, so nothing trusts it |

- The `untrusted` certificate is what its profile calls for in every way but its issuer: it goes through the same
  issuance rules as any other (the profile and trust domain, names, validity, extensions, and the last check
  against the profile), and only the signer differs. The throwaway CA is a self-signed root named
  `CN=Untrusted test CA <8 hex digits>, OU=Made for one test certificate and discarded, O=Not a certificate authority`,
  with a key of the same kind as the certificate's own (RSA of the same size, ECDSA on the same curve, the same
  ML-DSA; ECDSA P-384 for a key that cannot sign). The key is made in memory and discarded after the one
  signature; the root is never stored as a CA, never published and cannot sign again
  (`ThrowawayIssuer`). The run returns that root as the certificate's chain, and the P12 always holds it, whatever
  the trust domain's setting for roots
- Nothing is published for the throwaway CA, so where the profile puts a CRL address or an issuer address in the
  certificate, they are `http://untrusted-test-ca.invalid/crls/untrusted-test-ca.crl` and
  `http://untrusted-test-ca.invalid/certs/untrusted-test-ca.cer`: the extensions are present as on a good
  certificate, and `.invalid` is a reserved name that never resolves, so no one's server is asked
- The CA does not store the `untrusted` certificate among its issued certificates: it is not the CA's, and no
  CRL of the CA will ever list it. It cannot be revoked. The audit trail has it as `certificate.untrusted-made`
  (subject, serial number, the throwaway CA's name), beside the run's `recipe.run`

- Names: a certificate without a fault carries the subject alternative names the client sent, those of the types
  its profile names. A certificate with any fault carries those names with its label added, so its name says which
  certificate it is and nobody takes it for a good one: a URI gets a last path segment (`https://app.example.org/client/1`
  becomes `https://app.example.org/client/1/expired`), a DNS name a first label, an email address a `+label`
  (`RecipeEntryNames`). That is all `wrongName` does
- A recipe runs only in a trust domain that offers it. None is offered anywhere until an Admin ticks it under
  **Recipes offered in this trust domain** in the trust domain's settings, and the trust domain must also make keys
  for API clients. The CA checks both when a run arrives, and that the trust domain still offers each certificate's
  profile; a fault can be had no other way
- Everything that can be checked is checked before the first certificate is issued. If one still fails after
  that, the others are made and the answer says which failed
- A certificate profile a recipe uses cannot be deleted; the message names the recipe
- Tables `CertificateRecipes`, `CertificateRecipeEntries` and `TrustDomainCertificateRecipes`
  (`V20__certificate_recipes.sql`). Audit: `recipe.created`, `recipe.changed`, `recipe.deleted`,
  `trust-domain.recipes-changed`, `recipe.run`. A trust domain export does not carry recipes or which are offered
- Tests: `_tests/Sigyll.Signing.Tests/RecipeTests.cs`, `_tests/Sigyll.Integration.Tests/RecipesPostgresTests.cs`;
  the `untrusted` fault in `_tests/Sigyll.Signing.Tests/IssuanceRulesTests.cs` (the same extensions as a good
  certificate, the throwaway root as the chain and in the P12, nothing stored, RSA, ECDSA and ML-DSA)

### Certificate Issuance Engine (`CertificateIssuanceService`)
- **One gate for every route** (`IssuanceGate`, `Sigyll.Common/Services/Issuance`): an operator's order, a portal
  request, ACME, an API order, an API renewal and a recipe pass the same ordered rules before an end-entity
  certificate is signed. `Sigyll/docs/ARCHITECTURE.md` lists them. What changed for operators: the admin site now
  holds an end-entity certificate to the profile's validity days and refuses to issue in a disabled trust domain
- **Frameworks on a trust domain** (the "Frameworks" section of the trust domain editor; Admin only): a framework
  is the set of rules of one community, and its rules hold only in the trust domains that adopt it. A trust domain
  may adopt several; two that say they conflict cannot be adopted together. Saving the editor stores every change
  to the frameworks or, when one is refused, none. Adopting one, changing its settings and stopping are each
  audited (`trust-domain.framework-adopted`, `trust-domain.framework-settings-changed`,
  `trust-domain.framework-dropped`). The first framework is **TEFCA** (id `tefca`): where it is adopted, a URI
  name that carries an exchange purpose code is checked (never two that conflict; a subscriber only the codes its
  organization is authorized for). Since 1.83.0 two more rules hold there on every route, an operator's own order
  included: a code in a name must be on TEFCA's list (rule `exchange-purpose-listed`), and a client certificate
  must carry an exchange purpose in at least one URI name (rule `exchange-purpose-required`); a server
  certificate needs none. A recipe's wrong-on-purpose certificate keeps the purpose of the name sent, so it is
  held to the same rules. Where TEFCA is not adopted, such a name is issued as written and nothing reads the code.
  A certificate issued in a trust domain that follows TEFCA is also checked against the TEFCA certificate rules
  straight after issuance and the result is reported (never enforced), whatever its profile is called; until
  1.82.1 that check went by a profile name containing "TEFCA".
  Its one setting is the query parameter that can also carry a purpose, kept per trust domain; the configuration
  sections `ExchangePurposeSan` and `TefcaConformance` are gone and are ignored if still present. A trust domain
  that had "Names may carry an exchange purpose" on adopted TEFCA on upgrade, with no query parameter: set it
  again in the editor if one was configured. The catalogue lists each trust domain's `frameworks` with their
  settings, and a trust domain export carries them. A trust domain that adopted a framework this Sigyll does not
  know, or whose settings it cannot read, issues nothing until an Admin puts it right
- **A requester is told about exchange purposes before a request is sent**: for a client certificate in a trust
  domain that follows TEFCA, the request page says that a URI name must carry an exchange purpose and where in
  the name it goes. A request the CA would refuse for its names whoever approved it (no purpose on a client
  certificate, or a code TEFCA does not list) is refused when it is sent, with the CA's own words
  (`TefcaNames`, shared by the CA and the portal), and nothing is stored. A purpose the organization is not yet
  authorized for is still taken and flagged, since staff can authorize it
- **Staff authorize only the exchange purposes TEFCA lists**: on the Exchange Purposes page the code is chosen
  from TEFCA's list, less the ones the organization already has, and the service refuses any other. The CA
  issues for no other code, so such an authorization could never be used. A code recorded before can still be
  withdrawn
- **The portal shows exchange purposes only where they are used**: the Exchange Purposes page, its menu item, the
  exchange purposes of an organization and the organization an app acts for are shown while at least one enabled
  trust domain follows TEFCA. Otherwise the page says that none does. What staff recorded is kept and counts again
  once a trust domain adopts TEFCA
- **Upgrading to frameworks: the CA first, then the portal.** An older portal in front of the new CA checks more
  than it has to and the CA decides. A newer portal in front of an older CA is told of no framework: it hides
  exchange purposes, and withdrawing one finds no certificate to revoke. The database change drops a column the
  older CA reads, so the older CA stops working once it has run, and going back needs that column put back
- **The RA API says what stands behind an order**: `POST /api/ra/issue` requires `route` (`request` or `acme`),
  `requesterRef` and `authorizedExchangePurposes` (an empty list for none), and `POST /api/ra/issue-for-client`
  requires `clientId`, `clientRef` and `authorizedExchangePurposes`; a request without them is refused. A Subject Alternative
  Name of a type the CA does not know is refused on every route (it used to be read as a DNS name on one).
  `POST /api/ra/run-recipe-for-client` requires the same three: a recipe says which certificates are made, but
  their names are the client's, so they are held to the same rule as an order's
- **An app acts for an organization** (portal, API clients page, "Organization it acts for"; staff only, audited
  as `api-client.organization-changed`; `ApiClients.OrganizationId`, `V23__api_client_organization.sql`). On an
  order, a renewal and a recipe run the portal tells the CA the exchange purposes that organization is authorized
  for, while it is enabled. An app that acts for none is authorized for none, so in a trust domain that follows
  TEFCA a name of its that carries an exchange purpose is refused (`issuance-refused`, with the CA's reason). Until now nothing checked an app's names
  for exchange purposes at all
- **The subject of a requested certificate is vouched for** (1.77.0). The portal reads the subject from the CSR
  it stores, never from the request page, so what a reviewer is shown is what the CSR says. A request is issued
  without review only when the CSR's subject is empty or is one common name equal to a DNS name being validated;
  any other subject goes to the RA queue. On approval the portal sends the subject the reviewer saw
  (`approvedSubject`, required with `raApprovalRef`) and the CA refuses a CSR whose subject is another. The CA
  holds both rules itself, and also: a non-DNS name is refused where names stand on domain validation, and domain
  validation alone is enough only for a profile that allows issuing without review (which the ACME profile must
  therefore be)
- **A CSR for a key the portal's own system cannot check is still taken** (1.77.0), such as ML-DSA where the system's
  OpenSSL is older than 3.5: the portal reads its subject and names, and the CA checks its signature when it issues
- The audit entry of a certificate issued from a CSR names the route, who asked, and on whose word the names and
  exchange purposes were taken
- Located in `Sigyll.Common` for reuse by CLI/API consumers
- Uses .NET `CertificateRequest` API with BouncyCastle extension helpers
- **RSA + ECDSA** key generation
- Self-signed root CA creation
- CA-signed intermediate and end-entity certificate creation
- Extension building from profile: BasicConstraints, KeyUsage, SKI, AKI, EKU, CDP, AIA, SANs
- **Extension helpers** (`CertificateExtensionHelpers`): AddAuthorityKeyIdentifier, MakeCdp, BuildAiaExtension — extracted from Udap.PKI.Generator for reuse
- Serial numbers: `RandomNumberGenerator.GetBytes(16)`
- **Validity clamping**: NotAfter automatically clamped to issuing CA's NotAfter
- **Rules decided in the core** (1.54.0; drawing and reasons in [ARCHITECTURE.md](ARCHITECTURE.md#issuance)):
  - CRL and issuer addresses are the issuing CA's written addresses (1.56.0; `IssuanceAddressRules` reads
    `CaAddresses`). The profile says only whether a certificate carries them, and requests carry no address lists.
    A profile that includes an address the CA does not have is refused: "Certificate Profile '…' includes a CRL
    address, and CA '…' has no CRL address to write into certificates. Set one under Published addresses on the
    CA's page."
  - The issue dialog shows the addresses and does not take others. When the profile makes a CA, it shows where
    the new CA will publish (the default layout) and lets the operator change that before the CA exists
  - An issuing CA that is revoked, archived, disabled or expired cannot issue
  - A request with a CSR cannot ask for more days than the profile's validity, or for an end before its start, and
    an RSA key in a CSR must be at least 2048 bits
  - `ProfileConformance.Check` compares the finished certificate with its profile (basic constraints, key usage,
    extended key usage, policies, kinds of name, validity, CRL and issuer addresses, issuer) before it is stored
    or returned; a difference refuses issuance
- **Profile check page** (`/profile-check`, Certificate Profiles menu, View permission): the same check over the
  certificates already issued (`ProfileConformanceReportService`). Lists each one that differs with what differs,
  its trust domain, profile, issuing CA and serial (with a copy button), and links to the certificate. Read only.
  Certificates with no profile on record are counted, not checked
- Below it, **Certificates that name other addresses** (`CaAddressService.FindMismatchesAsync`): certificates in
  use whose CRL or issuer address is not the one their issuing CA writes now, with what each names and what the CA
  writes. An end-entity certificate says "Renew it". A CA certificate whose key and issuer's key are both held in
  P12 files has a **Re-sign** button (Operator): same key, subject, dates and extensions, a new serial number and
  the issuer's current addresses, after a confirmation that says what changes. The certificate is replaced in
  place and published over the old file
- Tests: `IssuanceRulesTests` (every way in gives the same extensions), `CaAddressesTests` (a CA's first
  addresses, changing them, where files go, re-signing), `IssuanceRulesPostgresTests` (the RA API and the table)
- PFX + PEM export and database storage

### Issue Certificate Flow (Trust Domains page)
- **"New Root CA"** button in the page header (self-signed, Root CA profiles only)
- **"Issue Certificate"** button on CA detail panel (visible when CA has private key)
- Issuance dialog with:
  - Profile selector (filtered by cert type, and to the profiles the trust domain offers)
  - Subject DN field
  - Display name field
  - Validity date pickers (auto-calculated from profile, clamped to issuer)
  - CDP/AIA URL fields (conditional on profile flags), filled with what the CA will write. Changing them sends an
    override that the audit trail records; leaving one empty that the profile includes is an error
  - Dynamic SAN entries (add/remove, type selector: URI/DNS/Email/IP)
  - PFX password
  - Profile summary showing key params
- Post-generation: toast with thumbprint, tree refresh

### Certificate Renewal

#### Re-key (New Key Pair)
- Available on all certificate types
- Creates new certificate with new key pair, new serial, new validity
- Pre-fills subject, name, and SANs from existing cert
- SAN parsing handles all formats: `URL=`, `DNS Name=`, `RFC822 Name=`, `IP Address=`, and DB storage format

#### Re-sign (Same Key, New Validity)
- Available on Root CA and Intermediate CA certs with private keys
- **Updates the existing entity in-place** — same DB row, all child relationships preserved
- Loads existing private key from PFX
- Builds new CertificateRequest with same public key
- Copies all extensions from original cert (preserves SKI, AKI, BasicConstraints, etc.)
- Signs with parent CA (or self-signs for roots)
- New serial number + new validity period
- The certificate it replaces keeps working until it expires, so it is kept (`SupersededCaCertificates`): revoking the
  CA puts the serial numbers of its unexpired earlier certificates on the issuer's CRL too, and an export takes them along
- Refused for a revoked CA, and when the parent CA is revoked, archived, disabled or expired
- Downstream certs continue to validate (AKI→SKI match unchanged)
- Validity clamped to parent CA's NotAfter

---

### Certificate Export
- **Copy Key**: Extracts private key as PKCS#8 PEM and copies to clipboard (equivalent to `openssl pkcs12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt`)
- **Copy Cert**: Extracts certificate as base64-encoded DER and copies to clipboard (for `x5c` JWT headers in UDAP registration/token requests)
- Both operations delegated to `CertificateExportService` in `Sigyll.Common`
- Security level enforcement: keys stored in HSM/Cloud KMS (`CertSecurityLevel != Software`) cannot be exported

### Export to Vault KV
- An Admin turns it on in **Settings** → Export to Vault (`/admin/settings/vault`): Vault address and KV v2 mount (default `secret`)
- Once on, the `.cer`, `.p12` and `.crl` buttons open a menu: **Download file** or **Export to Vault**
- Each trust domain exports under its own folder of the mount, its *namespace* (e.g. `team-a`). The first export
  asks for it (listing the folders the operator's token can see); after that only an Admin can change it in Settings
- The secret path mirrors the hierarchy, one secret per certificate:
  `<mount>/<namespace>/<trust domain>/<root CA>/…/<certificate>`. Names are made path-safe; an unrelated sibling
  with the same name gets the end of its serial number; a renewal keeps its predecessor's path
- Fields are named like the downloaded files (`name.cer`, `name.p12`, `name-chain.p12`, `CA name.crl`); a P12
  (PKCS #12, RFC 7292) is base64 with its key password beside it in `password`. Each export merges into the secret with check-and-set,
  so exporting the `.cer` keeps an earlier P12, and KV versions keep history
- The operator pastes their own Vault token (Vault UI → user menu → Copy token), so Vault's policies decide what
  they can write. Sigyll keeps it in memory for the browser session only and asks again when Vault refuses it
- Same rules as a download: P12 needs KeyCustodian; `.cer`/`.crl` need CaOperator or KeyCustodian
- `VaultExportService` (Sigyll.Common) + `VaultKvClient` (Sigyll.Vault); settings in `VaultExportSettings` and
  `TrustDomains.VaultNamespace` (Flyway V4)
- **Full backup of a trust domain**: an Admin turns it on per trust domain in Settings; the Trust Domains page then
  shows **Back up to Vault** for it. One run writes every certificate's `.cer` to the same secrets single exports
  use, plus each CA's latest CRL when *Include each CA's latest CRL* is ticked (off by default), and the P12 files
  when a KeyCustodian ticks *Include private keys* (optionally with the chain, as `name-chain.p12` below each root).
  Certificates
  whose key Sigyll doesn't hold (HSM, Vault Transit, KMS, CSR-issued) are backed up as `.cer` only; a renewal
  writes its newest generation. Secrets are written eight at a time, and a secret that already holds the same files
  is left alone (a P12 counts as the same when it opens with the same password and holds the same certificates and
  key, since each export encrypts it afresh). A failed secret is reported and the run carries on; a refused token
  stops it. Afterwards the dialog lists the secrets under the trust domain's folder that no certificate uses any
  more (deleted or moved certificates; a trust domain sharing the folder counts as using its own), each with a
  checkbox to delete it from Vault for good, all versions included, after a confirmation.
  Last backup time and operator show in Settings (`TrustDomains.VaultBackupEnabled`, Flyway V5)
- A CaOperator can leave a certificate out of the backup (certificate details, *Vault Backup*). It covers the whole
  renewal lineage, which shares one secret; leaving out a CA keeps what it issued (`VaultBackupExcluded`, Flyway V6)
- **Keeping Vault current**: Sigyll records when each certificate was written to Vault (`VaultExportedAt`, Flyway V7,
  backfilled from each trust domain's last backup). When one is renewed or rekeyed (a renewal keeps its first
  generation's path, even when renamed), the Trust Domains page shows a banner and, right after a change made there, opens
  **Update Vault**, asking for the token if the session has none. The update writes the new generation with the same
  kinds of files the secret holds (P12, chain P12, CRL) and removes the earlier generation's; refreshing P12 files
  needs KeyCustodian. Only for trust domains with full backup on, and not for certificates left out of it
- Exporting P12 files is for development and lab CAs: in production, keys stay in an HSM and only certificates
  leave the CA (Settings says so too)

### Export and Import Between Sigyll Instances
- **Export** in the Trust Domains page toolbar, or **Export…** on the trust domain's right-click menu, saves the
  selected trust domain as one zip; **Export…** on a CA's right-click menu saves that CA with everything under it
- To bring it in on another Sigyll, drop the zip on the Trust Domains page's **Import Certificate** zone, the
  same place a certificate file goes. A dialog shows what the file holds, asks for the password when it carries
  keys, and says why when the import is refused. A CA export goes into the trust domain that is open
- The zip holds `manifest.json`, each certificate as PEM and each CA's current CRL. The manifest carries the
  hierarchy, revocations, CRL numbers, the certificate profiles the certificates were issued from, and the trust
  domain's settings, with the names of the certificate profiles it offers. Certificates are tied together by
  thumbprint, never by row id
- Left behind: where the trust domain publishes, its Vault settings, replaced CRLs, DIDs and credentials
- **Private keys** go in only when the operator ticks *Include private keys*: that needs the KeyCustodian role and a
  recent passkey or authenticator confirmation. Each key file is encrypted with AES-256-GCM under a key derived
  from a password the operator types (PBKDF2-HMAC-SHA256, 600,000 iterations; the dialog warns under 12 characters) and is bound
  to its certificate's thumbprint. Sigyll does not keep the password; the manifest and certificates stay readable
- Keys held in Vault Transit, KMS or an HSM can't be exported. The manifest records which store and key each uses.
  The other Sigyll uses such a key only when it signs with that kind of store, finds the key there and the key is the
  certificate's; how well the key is protected comes from the store, not from the file. A key that isn't the
  certificate's stops the import. A certificate whose key is in a store the other Sigyll does not sign with comes
  without a key, and the import says so
- Deleting a certificate leaves its key in the key store while another certificate uses the same key
- A **trust domain** export is imported as a new trust domain (Admin role) and refused when one of that name exists.
  A **CA** export is added to a trust domain the operator picks; the CAs above it come as certificates only, and
  one that is already in that trust domain is used as it is. An operator may do that, but a file that creates
  certificate profiles or names keys in the key store needs the Admin role. A profile the profile editor would not
  accept stops the import
- An imported trust domain offers the certificate profiles its file names. A name with no profile here is left out
  and the import says so, without stopping. A file from before trust domains had their own lists names none, and
  the trust domain then offers every profile, like a new one
- Nothing is merged: a certificate already stored anywhere stops the import. The preview lists every reason before
  anything is written, and the whole file is stored in one save or not at all
- Audit actions `tree.exported` and `tree.imported`; an export with keys also records `key.exported`
- `TreeExportService`, `TreeImportService` and `TreeArchive` (Sigyll.Common/Services/Transfer)

### Confirm it's you
- Exporting or destroying a private key (a P12, a tree export or Vault export with keys, a delete) needs the operator's
  passkey, or a fresh authenticator code when they have no passkey, within the last 5 minutes
- The prompt opens on the page the operator is on, over whatever dialog is open, and the action carries on with
  everything they had entered. Nothing is loaded again, so a typed password or Vault token is not lost
- The browser sends the passkey or code with a one-time ticket the open page made. The session cookie is stamped, so
  downloads see it, and the confirmation is recorded against the ticket in the database (`OperatorConfirmations`)
  for that page to collect once: only the page that asked learns of it, and it works across instances
- Every attempt is in the audit trail (`operator.verified`), and wrong codes count towards lockout
- A page with no prompt falls back to the confirm page (`/Account/Confirm`), which returns to where the operator was
- `KeyActionConfirmation`, `ConfirmItsYou.razor` (Sigyll.UI), `ConfirmInPlaceEndpoints`, `ConfirmationTickets` (Sigyll)

### Audit Trail
- Every issuance (including re-sign and issuance from a CSR), import, revocation, archive, move and deletion of a
  certificate or CRL, every CRL generated or imported, every private-key export, every Vault export, backup, update
  and secret removal, external CA request creation, fulfilment and deletion, trust domain deletion, a change to
  the certificate profiles a trust domain offers, and every
  operator account change (created, deleted, roles changed, password set) adds a row to `AuditEvents`: who (operator
  or system job), what, which record (name, subject and thumbprint as they were), whether it worked, and details
  such as the revocation reason, export format or roles granted
- Append-only: a database trigger stamps each row's time and refuses updates, deletes and truncation for any user;
  hosted databases also revoke UPDATE/DELETE/TRUNCATE from the write role (`V8__audit_trail.sql`). No foreign keys,
  so the record outlives what it describes
- A private key is never handed over unrecorded: exports write their audit row first and fail if they can't
- **Audit Trail** page (`/audit`), readable by every role: filter by action, actor and certificate name, subject,
  thumbprint or detail; certificates still on the Trust Domains page link to it

### Renewal Validation
- **CDP/AIA URL change warning**: When renewing a certificate, if the selected profile would change CDP or AIA URLs compared to the original certificate, a warning banner appears in the issuance dialog listing each added/removed URL
- Business logic in `IssuanceValidator` (injected into `CertificateIssuanceService`), not in UI code-behind
- Warnings are advisory — user can proceed or adjust the profile

### UI Enhancements
- **Draggable dialog resize**: Issue Certificate and Profile Add/Edit dialogs have a resize handle on the right edge. Uses center-based mouse tracking and sets `--dialog-width` CSS variable to penetrate FluentDialog's shadow DOM
- Dialog min-width increased to 900px for better form layout

---

## Phase 5: Remote Signing & Aspire Orchestration (Complete)

### Signing Provider Architecture
- **`ISigningProvider` interface** in `Sigyll.Common` — pluggable signing abstraction
  - `GenerateKeyAsync` — creates key pair in the provider
  - `GetPublicKeyAsync` — retrieves public key for certificate building
  - `SignDataAsync` — signs TBS (to-be-signed) data
- **`SigningKeyReference`** record — identifies a key across provider boundaries (provider, keyId, algorithm, size)
- **`SigningProviderOptions`** — configuration-driven provider selection: `"local"`, `"vault-transit"`, or `"gcp-kms"`
- **`RemoteCertificateBuilder`** — BouncyCastle-based certificate assembly with async remote signing (avoids sync-over-async deadlock in Blazor Server)

### Signing Providers (Separate Projects)
- **`LocalSigningProvider`** (in `Sigyll.Common`) — in-memory RSA/ECDSA keys, default provider
- **`Sigyll.Vault.Transit`** — HashiCorp Vault Transit secrets engine
  - Private keys never leave Vault; signs via REST API
  - P1363→DER ECDSA signature format conversion
  - Key lifecycle: create, get public key, sign, delete
- **`Sigyll.Pkcs11`** — PKCS #11 tokens (HSMs; SoftHSM in development and CI)
  - Keys generated on the token as sensitive and never extractable; RSA (PKCS #1 v1.5) and ECDSA P-256/384/521
  - Configured by `Pkcs11:LibraryPath`, `Pkcs11:TokenLabel`, `Pkcs11:UserPin` (from a secret store) and
    `Pkcs11:HardwareProtected` (set only for a FIPS 140-3 HSM; SoftHSM is never recorded as hardware)
  - A Nitrokey HSM uses OpenSC's `opensc-pkcs11.dll`. The token is initialized once with `sc-hsm-tool`, not by Sigyll.
    On Windows, if that library is not in `C:\Program Files\OpenSC Project`, Sigyll points `OPENSC_CONF` at the
    `profiles` folder shipped beside it so OpenSC can create keys. `tools/opensc/run-hardware-tests.ps1` runs the
    opt-in tests against a token that already has a user PIN; with `-Replug` it runs the one test that needs the
    token removed and put back while it runs (`run-hardware-tests.sh` does the same on macOS and Linux).
    `docs/HSM-TESTING.md` lists every HSM test step and its guide; `tools/luna/README.md` covers a Luna Cloud HSM.
  - **PKCS #11 Terminal** (Admin, `/admin/pkcs11`): a command line onto the configured libraries (`Pkcs11:LibraryPath`
    and `Pkcs11:TerminalLibraries`) to list slots, tokens, mechanisms and objects, log in with a typed PIN, and run a
    self-test that signs with a temporary key and destroys it. It never initializes a token or sets a PIN; logins
    and self-tests are audited. See `docs/PKCS11-TERMINAL.md`.
- **`Sigyll.Gcp.Kms`** — Google Cloud KMS
  - Private keys never leave Cloud KMS; new keys are Cloud HSM keys unless `GcpKms:ProtectionLevel` is `SOFTWARE`
  - Records each key's protection level as Cloud KMS reports it (`CloudHsm` or `CloudKms`)
  - Uses Application Default Credentials (gcloud CLI or service account)
  - Pre-computed digest signing via `AsymmetricSign` API
  - Key ring auto-creation, key version lifecycle management

### Three Signing Paths
1. **Full Remote** — key generation AND signing in remote provider (Vault/GCP KMS); no PFX export; `StoreProviderHint = "{provider}:{keyId}"`
2. **Hybrid** — local key generation (PFX exportable) + remote CA signing (e.g., end-entity cert with local key, signed by Vault-backed CA)
3. **Full Local** — both key and signing local (existing behavior)

### Docker & GCP Integration
- **Dockerfile** — multi-stage build for VS Container Tools compatibility
- **Dockerfile.gcp** — same + gcloud CLI installed, persistent credential volume
- **VS launch profiles**: Sigyll (desktop), Docker, Docker-GCP
- **Aspire `WithHttpsCertificateConfiguration`** — injects trusted dev cert into containers
- **GCP credential isolation** — Docker named volume (`sigil-gcloud-config`), never committed to source

### Aspire Orchestration (`Sigyll.AppHost`)
- **Vault container** with Transit engine auto-configured (key creation via lifecycle hook)
- **Switchable hosting modes** via launch profiles: `docker` (the default: Sigyll in a Linux container with OpenSSL 3.5, so every post-quantum algorithm works whatever the desktop is), `docker-gcp`, `project` (Sigyll directly on the machine, for a debugger and hot reload)
- **Switchable signing providers** via `Sigyll:SigningProvider`: `vault-transit` or `gcp-kms`
- **Launch profiles**: `https` (container), `https-native` (directly on the machine), `https-docker`, `https-docker-gcp`, `https-docker-gcp-kms`, `http`

### Unit Tests (`_tests/Sigyll.Signing.Tests`)
- **LocalSigningProvider**: key generation (RSA/ECDSA), signature verification round-trip, multi-hash support, error handling
- **VaultTransitSigningProvider**: P1363→DER conversion correctness (P-256, P-384), high-bit padding, leading-zero trimming, fuzz-style round-trip
- **SigningKeyReference**: record equality, deconstruction

---

## Portal staff
- **Staff** page (`/ra/staff`, PortalAdmin only): lists every account with the RA or PortalAdmin role and whether it
  has a second factor. An admin gives a role to an account that is already registered, by its email address, and
  takes a role away
- An admin can't take their own PortalAdmin role, and the last PortalAdmin can't be removed
- A change ends the account's open sessions within a minute (the sign-in is checked against the account every
  minute), so the next sign-in carries the new roles; staff must then set up a passkey or an authenticator app
- Audit actions `staff.role-granted` and `staff.role-removed`
- The first PortalAdmin still comes from `Auth:BootstrapAdmin` at first start
- `StaffService` (Sigyll.Portal/Services/Staff)

## Portal organizations
- **Organizations** page (`/ra/organizations`, RA and PortalAdmin): lists the organizations people request
  certificates for. Staff add an organization, enable or disable it, put registered accounts in it by email address
  and take them out, and give it the trust domains it may request from or withdraw them
- An organization holds a trust domain by the trust domain's id (table `OrganizationTrustDomains`), so the
  authorization follows a rename on the CA; the page shows the name the CA has now. Only a trust domain the CA
  offers and has enabled can be given. A held trust domain the CA has disabled or no longer has is marked
- What it changes today: on each request that waits for review, the policy reason tells the reviewer whether the
  requester belongs to an enabled organization that holds the request's trust domain. It decides nothing by itself:
  a request is not issued or refused because of it, and an ACME order is accepted or not regardless. A disabled
  organization, and a row carried over from the older list of names that matched no trust domain, authorize nothing
- An organization's validated domains and exchange purposes are not changed here (exchange purposes have their own
  page)
- Audit actions `organization.created`, `organization.enabled`, `organization.disabled`,
  `organization.trust-domain-authorized`, `organization.trust-domain-withdrawn`, `organization.member-added` and
  `organization.member-removed`
- `OrganizationService`, `OrganizationAuthority` (Sigyll.Portal/Services)

## Portal system status
- **System Status** page (`/ra/system-status`, PortalAdmin only; RA staff and requesters neither see the menu entry
  nor reach the page)
- Which build is running (version, commit, built, started), whether the database and the CA answer, whether
  account mail is set up, the limits for API clients, and what is waiting: requests and API clients for staff,
  and staff without a second factor
- The CA is asked last and separately, so the page shows at once when the CA is slow or down
- Counts, names and settings only: no secrets. `PortalStatusService` (Sigyll.Portal/Services/Status)

## Portal account mail

The portal sends its account mail (confirm an email address, reset a password) through any mail server that takes
authenticated SMTP: a mail provider's or one's own (`Sigyll.Portal/Services/Email`, MailKit).

- **The portal's own address is a setting, `Portal:PublicUrl`** (such as `https://portal.example.org`), and outside
  Development the portal does not start without it. Links in mail, the token issuer, the address of a DPoP proof and the
  ACME server's URLs are built from it, never from the host name a request carries, which its sender chooses. Where only
  `ApiAccess:Issuer` is set, that address is used (`PublicAddress`). In Development it may be left out
- Settings are under `Portal:Email`: `Host`, `Port` (587), `Security` (`StartTls`, `Tls`, or `None` in Development
  only), `Username`, `Password` (from the deployment's secret store), `FromAddress`, `FromName`. They are checked at
  start-up, so a mistake stops the portal there instead of at the first message
- With no `Host`, nothing is sent, as before. Development then shows the confirmation link on the page
- Each message has a plain-text part and the same in HTML
- A message the mail server won't take is logged and dropped; the page says the same thing either way, and offers a
  way to ask again

### A sign-in code by email

With a mail server configured, a requester may have a code mailed to them as the second step of signing in
(`Sigyll.Portal/Components/Account/EmailCodes.cs`, Account, Two-factor authentication, Codes by email).

- Turning it on takes a code from a first email, so it can't be turned on for an address that gets no mail
- At sign-in the code goes out once the password is right. Another can be asked for after 30 seconds; wrong codes
  count towards the account's lockout
- It is the weakest second factor, so it is for requesters only. RA staff and portal admins are not offered it, and for
  a requester later made staff it counts for nothing: they are sent to set up an authenticator app or a passkey
- Setting up the authenticator app takes over from it. Turning it on and off, and each sign-in with a code, go to the
  audit trail
- A portal without a mail server does not offer it

---

## Phase 12b: ACME Server (first slice)

An ACME server (RFC 8555) in the certificate request portal (`Sigyll.Portal/Services/Acme`). It is off unless
`Acme:Enabled` is true; while off, every `/acme` path answers like a path that does not exist. The portal holds no CA
key: a finalized order is issued by the CA through the RA API, like a request made in the portal's pages.

### Endpoints
- `GET /acme/directory`, `HEAD|GET /acme/new-nonce`
- `POST /acme/new-account` (create, or find with `onlyReturnExisting`), `POST /acme/acct/{id}` (read, change contacts,
  deactivate), `POST /acme/acct/{id}/orders`
- `POST /acme/new-order`, `POST /acme/order/{id}`, `POST /acme/order/{id}/finalize`
- `POST /acme/authz/{id}`, `POST /acme/chall/{id}`, `POST /acme/cert/{id}` (PEM: the certificate, then its issuing CA
  certificates without the root)
- Resources are read with POST-as-GET. Every response carries `Replay-Nonce` and `Link: <directory>;rel="index"`;
  errors are problem documents with `urn:ietf:params:acme:error:*` types

### Request signing
- Flattened JWS as `application/jose+json`, signed with ES256, ES384 or RS256. Account keys are EC P-256 or P-384, or
  RSA of 2048 to 8192 bits
- `jwk` on newAccount only, `kid` (the account URL) everywhere else; the protected `url` must be the URL posted to
- Nonces are random, stored in the database, expire (`Acme:NonceLifetimeMinutes`, 15) and work once, also across
  several portal instances. A missing, unknown, expired or reused nonce gets `badNonce` with a fresh nonce
- URLs are on the portal's public address (`Portal:PublicUrl`); `Acme:BaseUrl` sets another for ACME alone

### External Account Binding
- Required by default (`Acme:RequireExternalAccountBinding`): a new ACME account must carry a binding (RFC 8555
  section 7.3.4) made with a credential the portal issued
- `AcmeExternalAccountService.CreateAsync` makes a credential (key identifier + 256-bit MAC key) for a portal account,
  optionally acting for one of its organizations. Only RA staff and portal admins may call it. There is no page for
  it yet
- The MAC key is returned once. The stored copy is encrypted with the portal's data protection keys, and is erased
  when the credential is bound or revoked. A credential binds one account and expires if unused
  (`Acme:ExternalAccountKeyLifetimeDays`, 7)
- `RevokeAsync` revokes a credential; the ACME account bound with it can then neither order nor finalize
- Creating and revoking credentials, new and deactivated ACME accounts, and each issued certificate go to the portal's
  audit trail

### Orders
- DNS names only: lower-cased, fully qualified, ASCII (`xn--` for internationalized names). Wildcards, IP addresses
  and `notBefore`/`notAfter` are refused
- One certificate profile and trust domain for all ACME issuance, set by their ids (`Acme:ProfileId` is the
  `prof_...` value, `Acme:TrustDomainId` the `td_...` value; the CA's admin app shows each with a copy button), so a
  rename on the CA changes nothing here. The settings were `Acme:ProfileName` and `Acme:TrustDomainName` before
  1.74.0, and those are no longer read. The
  portal's issuance policy must rate the order as automatic issuance after domain validation, so a profile that needs
  RA approval cannot be issued through ACME
- What an account may order is read from its portal account on every newOrder and finalize: the credential must not
  be revoked and the portal account must still exist; a credential that acts for an organization also needs the
  organization enabled and the person still a member, and when the organization lists validated domains the names
  must fall under them
- Each name gets one authorization with an `http-01` challenge. A failed challenge makes the authorization and the
  order invalid; when every authorization is valid the order is ready. Orders expire (`Acme:OrderLifetimeHours`, 24)
- finalize accepts a CSR whose signature verifies, whose key is not the account key, whose subjectAltName lists exactly
  the order's DNS names and nothing else, and whose subject is empty or a single common name from the order. A CSR
  that does not fit is `badCSR` and leaves the order ready. The CA is sent the order's names as the validated
  identifiers

### http-01 validation
- Fetches `http://<name>/.well-known/acme-challenge/<token>` when the client answers the challenge, and compares the
  body with the key authorization
- Plain HTTP on port 80 only, no proxy, at most 2 redirects that must each be plain HTTP on port 80 to a DNS name,
  10 seconds per request, 2 KB of response
- Connects only to public addresses, checked on the address actually connected to: loopback, private, carrier-grade
  NAT, link-local, multicast and unspecified addresses are refused. `Acme:Http01:AllowPrivateAddresses` allows
  loopback and private ones for tests and development

### Not yet
- revokeCert, keyChange, ARI, ACME profiles, CAA checks, wildcard names, dns-01, tls-alpn-01, and pages for
  external account keys

### Tests (`_tests/Sigyll.Portal.Integration.Tests/Acme`)
- A small ACME client written for the tests drives full orders against the portal on PostgreSQL, with stand-ins for
  the CA's RA API and for the web servers that answer http-01

## Portal Sign-In Through an OpenID Connect Provider

The portal can hand sign-in to an OpenID Connect provider (`Sigyll.Portal/Services/SignIn`). Any provider will do:
the portal uses only the standard, and everything about the provider is a setting. With no provider set up, nothing
changes and the portal signs people in itself. With one, the provider is the only way in: the portal keeps who each
person is and their roles, and the provider keeps the passwords, passkeys and second factors.

### What the portal uses
- The provider's discovery document: only the issuer is configured
- Authorization code flow with PKCE (`S256`)
- From the ID token: `sub`, `email`, `email_verified`, `auth_time`, `amr`, `acr`. Nothing provider-specific
- `max_age` when a recent sign-in is asked for, and RP-initiated logout when the provider publishes an
  `end_session_endpoint`

### Set up from the portal (Sign-in Provider page)
A portal admin sets the provider up on the **Sign-in Provider** page; no deployment setting is needed.
- The page shows the redirect and signed-out addresses to register at the provider, from the address the portal is
  reached on
- **The key expires**: a key the portal makes is good for one year (`V14__sign_in_key_expiry.sql`). Its public
  half is given out as a certificate the key signed itself, ending on that date, and as a JSON Web Key with `exp`,
  so a provider that asks for a dated key takes either. The page shows the date and calls the key out 30 days
  before it, and when it has passed. A key made earlier has no date and is marked so
- **The key**: the portal makes an EC P-384 key (ES384, `private_key_jwt`) and shows its public half as a JSON Web
  Key Set and as PEM, for the provider. The private half is stored encrypted with the portal's data protection
  keys (`ISignInKeyProtector`; those keys are themselves encrypted when `KeyProtection:MasterKey` is set) and is
  never shown or logged. A new key waits beside the one in use until an admin puts it in use; the old one is then
  deleted. A public client (PKCE alone) can be chosen instead
- **The provider**: issuer, client id, button name, what counts as a second factor, whether someone new gets an
  account, the emergency sign-in, and an on/off switch
- A provider is switched on only when it answers under the issuer entered, exactly. The emergency sign-in closes
  only for an admin whose own account is already connected to the provider (Account, External logins)
- A saved change is in force on that instance at once, and on other instances within
  `Auth:Provider:RefreshSeconds` (30 unless set; 0 never looks again). Every change is in the audit trail
- A provider named in the deployment's settings (below) wins, and the page then shows it and changes nothing.
  With a saved provider, `Auth:Provider:EmergencyAdminSignIn` = `true` in the deployment's settings still opens the
  emergency sign-in: the way back in if a saved provider locks every admin out. `Scopes`, `MaxAgeSeconds`,
  `OtherAddresses` and `ClientAssertionAudience` are deployment settings in both cases

**System Status** shows the provider in force in its Sign-in card, without any secret, and whether it answers under
the issuer that was set.

### Settings (`Auth:Provider`)
| Setting | |
|---|---|
| `Issuer` | the provider's issuer address; up to 128 characters. Sign-in through a provider is on when this and `ClientId` are set |
| `ClientId` | the portal's client id at the provider |
| `ClientSecret` | the portal's secret, for a provider that takes one |
| `ClientKey` or `ClientKeyPath` | in place of a secret: the portal's private key (PEM, EC or RSA) for `private_key_jwt`. `ClientKeyId` sets the `kid`. Exactly one of secret or key |
| `PublicClient` | `false` unless set: the portal is a public client at the provider, with no secret and no key, protected by PKCE alone. For a provider on a developer's machine; neither a secret nor a key may be given with it |
| `ClientAssertionAudience` | `issuer` (default) or `token_endpoint`: what the signed assertion names as its audience |
| `DisplayName` | the name on the button; "Single sign-on" unless set |
| `Scopes` | `openid email` unless set |
| `SecondFactor:Amr`, `SecondFactor:Acr` | how the provider says a second factor was used: one of these `amr` values or one of these `acr` values. With neither set, `amr` containing `mfa` (RFC 8176) |
| `MaxAgeSeconds` | when set, sent as `max_age`, and a sign-in whose `auth_time` is older is not taken |
| `AllowNewAccounts` | `true` unless set: whether someone new gets an account on a first sign-in |
| `OtherAddresses` | none unless set: addresses besides the issuer's that the provider's sign-in or sign-out pages are at. The portal's content security policy lets its sign-in and sign-out buttons go to the provider and to these, and nowhere else |
| `EmergencyAdminSignIn` | `false` unless set: opens the portal's own sign-in at `/Account/EmergencyLogin`, to PortalAdmin accounts only |

The provider needs the portal's redirect address `https://<portal>/signin-provider` and, for sign-out,
`https://<portal>/signout-callback-provider`. `CallbackPath` and `SignedOutCallbackPath` change those two paths
for a provider that already has the portal registered at others.

Under the AppHost, when an accounts server is on the developer's machine the portal signs in through it
(`LocalAccounts` in `Sigyll.AppHost/appsettings.json`): the one already answering on its port, or else one the
AppHost runs from source, with the administrators' emergency sign-in open until it is switched off there.
An accounts server the AppHost starts has its limits per address (sign-in, sign-up, password reset, tokens)
switched off, since on a developer's machine everything comes from one address; `LocalAccounts:RateLimits` set
to `on` keeps them, for a run that proves them. The lock after wrong passwords is on either way.

### Who is let in
- A person is known by the provider's **issuer and subject together**, kept as the account's external login. An email
  never decides it
- A known pair signs in to its account, whatever email the provider now gives
- An unknown pair with an email the provider vouches for (`email_verified`) gets a new account under that email,
  already confirmed and without a password
- An unknown pair whose email already belongs to a portal account is **not** attached to it, and is turned away
- An unknown pair without a vouched-for email is asked for one, confirmed by mail as for any new account
- With `AllowNewAccounts` off, an unknown pair is turned away

### The portal's own sign-in is closed
- Signing in goes straight to the provider: Sign in, and any page that needs an account, send the browser there
  with no page of the portal's in between, and bring it back to the page that was asked for
- A sign-in the provider did not finish ends on a page that says so and offers the provider again
  (`/Account/LoginStopped`). The same page, at the login address, is what someone already signed in gets. It
  takes no password or passkey
- Registering, password reset, the authenticator, emailed-code and recovery-code steps, and the passkey endpoints
  lead to the provider too; nothing posted to them is taken
- Under Account, the password, passkey, two-factor and external login pages are gone. Profile, email and personal
  data stay
- The rule also holds where a session is made (`PortalSignInManager.SignInWithClaimsAsync`), whatever page asked

### Emergency sign-in for administrators
- With a provider, signing in offers the provider and nothing else. `EmergencyAdminSignIn` opens the
  portal's own login form at its own address, `/Account/EmergencyLogin`, which no page links to or mentions
  but the Sign-in Provider page, which shows it with a copy button. Only an account in the PortalAdmin role
  gets in with it; anyone else is refused, and the refusal is in the audit trail. The address is not a secret
  and nothing rests on it being one. While the emergency sign-in is closed, the address leads to the provider
- Registering stays closed
- It is for two things: getting in when the provider can't be reached, and connecting an administrator's account
  from before the provider. That administrator (the bootstrap admin, say) logs in the portal's own way, adds the
  provider under Account, External logins, and from then on comes in through the provider. Turn the setting off
  afterwards
- An administrator who should be able to use it needs a password and a second factor on the portal account, set up
  while the setting is on

### Second factor
- Staff (RA, PortalAdmin) need a second factor. For a sign-in through the provider it is the provider's to report,
  by the rule above; nothing set up in the portal stands in for it. Staff signed in without one reach only their
  account pages and are told to add one at the provider and log in again
- An emergency sign-in is the portal's own, so the portal's own second factor is what counts for it
- What the provider said is kept for the session, through the portal's once-a-minute account check and when the
  session is renewed after an account change

### Sign-out
- Signing out of a session that came through the provider also sends the browser to the provider's
  `end_session_endpoint`, with `id_token_hint` and `client_id`, when it publishes one. A session the portal made
  itself is not the provider's business
- Sign-ins through the provider go to the audit trail (`user.signed-in`, `user.sign-in-failed`, `user.locked-out`)
  with the issuer

- A session that ended for a limit (below) is over in the portal only: the provider's own session is the provider's.
  While it lasts, signing in again there may ask for nothing. `MaxAgeSeconds` makes the provider ask again when its
  sign-in is older than that

### Not yet
- `prompt=login` before a security change; the settings above cover `max_age` on every sign-in only
- DPoP toward the provider

Tests: `_tests/Sigyll.Portal.Integration.Tests/SignIn`, against a stand-in provider (`FakeProvider`) that is set up
with settings alone.

## Portal Session Limits

Everyone who signs in to the portal, whichever way, is signed out after 30 minutes without activity, and 8 hours
after signing in however active (`Sigyll.Portal/Components/Account/PortalSession.cs`). The CA's operators have the
same limits. Apps using the API and ACME clients have no session and are not affected.

- **Activity** is opening a page or using one: a click, a key, a movement of the pointer. Activity in one window
  counts for the person's other windows. A page left open on its own does not count
- An open page makes no requests of its own, so its script tells the portal while the person is active
  (`/Account/KeepAlive`) and leaves the page when they are not. The portal holds an open page to the limits without
  the script too: within a minute the page is sent away, and nothing clicked on it after that is carried out
- A changed role or password, or a removed account, also ends an open page within about a minute
- **The page that says so** (`/Account/SessionExpired`) tells the person which limit it was and offers to sign in
  again, back to the page they were on. It does not go on to a sign-in provider by itself
- Each session that ends for a limit is in the audit trail as `user.session-ended`, with who and why. A browser that
  never comes back leaves nothing to record: its session is over all the same
- Nothing is remembered between browser sessions, so the login page has no "Remember me"
- A session from before these limits does not say when it began and is over at the next request

### Settings (`Auth:Session`)
| Setting | |
|---|---|
| `IdleTimeout` | `00:30:00` unless set: signed out after this long without activity |
| `MaxSessionLength` | `08:00:00` unless set: signed out this long after signing in |
| `AccountCheckInterval` | `00:01:00` unless set: how often a session is checked against its account. At most half of `IdleTimeout` |

Write times as `hh:mm:ss`: a bare number is read as days. The portal does not start with limits that make no sense.

Tests: `SignIn/SessionLimitTests.cs` in `_tests/Sigyll.Portal.Integration.Tests`, on a clock the tests move.
`SignIn/SessionInABrowserTests.cs` checks the page's script in a real browser; it runs with the pictures
(`SIGYLL_LOOK_SHOTS`).

## API Access for Apps

> **Writing an app that calls this API?** The reference for client developers is
> [portal-api/](portal-api/README.md): getting started, authentication, every route with examples, errors, limits
> and a changelog. This section describes the same API from the side of the people who run the portal.

An app can call the certificate request portal on its own, with OAuth 2.0 client credentials and `private_key_jwt`
client authentication (`Sigyll.Portal/Services/ApiAccess`). There are no client secrets: the app keeps a private
key, the portal keeps the matching public key. The token endpoint is OpenIddict's; its tables and the portal's own
are in `V8__api_access.sql`. An approved app asks for certificates from the Trust Domains and Certificate Profiles
staff granted it, lists the ones it was issued and revokes them.

### Registration
- A signed-in portal account opens **API Access** (`/api-access`): a list of its apps, each with its status and its
  nearest key expiry. **Register an app** (`/api-access/new`) lists the steps, with the OpenSSL command that makes
  a key and its certificate; the account names the app and uploads its public key, and the portal makes the
  `client_id` (`api-…`). Each app has a page of its own (`/api-access/{id}`) with its keys, what was uploaded for
  each, and the trust domains and certificate profiles staff granted it. Another account's app is not shown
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
- Keys stored before expiry was required were given 30 days from the upgrade (`V12__api_key_expiry.sql`)
- Anything holding private key material is refused and never stored: a PEM private key, or a JWK with `d`, `p`, `q`,
  `dp`, `dq`, `qi`, `oth` or `k`. The page also clears the field
- An app holds up to 5 keys, so a key is replaced without a gap: add the new one, switch the app, remove the old one.
  An expired key stays listed until its owner removes it. A key the app already holds, uploaded again with another
  expiry, takes that expiry and keeps its key ID. What was uploaded for a key is kept as it was (the certificate
  as PEM, or the JWK; `V13__api_key_upload.sql`) and shown under the key with the certificate's subject, dates,
  serial number and SHA-256 fingerprint, for the owner and for staff to check. What a button on the page did is said beside that button
  The last key cannot be removed. An account registers up to 10 apps
- A new app is **Pending** and cannot get a token. RA staff and portal admins approve or suspend it under
  **API Clients** (`/ra/api-clients`). Only an approved app is known to the token endpoint
- Registering, adding and removing keys, approving and suspending go to the portal's audit trail
  (`api-client.*` actions)

### Getting a token
`POST /connect/token`, form-encoded:

| Field | Value |
|---|---|
| `grant_type` | `client_credentials` |
| `scope` | `certificates.issue` |
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | a JWT signed with one of the app's registered keys |

The assertion:
- header `typ` is `client-authentication+jwt`, `alg` is RS256/384/512, PS256/384/512, ES256 or ES384 to match the
  key; `kid` is the key identifier shown on the API Access page
- `iss` and `sub` are both the `client_id`
- `aud` is the portal's address (the issuer), for example `https://portal.example.org/`, not the token endpoint's
  address. The issuer is the portal's public address (`Portal:PublicUrl`), or `ApiAccess:Issuer` where that is set
- `exp` is at most 5 minutes ahead; `jti` is required and each assertion works once

The request also carries a DPoP proof (below). The answer is a standard token response: `access_token`, `token_type` `DPoP` and `expires_in` (10 minutes). There
is no refresh token; the app signs a new assertion when it needs a new token. A request with a client secret, without
an assertion, or with any other grant type is refused.

### Calling the API
- Send `Authorization: DPoP <access_token>` and a DPoP proof (below) to routes under `/api/v1`. They need the `certificates.issue` scope and
  an app that is still approved, checked on every call, so a suspended app is refused at once even while it holds a
  token that has not expired
- Access tokens are protected with the portal's Data Protection keys (kept in the database), so they work on every
  instance; no row is kept per token

### Binding the token to a key (DPoP)
An app's access token is bound to a key the app holds, with DPoP (RFC 9449). A copied token is then no use without
that key (`Sigyll.Portal/Services/ApiAccess/Dpop.cs`).

- **Asking for the token**: add a `DPoP` header to the token request, holding a proof. The answer's `token_type` is
  `DPoP`. The DPoP key is the app's own choice and need not be one of its registered keys;
  the client assertion is still what proves who the app is
- **Calling the API**: send `Authorization: DPoP <access_token>` and a new proof in the `DPoP` header on every call.
  A bound token sent as `Bearer`, without a proof, or with another key's proof is refused
- **A proof** is a JWT with header `typ` `dpop+jwt`, an `alg` from ES256/384/512, PS256/384/512 or RS256/384/512, and
  the public key as `jwk` (EC, or RSA of 2048 bits or more; never a private key). Its claims: `htm` the request's
  method, `htu` the request's address without query or fragment, `iat` within the last 60 seconds, a `jti` that has
  not been used before, and on an API call `ath`, the base64url SHA-256 of the access token
- Each proof works once: accepted proofs are kept in `ApiDpopProofs` (`V10__api_dpop.sql`) until they are too old to
  be accepted, so this holds on every instance
- **Refusals**: the token endpoint answers `400` with `invalid_dpop_proof`. The API answers `401` with
  `WWW-Authenticate: DPoP error="invalid_token"` or `error="invalid_dpop_proof"`, the reason, and the accepted `algs`;
  the body is a problem document with code `invalid-token` or `invalid-dpop-proof`. A call with no token, or with
  one that is expired or not the portal's, is challenged with `DPoP` and the `algs` too, never `Bearer` alone
- **Required**: a token request without a proof is refused, and so is a token that is not bound to a key. A portal
  that must still serve apps without DPoP sets `ApiAccess:RequireDpop` to `false`; it then gives a plain `Bearer`
  token to a request without a proof and takes it as `Authorization: Bearer`
- `htu` is checked against the issuer's address, not against the host the request names
- A request the portal never finished answering (it was cut off, for example by a restart) is given up after 10
  minutes: it is marked failed, stops counting toward the limits, and its `Idempotency-Key` works again. Staff see it
  with a note that the CA may still have issued
- `/.well-known/oauth-authorization-server` lists the algorithms as `dpop_signing_alg_values_supported`. The portal
  sends no `DPoP-Nonce`

### What an app may ask for
- An approved app can ask for nothing until staff grant it something. On **API Clients** (`/ra/api-clients`) RA staff
  and portal admins add and remove **grants**: one Trust Domain with one Certificate Profile, picked from what the CA
  offers. The form lists, for a trust domain, only the profiles that trust domain offers, and a grant for any other
  pair is refused. Grants go to the audit trail (`api-client.grant-added`, `api-client.grant-removed`)
- The page shows each app as its own panel: name, status, client ID (with a Copy button), who registered and approved
  it, its keys, and then what it may issue from, listed by Trust Domain with that domain's Certificate Profiles under
  it. A profile is added under a trust domain the app already has, or together with a new trust domain
- When the CA stops offering a profile in a trust domain, a grant for that pair is kept and marked **No longer
  offered** on the page; it counts again if the CA offers the pair again. Until then an order for it is answered
  `issuance-refused` with the CA's reason
- `GET /api/v1/profiles` lists the app's grants whose trust domain still offers the profile:
  `{"profiles":[{"trustDomainId","trustDomain","profileId","profile","description","certificateType","sanTypes":[],"maxValidityDays","serverMadeKey","p12IncludesRoot","keyAlgorithms":[],"allowedKeys":[],"defaultKey","policyOids":[],"uriPrefixes":[]}],"limits":{"certificatesPerHour","certificatesPerDay","requestsPerMinute"}}`.
  `serverMadeKey` says whether the trust domain lets the CA make the key; `keyAlgorithms` is empty when it does not,
  and otherwise holds the keys the CA will make from this profile. `trustDomainId` and `profileId` are what an order sends and what a grant goes by;
  the names are what each is called now. The id of a profile merged into another means the one that stayed. `allowedKeys` is every key the profile allows,
  the ones a CSR may carry, with the default first; `defaultKey` is that default. Both are null when the CA is too
  old to say, and the CA then decides. `policyOids` is the certificate policy OIDs the CA writes into every
  certificate from the profile, empty when it names none.
  `limits` are the ones that hold for this app now (see Limits); a number, or null for no limit
- **Names an app may ask for**: staff can give an app URI prefixes on the same page, one per line, each an http or
  https address ending in a slash (such as `https://app.example.org/client/`; at most 10). Every subject alternative
  name in the app's orders must then be a `uri` that starts with one of them, exactly as written; any other name, and
  any name of another type, is answered `name-not-allowed` before the CA is asked. `uriPrefixes` in
  `GET /api/v1/profiles` holds the app's prefixes, the same in every entry; it is empty when the app has no such
  limit. The owner sees the prefixes on the app's page. Changing them is audited (`api-client.name-rule-changed`)

### Asking for a certificate
`POST /api/v1/certificates`, JSON, one certificate per call:

| Field | |
|---|---|
| `trustDomainId`, `profileId` | required; the ids of a pair the app is granted |
| `subjectAltNames` | required, 1 to 50 of `{"type","value"}`; `type` is `uri`, `dns`, `email`, `ip` or `npi`. Written to the certificate as sent and in the order sent |
| `csr` | a PKCS #10 request in PEM. The app keeps its private key |
| `keyAlgorithm`, `p12Password` | in place of `csr`: the CA makes the key and returns it once as a P12 under the app's password. One of the profile's `keyAlgorithms`: `RSA-2048`, `RSA-3072`, `RSA-4096`, `ECDSA-P256`, `ECDSA-P384`, `ECDSA-P521`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, less what the profile does not allow |
| `subject` | optional `{"commonName","organization","organizationalUnit","locality","stateOrProvince","country"}` |
| `validityDays` | optional, 1 up to the profile's validity (`maxValidityDays`); the profile's validity when left out |
| `requester` | optional, up to 256 characters: who the app is asking for. Recorded and shown to staff, not checked |

- Send exactly one of `csr`, or `keyAlgorithm` with `p12Password`
- **The key must be one the profile allows.** A `keyAlgorithm` the profile does not list is answered
  `400 key-not-allowed` before the CA is asked, with the allowed keys in `detail`. A CSR's key is read by the CA:
  one the profile does not allow is answered `400 issuance-refused` with the CA's sentence, which names the keys
- **The password is always the app's.** `p12Password` is required on every call that asks for a key. Sigyll does not
  default, generate, store or log one
- **A key made by the CA** is allowed only in a trust domain whose **Make keys for the portal's API clients** setting
  is on (an Admin sets it in the trust domain's Settings; off by default). The CA makes the key in memory, issues the
  certificate, returns the P12 and keeps neither the key nor the P12. The P12 holds the certificate, its key and the
  intermediate CAs, and the root too unless the trust domain's **Put the root certificate in that P12 too** is switched off
- **The subject** is the `subject` fields when sent (`commonName` defaults to the first subject alternative name).
  Otherwise it is the CSR's own subject; with an empty CSR subject, or a key made by the CA and no `subject`, it is
  `CN=<first subject alternative name>`. A Certificate Profile's subject template is not applied here
- The answer is `201 Created` with `Location: /api/v1/certificates/{serialNumber}` and the record:
  `id`, `serialNumber`, `thumbprint`, `trustDomainId`, `trustDomain`, `profileId`, `profile`, `subject`, `subjectAltNames`, `keyAlgorithm`,
  `serverMadeKey`, `notBefore`, `notAfter`, `status` (`issued` or `revoked`), `requester`, `createdAt`, `revokedAt`,
  `revocationReason`, `certificate` (PEM), `chain` (PEM, issuing CA first), and for a key made by the CA `pkcs12`
  (base64) with `pkcs12IncludesRoot`. An answer that carries a P12 is sent with `Cache-Control: no-store`

### Sending a request again
- An app may send an `Idempotency-Key` header (1 to 128 printable characters, no spaces) with an order. The key is
  the app's own and is remembered for 24 hours
- The same key with the same request does not issue again. For a CSR the answer is the first one, `200 OK` with
  `Idempotency-Replayed: true`. For a key made by the CA the answer is `409` `p12-not-retained` with the
  `serialNumber` of the certificate that was issued: the P12 is not kept, so it cannot be sent twice
- The same key with a different request is `422` `idempotency-key-reused`. A request still being answered is `409`
  `request-in-progress` with `Retry-After`. A request that failed frees its key
- The password is not part of what makes two requests the same

### An app's certificates
- `GET /api/v1/certificates` lists the app's own, newest first: `{"certificates":[…],"nextCursor"}`. `status=issued`
  or `status=revoked` narrows it; `limit` is 1 to 200 (50 when left out); pass `nextCursor` back as `before` for the
  next page. List entries leave out `certificate` and `chain`
- `GET /api/v1/certificates/{serialNumber}` is one record with its certificate and chain. It never holds a P12
- `POST /api/v1/certificates/{serialNumber}/revoke` revokes one, with an optional `{"reason"}`: `unspecified`
  (when left out), `keyCompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation` or
  `privilegeWithdrawn`. The CA publishes a new CRL. The answer is the record, now `revoked`; revoking it again
  answers the same and changes nothing
- Every record has `revocable`. It is false only for a recipe's `untrusted` certificate, whose issuer was thrown
  away: there is no CA to revoke it and no CRL to list it. Asking to revoke one is `409` `not-revocable`, and the CA
  is not asked
- An app sees and revokes only what it was issued. Another app's serial number is `404`

### Recipes
A recipe is a set of test certificates the CA makes in one go, keys included, some of them wrong on purpose
(see Recipes under Certificate Profiles). An app runs one only when staff gave it that recipe in that trust domain
(**API Clients**, "Recipes it may run"; the owner sees them on the app's page), the trust domain offers it, and the
trust domain makes keys for API clients. A recipe is its own grant: the app needs no grant for the profiles in it.

`GET /api/v1/recipes` lists what the app may run now:

```
{"recipes":[{
  "trustDomainId", "trustDomain", "recipeId", "recipe", "description", "version", "changedAt", "issuer", "p12IncludesRoot", "uriPrefixes":[],
  "inputs":{
    "subjectAltNames":{"min":1,"max":50,"types":["uri"],"requiredTypes":["uri"]},
    "p12Password":{"required":true,"maxLength":256},
    "requester":{"required":false,"maxLength":256},
    "subject":{"required":false}},
  "certificates":[{
    "id", "label", "fileName", "description", "profile", "certificateType", "keyAlgorithm", "validityDays",
    "sanTypes":[], "expectedToWork", "fault":{"code","description"}, "revocable", "namePatterns":{"uri","dns","email"},
    "fingerprint"}]}],
 "limits":{"certificatesPerHour","certificatesPerDay","requestsPerMinute"}}
```

- `id` is the entry's id at the CA (`rce_...`). It stays with the entry through every edit, so it is what an app
  keeps with a certificate; `label` is for people and file names and can be edited
- `requiredTypes` are the types of name a run must include at least one of: every type a certificate's profile
  names. `types` are the ones a run may include; a name of a type no certificate's profile names is not used
- `expectedToWork` is false for a certificate with a fault. `fault` is null without one; its `code` does not
  change and its `description` is a sentence for people
- `revocable` is false for a certificate with the `untrusted` fault and true for every other. `limits` are the
  app's, as in `GET /api/v1/profiles`
- `namePatterns` is null for a certificate that carries the names as sent. For one with a fault it shows how each
  name is made, where `{name}` is a name sent: `{"uri":"{name}/expired","dns":"expired.{name}","email":"{local}+expired@{domain}"}`.
  A name made that way from a URI stays under the app's `uriPrefixes`

`POST /api/v1/recipes/run`, JSON:

| Field | |
|---|---|
| `trustDomainId`, `recipeId` | the ids of a pair from `GET /api/v1/recipes` |
| `subjectAltNames` | 1 to 50 of `{"type","value"}`, as for a certificate. They are the names of the certificates that are expected to work |
| `p12Password` | required: one password, the app's own, for every P12 of the run. It is never made up, defaulted or kept |
| `requester` | optional, who asked: free text, recorded and not checked |
| `subject` | optional, as for a certificate |
| `entryIds` | optional: make only the entries with these ids, each named once. Left out, every certificate is made |

- `entryIds` is how a set gains what was added to the recipe after the set was made. The names to send are the ones
  the set was made with; each certificate's own come from them as in a full run. The zip and the manifest hold only
  what was asked for, in the recipe's order, as a run of its own with its own `runId`. An id the recipe does not
  have, an empty list or an id sent twice is `invalid-request`, and nothing is made. A CA from before 1.80.0 cannot
  make some entries alone, so a run with `entryIds` is then `issuance-refused`; one without works as ever
- The app's name rule applies to `subjectAltNames` as it does to an order
- The answer is `200 OK`, `application/zip`, `Cache-Control: no-store`, with `Recipe-Run-Id` and `Recipe-Complete`
  (`true` or `false`) headers. The zip holds `<label>.p12` for every certificate that was made and `manifest.json`:

```
{"runId", "trustDomainId", "trustDomain", "recipeId", "recipe", "recipeVersion", "description", "requester", "createdAt", "complete", "p12IncludesRoot",
 "certificates":[{
   "id", "label", "description", "profile", "certificateType", "keyAlgorithm", "validityDays", "sanTypes":[],
   "expectedToWork", "fault":{"code","description"}, "revocable", "namePatterns", "fingerprint",
   "fileName", "status", "error", "warning", "subjectAltNames":[{"type","value"}],
   "serialNumber", "thumbprint", "subject", "notBefore", "notAfter", "revokedAt", "revocationReason",
   "certificate", "chain"}]}
```

- `status` is `issued`, `revoked` (the `revoked` fault: `revokedAt` and `revocationReason` are set) or `failed`
  (`error` says why; `fileName` and the certificate's fields are null). `subjectAltNames` are the names the
  certificate has. `certificate` and `chain` are PEM, so the manifest and the P12s are everything there is to
  keep: neither the portal nor the CA keeps a key, a P12 or the password
- `complete` is false when a certificate failed, or one that should have come back revoked was issued and not
  revoked (`warning` says so). The others are still in the zip. When no certificate could be made the answer is
  a problem instead, `recipe-failed`, and nothing was issued
- Every certificate of a run is one of the app's certificates: it is in `GET /api/v1/certificates` with
  `"recipe":{"runId","entryId","label","fault","version","fingerprint"}` (null for a certificate asked for on its own;
  `entryId` alone is null for one made before 1.80.0) and is revoked with
  `POST /api/v1/certificates/{serialNumber}/revoke` like any other, except one with the `untrusted` fault
  (`"revocable":false`). Its `chain` is the throwaway root that signed it, for a client to present, and its P12
  holds that root whatever `p12IncludesRoot` says. Running a recipe again makes a new set and leaves the old one alone
- A run counts as one request towards the app's limits, however many certificates it makes. A run that made
  nothing does not count
- `Idempotency-Key` works as for an order, and `entryIds` is part of the request. The zip is not kept, so a repeat of a run that was answered is `409`
  `p12-not-retained` with `serialNumbers`, the certificates that run made. A run that made nothing frees its key

### What changed in a recipe
- `version` is a number that goes up by one each time the recipe is changed at the CA, from 1, and `changedAt` is
  when. A run's manifest says which version made it (`recipeVersion`)
- Each certificate has a `fingerprint`: 16 hex characters that stand for everything that decides what the
  certificate is, which is its entry in the recipe (label, key, validity, fault) and what its profile puts in a
  certificate. It moves when the entry is edited and when the profile is, though the recipe's `version` moves only
  with the recipe. In `GET /api/v1/recipes` it is the entry's now; in a manifest, and in `recipe.fingerprint` of
  each of the app's certificates, it is what the certificate was made from. Where the two differ, a certificate
  made now would not be like the one held, and renewing that one brings it up to date
- `issuer` is the SHA-1 thumbprint of the CA that signs in that trust domain, null when none is chosen. Another CA
  taking over changes every certificate without changing a recipe
- A CA from before 1.70.0 says none of these: `version`, `changedAt`, `issuer`, `recipeVersion` and every
  `fingerprint` are then null

### Renewing one certificate
`POST /api/v1/certificates/{serialNumber}/renew` makes a new certificate in place of one of the app's own, with the
same names and a new key. The app sends no names: the portal has them. JSON:

| Field | |
|---|---|
| `p12Password` | required when the CA made the key of the certificate being renewed: it makes the new key and returns a P12 under this password. It is never made up, defaulted or kept |
| `csr` | required instead when the certificate was issued from a CSR: a new one, PEM |
| `subject` | optional; left out, the subject asked for last time is asked for again (for a certificate from before 1.70.0 the portal has none, and the CA uses the first name) |
| `requester` | optional; left out, whoever asked for the certificate being renewed |
| `revokeReplaced` | optional, default `false`: `true` revokes the certificate being renewed (reason `superseded`) once the new one is issued |

- **A certificate a recipe made** is made again from its entry as the recipe is now, so a renewal picks up a change
  to the recipe or its profile. The entry is found by its id, whatever it is labelled now. The certificate stays in
  its set: `recipe.runId` and `recipe.entryId` are those of the one it replaces, `recipe.label` is what the entry is
  labelled now, and `recipe.version` and `recipe.fingerprint` are what it was made from. One made before 1.80.0 has
  no `entryId` and is found by its label; the one that replaces it has the id. One that is wrong on purpose
  is made wrong in the same way and keeps the names it had: `expired` comes back expired, `revoked` is issued and
  revoked, `untrusted` gets a new throwaway CA
- **A certificate asked for on its own** is asked for again from the same profile in the same trust domain, with
  the same key algorithm and valid for as long as the one it replaces, or the profile's most if that is now less
- The answer is `201 Created` and the certificate as `GET /api/v1/certificates/{serialNumber}` gives it, with
  `pkcs12` and `pkcs12IncludesRoot` when the CA made the key, and three more fields:
  `replaces` (the serial number of the certificate renewed; every certificate has it, null for one that renews
  none), `recipeEntry` (for a recipe's certificate, the same object as its entry in a run's `manifest.json`; null
  otherwise) and `warning` (null, or what went wrong after the certificate was issued)
- **The certificate renewed stays valid** until it expires or is revoked, unless `revokeReplaced` is `true`. It is
  revoked only after the new one is issued; if that revocation fails the new certificate still stands and
  `warning` says so. One already revoked or with the `untrusted` fault is left as it is
- A certificate that was revoked, or has expired, can be renewed like any other
- Refused with `409` `entry-gone` when the recipe no longer has the entry the certificate was made from, also when
  another entry has its label now, `403` `not-granted`
  or `recipe-not-offered` when the app may no longer run the recipe or use the profile there, `400`
  `key-not-allowed` when the profile no longer allows the key of a certificate asked for on its own, and `403`
  `name-not-allowed` when the app's name rule no longer covers the names
- **Each renewal counts as one request** towards the app's limits, also for a certificate of a recipe's set
- `Idempotency-Key` works as for an order. Audited as `api-client.certificate-renewed`
- A portal from before 1.70.0 has no such call and answers `404` without a problem `code`. A CA from before 1.70.0 cannot make one certificate
  of a recipe alone, so renewing a recipe's certificate is then `400` `issuance-refused` and nothing is issued. From
  1.80.0 the entry is asked for by its id, so the same holds while only one of the portal and the CA is on 1.80.0 or
  later: whichever is upgraded first, renewing a recipe's certificate waits for the other. Full runs and
  certificates asked for on their own go on working

### Refusals
Every refusal from `/api/v1` is an RFC 9457 problem (`application/problem+json`) with `type`
(`urn:sigyll:problem:<code>`), `title`, `status`, `detail` and `code`:

| Status | `code` | |
|---|---|---|
| 400 | `invalid-request` | the request is malformed; `detail` says what |
| 400 | `issuance-refused` | the CA would not issue it; `detail` is the CA's reason |
| 400 | `revocation-refused` | the CA would not revoke it |
| 400 | `recipe-failed` | the CA made none of a recipe's certificates; `detail` is its reason, or each certificate's |
| 403 | `client-not-approved` | the app is pending or suspended |
| 403 | `not-granted` | the app holds no grant for that trust domain and profile, or for that recipe in that trust domain |
| 403 | `recipe-not-offered` | the trust domain no longer offers the recipe |
| 403 | `recipe-refused` | the CA does not let the recipe be run there; `detail` is its reason |
| 403 | `name-not-allowed` | a name is not a URI under one of the app's prefixes; `detail` names the prefixes and the name |
| 403 | `server-made-key-not-allowed` | the trust domain takes CSRs only, so it makes no P12 and runs no recipe |
| 404 | `not-found` | the app has no certificate with that serial number |
| 409 | `request-in-progress`, `p12-not-retained` | see Sending a request again |
| 409 | `entry-gone` | the recipe no longer has the entry the certificate asked to be renewed was made from |
| 409 | `not-revocable` | the certificate was signed by a CA made for it and thrown away (a recipe's `untrusted` fault), so nothing can revoke it |
| 422 | `idempotency-key-reused` | |
| 429 | `rate-limited` | with `Retry-After` and `retryAfterSeconds`; `detail` names the limit that was reached, with the app's own number |
| 502 | `ca-unavailable` | the CA could not be reached; nothing was issued or revoked. For a recipe: no certificate can be handed over, and staff can look on the CA for any it made before it stopped answering |

### Limits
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
- A change is audited (`api-client.limits-changed`, with the numbers before and after). The columns are
  `CertificatesPerHour` and `CertificatesPerDay` on `ApiClients` (`V18__api_client_limits.sql`), null for the default
- **System** on the portal shows the defaults

### Records and staff
- Every order that reaches the CA leaves a record in the portal's database (`ApiCertificates`,
  `V9__api_issuance.sql`): the app, the trust domain and profile, the requester the app named, the names asked for,
  whether the CA made the key, the outcome, and for an issued certificate its serial number, thumbprint, validity,
  certificate and chain. A private key, a P12 and a password are never among them
- **API Certificates** (`/ra/api-certificates`, RA staff and portal admins) lists them newest first with the app, the
  account that owns the app and the requester; search by serial number, subject, name, requester or app. Staff revoke
  a certificate there with a reason. A recipe's `untrusted` certificate has no Revoke button: the page says it
  cannot be revoked because its issuer was thrown away
- Issuing and revoking go to the portal's audit trail (`api-client.certificate-issued`,
  `api-client.certificate-revoked`) and to the CA's
- A run of a recipe is a row in `ApiRecipeRuns` and each of its certificates a row in `ApiCertificates` that names
  the run, its entry's id (`V24__recipe_entry_id.sql`; null from before), what the entry was labelled then and its
  fault, with status Issued, Revoked or Failed (`V16__api_recipes.sql`, which also holds
  `ApiClientRecipeGrants`). Audit: `api-client.recipe-granted`, `api-client.recipe-removed`, `api-client.recipe-run`

### The CA's side
- The portal holds no CA key. It asks the CA host over the internal RA API: `POST /api/ra/issue-for-client` and
  `POST /api/ra/revoke-for-client` (`Sigyll/Program.cs`, contracts in `Sigyll.Contracts/ClientIssuanceApi.cs`,
  `ClientIssuanceService`).
- The CA keeps with each certificate that the portal asked for it (`IssuedCertificates.IssuedThroughRa`) and which API
  client it is for (`ApiClientId`, from the order's `clientId`). `revoke-for-client` names the client and is refused
  for a certificate that is not that client's, and `revoke-by-exchange-purpose` skips one the portal did not ask for;
  an operator can revoke either. `V39__issued_through_portal.sql` marks the certificates issued before from the audit
  trail, and a certificate an older CA issues while the upgrade takes over is marked the same way when the portal asks
  to revoke it. **Upgrade the portal first**: an older CA takes what the new portal sends, but the new CA refuses the
  orders, renewals, recipe runs and revocations for API clients of a portal that sends no `clientId`
- The catalog now also carries each trust domain's two API settings and each profile's
  validity
- An order names a trust domain and a profile, not a CA, so `OrderIssuer` picks the CA an operator would have picked
  on the admin page. The CRL and issuer addresses are built by the issuance core, as for every other request. The CA that signs is the one chosen in the trust domain's settings ("CA that signs orders from
  the portal and its API", `TrustDomains.OrderIssuingCaId`, `V21__order_issuing_ca.sql`), or the only CA there that
  can sign, an intermediate before a root. Where several can and none is chosen, or the chosen one can no longer
  sign, the order is refused with a message that says so; a trust domain that holds more than one hierarchy never
  issues from whichever CA is newest. The setting shows in the Edit dialog only where there is a choice to make.
  Audit: `trust-domain.order-issuer-changed`. A trust domain export does not carry the choice
- An order's certificate carries the CRL and issuer addresses its profile asks for, built from the trust domain's
  base URLs and the CA's name exactly as the admin issuance page builds them. A profile that needs a base URL in a
  trust domain that has none is refused, not issued without the address. The same holds for `POST /api/ra/issue`
  and for every certificate of a recipe
- The catalog (`GET /api/ra/catalog`) lists every end-entity profile and, on each trust domain, the ids of the
  ones it offers (`profileIds`). The portal asks `CatalogResponse.FindById` whether a pair is offered, for the
  request pages, grants, `GET /api/v1/profiles` and ACME alike. The CA checks again when it issues, so a pair it has stopped offering is
  refused even if the portal's copy of the catalog (kept for two minutes) still has it
- The issuing CA is the trust domain's intermediate CA when it has one that can sign, otherwise its root
- The RA API revokes any end-entity certificate by serial number, never a CA certificate. That an app revokes only
  its own is checked by the portal, which holds the records
- The two trust domain settings are in `V17__api_software_p12.sql`. A trust domain export does not carry them
- The catalog also lists the recipes at least one enabled trust domain offers (`recipes`, each with its
  certificates) and, on each trust domain, the ids of the ones it offers (`recipeIds`); the portal asks
  `CatalogResponse.FindRecipeById`. A run is `POST /api/ra/run-recipe-for-client` (`Sigyll.Contracts/RecipeRunApi.cs`,
  `RecipeRunService`), which checks the offer again and answers with every certificate, or why one was not made

### Tests
- `_tests/Sigyll.Portal.Integration.Tests/ApiAccess`: key uploads that are taken and refused; and, against the portal
  on PostgreSQL, tokens for an approved app and refusals for a pending or suspended one, a wrong key, a wrong
  audience, an expired, over-long, replayed or unidentified assertion, a missing scope, and the API with and without
  a token. With a stand-in for the CA: grants and what `profiles` answers, orders with a CSR and with a key made by
  the CA (the P12 loads with the app's password for RSA, ECDSA and, where the platform has it, ML-DSA-87), the
  password rule, repeats under an `Idempotency-Key`, both kinds of limit, lists and pages, an app's own
  certificates only, revoking by the app and by staff, and a suspended app
- `_tests/Sigyll.Portal.Integration.Tests/ApiAccess/ApiRecipeTests.cs`: recipe grants, what `recipes` answers, the
  zip and its manifest, the records, the password and name rules, a run counting once, a run of some entries by
  id, repeats, a certificate that fails, a run that makes nothing, and a certificate from a throwaway CA that cannot be revoked. An app's own
  limits are in `ApiIssuanceTests.cs`: the numbers the app is told, what it is held to, and who may set them
- `_tests/Sigyll.Signing.Tests/ClientIssuanceServiceTests.cs`: the CA's side with real CAs: the P12 for RSA, ECDSA
  and ML-DSA-87, with and without the root, the trust domain setting, the subject rules, the order of subject
  alternative names, validity, and revoking by serial number

---

## Portal to CA: signed calls

The portal proves each call to the CA's RA API (`/api/ra/*`) is its own by signing it. The portal holds a key
pair, EC P-256 or ML-DSA; the CA holds only the public half. Nothing that lets a caller in is shared between the two apps,
and the set-up is the same wherever they run: one copy and one paste.

### The token
- Sent in the `X-RA-Token` header, one for each request (`Sigyll.Contracts/RaCallToken.cs`, used by both sides)
- A compact JWS: header `alg` (`ES256`, or `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), `typ` `sigyll-ra+jwt`, `kid`
  the key's id; claims `iss`, `aud`, `iat`, `exp`
  (60 seconds), `jti`, `htm` (method), `path` (path and query) and `bsh` (SHA-256 of the body, base64url)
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
  once by each (see SECURITY-ARCHITECTURE.md, "Separation of duties")

### The portal: CA Connection page (`/ra/ca-connection`, portal admins)
- Progress at the top, a status for each step: key made, registered at the CA, verified, in use, shared key
- **Make a key**: choose the algorithm, ES256 (EC P-256, the default) or ML-DSA-65, good for 365 days. Each key
  shows its algorithm. The private half is stored encrypted with the portal's data
  protection keys (`CaCallKeys` table) and never shown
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

### The CA: Portal Keys page (`/admin/portal-keys`, Admins)
- **Register a key** by pasting it and naming it: a PEM certificate the key signed itself, a JSON Web Key (or a
  key set holding one), with or without the BEGIN and END lines. A private key is refused with a warning. The
  key's algorithm is read from it; a key of an algorithm off the CA's list is refused
- The key must say when it expires (the certificate's end date or the JWK's `exp`), in the future and at most
  366 days away; a longer one is refused, not shortened
- Several keys can stand at once. Each shows its algorithm, its state (can sign, expires soon, expired, revoked), who registered
  it, its expiry, when it last signed a call (noted at most every five minutes) and its key id with a copy button
- **Revoke** takes effect from the next call. A revoked key stays on record and cannot be registered again
- Registering and revoking are in the audit trail (`ra-caller-key.registered`, `ra-caller-key.revoked`); the
  server log names the key that signed each call
- The top of the page says whether signed calls are on, which signature algorithms are taken, and whether the
  shared key is still taken

### Settings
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

### Moving a deployment over
1. Deploy both apps with the shared key still set. Nothing changes yet: the CA's log says `taken with the shared key`
2. Portal, CA Connection: *Make a key*, copy the certificate
3. CA, Portal Keys: paste it, name it, *Register*
4. Portal, CA Connection: *Verify*, then *Start using this key*. The CA's log now says `taken as a signed call`
5. Remove `Ra:ApiKey` from the CA and `Portal:RaApiKey` from the portal

Each answer from the RA API says how the call got in (`X-RA-Accepted-By`: `signed-call` or `shared-key`).

### Under the AppHost
`Sigyll.AppHost` makes a key pair for each run and hands the private half to the portal (`Portal:CaCall:PrivateKey`,
a secret parameter) and the public half to the CA (`Ra:CallerKeys:0`), with `SignedCallsOnly` on both: no shared
key, and nothing kept between runs. Two apps started on their own with `dotnet run` still use the Development
shared key until a key is made on the page.

### Tests
- `_tests/Sigyll.Signing.Tests/RaSignedCallTests.cs`: the token (wrong key, expired, dated ahead, audience, body,
  path, method, forged claim), reading a key from each form, registering and revoking, replay, expiry, two keys
  at once, keys from settings, the shared key taken only while configured, and the portal's own `CaApiClient`
  signing against the CA's check
- `_tests/Sigyll.Integration.Tests/RaSignedCallPostgresTests.cs`: signed calls against the CA host over PostgreSQL
- `_tests/Sigyll.Portal.Integration.Tests/CaConnection/CaCallKeyTests.cs`: make, verify, use and replace a key

## Architecture

### Project Structure
```
examples/CA/
├── Sigyll/                 # Blazor Server host (Program.cs, App.razor, wwwroot)
├── Sigyll.Common/          # Class library (entities, services, ViewModels, migrations)
│   ├── Data/Entities/     # Community, CaCertificate, IssuedCertificate, Crl, CertificateProfile, Job
│   ├── Services/          # Issuance, Validation, Parsing, Import, Export, CRL, Dashboard, Profile, Community, Management, Publishing
│   ├── Services/Signing/  # ISigningProvider, LocalSigningProvider, RemoteCertificateBuilder
│   ├── Validators/        # IssuanceValidator (pre-issuance business rules, injected into services)
│   └── ViewModels/        # DTOs for UI and API consumers
├── Sigyll.UI/              # Razor Class Library (all components, pages, shared, layout)
│   ├── Components/Pages/  # Trust Domains (CAs, certificates), , Profiles, Import, Home, Jobs
│   ├── Components/Shared/ # Asn1TreeView, CertBadge, CrlBadge, ExtensionTable, CopyableToast, TrustDomainEditor
│   └── Services/          # Toast extensions
├── Sigyll.Vault.Transit/   # ISigningProvider implementation for HashiCorp Vault Transit
├── Sigyll.Gcp.Kms/         # ISigningProvider implementation for Google Cloud KMS
├── Sigyll.Vault.Hosting/   # Aspire hosting integration for Vault dev container
├── Sigyll.ServiceDefaults/  # Aspire service defaults (OpenTelemetry, health checks)
├── Sigyll.AppHost/         # Aspire orchestrator (Vault + Sigyll)
└── _tests/
    └── Sigyll.Signing.Tests/  # Unit tests for signing providers
```

### Key Design Decisions
- **Sigyll.Common has no UI dependencies** — reusable by CLI tools, APIs, tests
- **Service layer enforced**: Business logic lives in `Sigyll.Common/Services/` (not in UI code-behinds). UI pages inject services, not `IDbContextFactory`. Services extracted: `DashboardService`, `CertificateProfileService`, `CommunityService`, `CertificateManagementService`, `CertificatePublishingService`, `CertificateExportService`
- **Validators as a separate concern**: `Sigyll.Common/Validators/` contains business rule validators injected into services (e.g., `IssuanceValidator` into `CertificateIssuanceService`)
- **Provider projects are separate assemblies** — `Sigyll.Vault.Transit` and `Sigyll.Gcp.Kms` implement `ISigningProvider` from `Sigyll.Common`, keeping provider-specific dependencies (Vault HTTP, Google.Cloud.Kms) out of the core library
- **CertificateIssuanceService** and all DTOs in Common for multi-host consumption
- **Extension helpers** extracted from Udap.PKI.Generator test project into Sigyll.Common
- **Tree highlighting** via JS interop into FluentTreeItem shadow DOM (avoids Blazor re-render/collapse)
- **Re-sign updates in-place** to preserve child relationships (vs creating new entity)
- **Preset profiles** seeded idempotently on startup
- **`StoreProviderHint`** metadata tracks which provider holds each key (e.g., `"vault-transit:sigil-abc123"`, `"gcp-kms:sigil-def456"`)
