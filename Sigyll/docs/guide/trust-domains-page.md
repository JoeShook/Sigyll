# The Trust Domains page

The Trust Domains page (`/trust-domains`) is where an operator looks at CAs, certificates and CRLs: a tree of the
certificate authorities on one side and the details of what is selected on the other. This page covers the tree,
the details of a certificate, chain validation, and renaming, archiving, deleting and moving.

## The tree

- **Tree view** of the certificate authorities only: Trust Domain → Root CA → Intermediate CA. A tree with every
  certificate in it stops being readable at a few dozen
- **Tree rows** mark only the exceptions: a valid CA carries no badge, an expired, expiring or revoked one does. A
  name is in the row's tooltip in full. A CA's row ends with how many certificates are under it and how many have
  expired (or, with none expired, are about to)
- Tree items collapse, and start expanded
- A progress ring with "Loading certificates..." shows while the tree loads
- With no trust domain chosen, the page lists every trust domain with what it holds and whether anything in it
  needs attention; a row opens that trust domain
- **Searching shows what was asked for**: the filter above the tree lists the matching certificates, CAs and CRLs
  themselves, each with the CA it is under, in place of the tree; text in a CA's table search hides that CA's own
  details below the table until the box is cleared. Both searches also match the name of the certificate profile a
  certificate was made with

## The details panel

- A draggable splitter sits between the tree and the details; in a window narrower than 1100 pixels (a phone, or a
  window made small) the tree moves above the details as the window is resized, no taller than half the screen, and
  the page scrolls
- **A CA's details hold what it issued**: its CRLs in one line (the latest two, earlier ones behind "N earlier"),
  then its certificates as a table with name, status, expiry and the certificate profile each was made with (a dash
  when none is on record; the profile column is left out in a window narrower than 900 pixels). The table sorts by
  name, expiry or profile, narrows to expiring, expired or revoked with one click, and has a search box once there
  are more than six. A name opens the certificate; right-click gives the menu
- **A certificate or CRL shows the path to it** (trust domain / root / issuing CA) above its details; each step is
  a way back, and so is a click on the CA in the tree
- Color-coded status badges: Valid, Expiring, Expired, Revoked, Untrusted
- CRL time status badges: Valid, Expiring Soon, Expired
- A CRL's details list its revoked certificates, each entry with its reason code

### A certificate's details

- **Action row**: the main action (Issue Certificate on a CA that can sign), the downloads, Copy Cert and Publish
  CRL stand in the row; everything else opens from **More**, grouped as Issue and renew, CRL and AIA, Export,
  Organize and Permanent, with Revoke and Delete last and coloured. The trust domain and CRL panels use the same
  menu
- General information: Subject, Issuer, Serial, Thumbprint, Validity, Algorithm, Key info, Private key status, and
  the **Certificate Profile** it was made with, by the name the profile has now. "Not on record" means the
  certificate was imported, its profile has been deleted, or it is a CA certificate made before 1.89.0, when the
  profile of a CA certificate began to be kept
- **Asked for by**, on an end-entity certificate: the person, app and organization of the portal behind it, or that
  an operator issued it here. The Revoke dialog shows the same beside the certificate's names. See
  [Finding certificates and who asked for them](finding-certificates.md)
- Subject Alternative Names
- Chain validation with trust anchor detection
- Extension table with resizable columns
- ASN.1 structure viewer (collapsible tree with OID friendly names)
- Operational/Trust Only badges based on private key availability
- **Expiry Warning**: a box in the certificate's details, on by default. Sigyll does not renew certificates by
  itself; the box only decides whether an expiring or expired certificate counts as a warning. Switched off, the
  certificate is listed under **Left to Expire** on the Dashboard, and its tree row and badge turn grey in place of
  red or orange

### Going to the issuer

- A clickable link icon on the Issuer field loads the issuer certificate's details
- The issuer's details appear below the primary certificate's details with a blue left border
- Chain walking: click the issuer's issuer to go up the chain
- The issuer is found by matching the authority key identifier to a subject key identifier, with the distinguished
  name as the fallback
- **Tree highlighting**: green on the selected certificate's tree item, blue on the issuer's
- Detail panel title bars are color-coded to match the tree highlights

### Opening a certificate from a link

- Clickable names elsewhere (the Dashboard, the Audit Trail) go to
  `/trust-domains/{id}?thumbprint={thumbprint}`, which selects the certificate
- The thumbprint query parameter is used once, then cleared from the address to prevent stale state

## Chain validation

- Full chain validation with revocation checking
- **Online CRL resolution** through the CRL Distribution Points (CDP) extension. CRL downloads give up after 5
  seconds and are reused for 5 minutes
- CRLs and CA certificates are downloaded only from [safe download URLs](crls-and-publishing.md#safe-download-urls).
  A chain whose CRL address is not covered says so and where to list it
- Validation results are worked out for the whole tree while it loads
- **Revalidate** checks again on demand, using the CRLs stored in the database
- **Validate Online** resolves intermediates through AIA and CRLs through CDP only, with no database CRLs:
  - It behaves as an outside relying party would
  - The issuer is resolved through the AIA `caIssuers` OID (1.3.6.1.5.5.7.48.2)
  - The chain display notes "Issuer resolved via AIA"
  - The CRL check runs after the issuer is resolved (the CRL's signature is verified against the issuer's public
    key)
- CRL status indicators: CRL OK, Revoked, No CRL, CRL Expired, CRL Fetch Failed
- The address a CRL was downloaded from is shown
- Each certificate in the chain shows its key algorithm, with a warning when a post-quantum certificate sits under
  a classical CA ([PQC-CHAINS.md](../PQC-CHAINS.md)); the chain stays valid

## Renaming, archiving, deleting and moving

- **Rename**: inline rename of a certificate's display name (pencil icon, Enter to save, Escape to cancel)
- **Archive** (soft delete): hides the certificate or CRL from the tree and keeps it in the database, with the
  time it was archived. A revoked certificate stays on its CA's CRL when it is archived
- **Permanent delete**: full removal from the database, with its CRLs and revocations
  - Safety check: a CA with children or issued certificates cannot be deleted until its dependents are removed or
    moved
  - A certificate that is neither revoked nor expired cannot be deleted: its serial number would be forgotten, and
    nothing could revoke it any more. Delete is greyed out with the reason; revoke it first, or archive it
  - A revoked certificate that has not expired can be deleted once its CA's current CRL lists it, and the newest CRL
    cannot be deleted while it is the only record of a revocation. Every later CRL keeps the entry
  - A revoked CA certificate that has not expired can be deleted once its issuer's current CRL lists it, where
    Sigyll makes that CRL
  - Deleting a CA that issued nothing here does not ask for it to be revoked first, and deleting a trust domain
    takes everything in it, certificates in use included
  - Deleting a certificate leaves its key in the key store while another certificate uses the same key
- **Move** (Admin role): relocate certificates between trust domains
  - A CA takes everything under it along: the CAs below it and what each of them issued
  - A CA that another CA issued moves only to a trust domain that has its issuer; otherwise move the issuer. An
    end-entity certificate moves only to a trust domain that has a CA whose name and key issued it

Deleting something that destroys a private key asks the operator to
[confirm it's them](audit-and-confirmation.md#confirm-its-you).
