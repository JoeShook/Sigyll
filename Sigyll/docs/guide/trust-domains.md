# Trust domains and frameworks

A trust domain is an independent PKI namespace with its own CA tree. This page covers making one, its settings,
the certificate profiles and recipes it offers, and the frameworks it adopts. For the page that shows a trust
domain's CAs and certificates, see [The Trust Domains page](trust-domains-page.md).

## Making and choosing a trust domain

- The **Trust Domains** page (`/trust-domains`) holds them all: each trust domain is the top node of a tree of its
  CAs, certificates and CRLs. The address `/explorer` opens the same page
- The trust domain picker in the page header switches between them. **Add Trust Domain**, next to
  **New Root CA**, creates one (Admin role) and selects it; it is there with no trust domain selected, which is how
  the first one is made
- The selected trust domain is the top node of the tree, with its root CAs under it. Selecting it shows its settings
  in the details panel: name, description, CRL validity, enabled, the certificate server base URLs with their
  publishing paths, whether CA keys must be held in an HSM, the post-quantum chain policy, and its root CA and total
  certificate counts. It is what the panel shows until a certificate or CRL is selected

## Editing, exporting and deleting

The trust domain's right-click menu has:

- **Edit…**: name, description, CRL validity, base URLs and publishing paths with a folder browser (Admin role; it
  shows only the folders this deployment may publish to and the folders inside them), a list of the
  locations this deployment may publish to (click one to use it) and a **Test** button that writes a small file
  there, reads it back and removes it; a path outside those locations can't be saved; the HSM rule and the
  post-quantum chain policy. Saving needs the Admin role
- **Export…**: see [Import and export](import-and-export.md#export-and-import-between-sigyll-instances)
- **Back up to Vault**, when full backup is on for the trust domain: see
  [Export to Vault](export-to-vault.md#full-backup-of-a-trust-domain)
- **Delete…** (Admin role): lists what goes with it, and asks the operator to
  [confirm it's them](audit-and-confirmation.md#confirm-its-you) first when it holds certificates

The details panel has Edit and Delete buttons too.

## Certificate profiles a trust domain offers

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

Recipes are offered the other way round: none is offered anywhere until an Admin ticks it under **Recipes offered
in this trust domain**. See [Recipes](recipes.md#where-a-recipe-runs).

## Frameworks

A framework is the set of rules of one community, and its rules hold only in the trust domains that adopt it.

- Frameworks are in the "Frameworks" section of the trust domain editor (Admin only). A trust domain may adopt
  several; two that say they conflict cannot be adopted together
- Saving the editor stores every change to the frameworks or, when one is refused, none
- Adopting one, changing its settings and stopping are each audited (`trust-domain.framework-adopted`,
  `trust-domain.framework-settings-changed`, `trust-domain.framework-dropped`)
- The catalogue the portal reads lists each trust domain's `frameworks` with their settings, and a trust domain
  export carries them
- A trust domain that adopted a framework this Sigyll does not know, or whose settings it cannot read, issues
  nothing until an Admin puts it right

How frameworks are built, and how to add one, is in [ARCHITECTURE.md](../ARCHITECTURE.md#trust-frameworks).

### TEFCA

The first framework is **TEFCA** (id `tefca`). Where it is adopted:

- A certificate may carry an NPI beside the names its profile lists
- A URI name that carries an exchange purpose code is checked: never two that conflict, and a subscriber only the
  codes its organization is authorized for
- Two more rules hold on every route, an operator's own order included: a code in a name must be on TEFCA's list
  (rule `exchange-purpose-listed`), and a client certificate must carry an exchange purpose in at least one URI
  name (rule `exchange-purpose-required`); a server certificate needs none
- A recipe's wrong-on-purpose certificate keeps the purpose of the name sent, so it is held to the same rules
- A certificate issued in a trust domain that follows TEFCA is also checked against the TEFCA certificate rules
  straight after issuance and the result is reported (never enforced), whatever its profile is called
- A certificate's details show a **TEFCA Conformance** section, to run the same check again by hand, with or
  without fetching its CRL and AIA addresses
- Its one setting is the query parameter that can also carry a purpose, kept per trust domain

Where TEFCA is not adopted, such a name is issued as written, nothing reads the code, and a certificate's details
have no TEFCA Conformance section.

What the portal shows and checks for exchange purposes is in
[The portal for staff](portal-staff.md#exchange-purposes) and
[The portal for requesters](portal-requesters.md#exchange-purposes-on-a-request).

## Settings for orders from the portal

The portal and its API ask a trust domain for certificates; these settings of the trust domain decide how.

- **CA that signs orders from the portal and its API.** An order names a trust domain and a profile, not a CA, so
  the CA an operator would have picked on the admin page is picked for it. The CA that signs is the one chosen in
  the trust domain's settings, or the only CA there that can sign, an intermediate before a root. Where several can
  and none is chosen, or the chosen one can no longer sign, the order is refused with a message that says so; a
  trust domain that holds more than one hierarchy never issues from whichever CA is newest. The setting shows in
  the Edit dialog only where there is a choice to make. Audit: `trust-domain.order-issuer-changed`. A trust domain
  export does not carry the choice
- **Make keys for the portal's API clients** (an Admin sets it in the trust domain's Settings; off by default). A
  key made by the CA is allowed only in a trust domain where it is on. The CA makes the key in memory, issues the
  certificate, returns the P12 and keeps neither the key nor the P12. The P12 holds the certificate, its key and
  the intermediate CAs
- **Put the root certificate in that P12 too**: the P12 holds the root too unless this is switched off
- A trust domain export does not carry the two API settings

What an app sees of these settings is in the API reference:
[What the app may ask for](../portal-api/certificates.md#what-the-app-may-ask-for).
