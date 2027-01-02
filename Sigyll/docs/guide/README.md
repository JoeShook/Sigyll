# Sigyll operator guide

What Sigyll does, by subject, for the people who run it: operators of the CA's admin app, and the staff of the
certificate request portal. Each page says what the product does now. What changes on an upgrade is in
[UPGRADING.md](../UPGRADING.md); how the parts are built is in [ARCHITECTURE.md](../ARCHITECTURE.md) and
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md); the names used here are explained in
[NAMING.md](../NAMING.md).

## The CA's admin app

| Page | What it covers |
|---|---|
| [Trust domains and frameworks](trust-domains.md) | Making a trust domain, its settings, the certificate profiles it offers, frameworks (TEFCA), and its settings for orders from the portal |
| [Finding certificates and who asked for them](finding-certificates.md) | The Certificates page: search across every trust domain, and the person, app and organization behind a certificate |
| [The Trust Domains page](trust-domains-page.md) | The tree of CAs, a certificate's details, chain validation, and renaming, archiving, deleting and moving |
| [Certificate profiles](certificate-profiles.md) | Preset profiles, what a profile holds, the keys it allows, merging two profiles, ids, and the Profile check page |
| [Issuing and renewing certificates](issuing-certificates.md) | The issue dialog, the rules every certificate is held to, the hash a CA signs with, re-key and re-sign |
| [CRLs and publishing](crls-and-publishing.md) | CRL numbering and import, a CA's published addresses, checking them, and safe download URLs |
| [Recipes](recipes.md) | Named sets of test certificates for API clients: writing one, faults, and where it runs |
| [Import and export](import-and-export.md) | Importing certificate files, downloads, Copy Key and Copy Cert, and moving a trust domain between Sigyll instances |
| [Export to Vault](export-to-vault.md) | Writing certificates, CRLs and P12 files to Vault KV, full backup of a trust domain, and keeping Vault current |
| [Signing keys](signing-keys.md) | Local keys, Vault Transit, PKCS #11 tokens and Google Cloud KMS, the three signing paths, and running them under the AppHost |
| [The dashboard and system status](dashboard-and-status.md) | What needs an operator today, the System panel, instance labels, the status API and app, and how the admin app looks |
| [Operators and roles](operators.md) | Operator accounts, the four roles, why KeyCustodian takes two Admins, and what an install with one Admin can do |
| [The audit trail and confirming it's you](audit-and-confirmation.md) | What is recorded, the Audit Trail page, and the confirmation before a private key leaves or is destroyed, or a second factor changes |

## The portal

| Page | What it covers |
|---|---|
| [The portal for staff](portal-staff.md) | Staff roles, organizations, exchange purposes, the search across every certificate, System Status, the portal's own address and account mail |
| [Signing in to the portal](portal-sign-in.md) | An OpenID Connect sign-in provider, emergency sign-in, second factors, session limits and the emailed code |
| [API clients of the portal](portal-api-clients.md) | Registering and approving an app, its keys, grants, name rule, limits, and the records staff see |
| [The portal's connection to the CA](portal-ca-connection.md) | Signed calls: the CA Connection and Portal Keys pages, their settings, and what the portal asks the CA |
| [The portal for requesters](portal-requesters.md) | A person's own pages, asking for a certificate, what is issued without review, and exchange purposes on a request |
| [The ACME server](acme.md) | Endpoints, external account binding, orders, http-01 validation, and what is not built yet |

## Elsewhere

| Document | What it covers |
|---|---|
| [UPGRADING.md](../UPGRADING.md) | Upgrade notes by version: deploy order, settings that must exist, what old data becomes |
| [Portal API](../portal-api/README.md) | The reference for developers of apps that call the portal |
| [PKCS11-TERMINAL.md](../PKCS11-TERMINAL.md), [HSM-TESTING.md](../HSM-TESTING.md) | The PKCS #11 terminal and testing against an HSM |
| [PQC-CHAINS.md](../PQC-CHAINS.md) | Post-quantum certificates under classical CAs |
| [ROADMAP.md](../../../ROADMAP.md) | What is planned |
