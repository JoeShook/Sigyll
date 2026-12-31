# Sigyll features

What Sigyll does is described in the [operator guide](guide/README.md), one page per subject, for the people who
run the CA's admin app and the certificate request portal. This page used to hold all of it, sorted by the phase
each feature was built in; it is now the index below. Upgrade notes are in [UPGRADING.md](UPGRADING.md), how the
parts are built is in [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md),
and the reference for apps that call the portal is in [portal-api/](portal-api/README.md).

## The CA's admin app

| Page | What it covers |
|---|---|
| [Trust domains and frameworks](guide/trust-domains.md) | Making a trust domain, its settings, the certificate profiles it offers, frameworks (TEFCA), and its settings for orders from the portal |
| [The Trust Domains page](guide/trust-domains-page.md) | The tree of CAs, a certificate's details, chain validation, and renaming, archiving, deleting and moving |
| [Certificate profiles](guide/certificate-profiles.md) | Preset profiles, what a profile holds, the keys it allows, merging two profiles, ids, and the Profile check page |
| [Issuing and renewing certificates](guide/issuing-certificates.md) | The issue dialog, the rules every certificate is held to, the hash a CA signs with, re-key and re-sign |
| [CRLs and publishing](guide/crls-and-publishing.md) | CRL numbering and import, a CA's published addresses, checking them, and safe download URLs |
| [Recipes](guide/recipes.md) | Named sets of test certificates for API clients: writing one, faults, and where it runs |
| [Import and export](guide/import-and-export.md) | Importing certificate files, downloads, Copy Key and Copy Cert, and moving a trust domain between Sigyll instances |
| [Export to Vault](guide/export-to-vault.md) | Writing certificates, CRLs and P12 files to Vault KV, full backup of a trust domain, and keeping Vault current |
| [Signing keys](guide/signing-keys.md) | Local keys, Vault Transit, PKCS #11 tokens and Google Cloud KMS, the three signing paths, and running them under the AppHost |
| [The dashboard and system status](guide/dashboard-and-status.md) | What needs an operator today, the System panel, instance labels, the status API and app, and how the admin app looks |
| [The audit trail and confirming it's you](guide/audit-and-confirmation.md) | What is recorded, the Audit Trail page, and the confirmation before a private key leaves or is destroyed |

## The portal

| Page | What it covers |
|---|---|
| [The portal for staff](guide/portal-staff.md) | Staff roles, organizations, exchange purposes, System Status, the portal's own address and account mail |
| [Signing in to the portal](guide/portal-sign-in.md) | An OpenID Connect sign-in provider, emergency sign-in, second factors, session limits and the emailed code |
| [API clients of the portal](guide/portal-api-clients.md) | Registering and approving an app, its keys, grants, name rule, limits, and the records staff see |
| [The portal's connection to the CA](guide/portal-ca-connection.md) | Signed calls: the CA Connection and Portal Keys pages, their settings, and what the portal asks the CA |
| [The portal for requesters](guide/portal-requesters.md) | A person's own pages, asking for a certificate, what is issued without review, and exchange purposes on a request |
| [The ACME server](guide/acme.md) | Endpoints, external account binding, orders, http-01 validation, and what is not built yet |
