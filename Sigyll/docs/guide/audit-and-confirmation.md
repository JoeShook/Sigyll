# The audit trail and confirming it's you

Sigyll records who did what in an append-only audit trail, and asks an operator to prove it is still them before a
private key leaves or is destroyed. This page covers both. Operator accounts and roles are in
[Operators and roles](operators.md); sign-in and session limits are described in
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#operator-authentication).

## Audit trail

- Every issuance (including re-sign and issuance from a CSR), import, scan of the import folder, revocation, archive, move and deletion of a
  certificate or CRL, every CRL generated or imported, every private-key export, every Vault export, backup, update
  and secret removal, a change to where Vault exports go, external CA request creation, fulfilment and deletion, trust domain deletion, a change to
  the certificate profiles a trust domain offers, and every operator account change (created, deleted, roles
  changed, password set) adds a row to the audit trail: who (operator or system job), what, which record (name,
  subject and thumbprint as they were), whether it worked, and details such as the revocation reason, export format
  or roles granted
- Append-only for the role Sigyll signs in to the database as: the database numbers each row, stamps its time and
  refuses updates, deletes and truncation, and that role has no right to any of them. The table's owner and a
  database superuser could still switch the protection off, so Sigyll and the portal must sign in as neither;
  outside Development they refuse to start as one, and in Development they log a warning. Setting the roles up is in
  [dist/AlloyDB/README.md](../../../dist/AlloyDB/README.md#the-apps-database-role). The record outlives what it
  describes
- A private key is never handed over unrecorded: exports write their audit row first and fail if they can't
- **Audit Trail** page (`/audit`), readable by every role: filter by action, actor and certificate name, subject,
  thumbprint or detail; certificates still on the Trust Domains page link to it

Each guide page names the audit actions of its own subject, such as `trust-domain.profiles-changed` or
`recipe.run`.

## Confirm it's you

- Exporting or destroying a private key (a P12, a tree export or Vault export with keys, a delete) needs the
  operator's passkey, or a fresh authenticator code when they have no passkey, within the last 5 minutes
- The prompt opens on the page the operator is on, over whatever dialog is open, and the action carries on with
  everything they had entered. Nothing is loaded again, so a typed password or Vault token is not lost
- The browser sends the passkey or code with a one-time ticket the open page made. The session cookie is stamped,
  so downloads see it, and the confirmation is recorded against the ticket in the database for that page to collect
  once: only the page that asked learns of it, and it works across instances
- An authenticator code is accepted once, wherever it is used: the code that signed the operator in can't also
  confirm it's them. A used code is refused like a wrong one; the app shows the next within 30 seconds
- Every attempt is in the audit trail (`operator.verified`), and wrong codes count towards lockout
- While the browser asks for the passkey, the prompt and any dialog under it stay on screen over a dimmed page, so
  a password manager that offers the passkey in a box of its own can be used. Cancel ends the request
- Changing your own second factors needs it too: adding or removing a passkey, setting up, resetting or turning off
  the authenticator app, and making new recovery codes. An operator who has no second factor yet sets up the first
  one without it
- A recovery code signs an operator in but does not confirm it's them. An operator who has lost the passkey or
  authenticator app they confirm with asks another Admin to reset their second factor on the Operators page
- The authenticator app's key is shown only while the app is being set up. To move to another phone, reset it
- A page with no prompt falls back to the confirm page (`/Account/Confirm`), which returns to where the operator
  was
