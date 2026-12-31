# Audit Readiness

Sigyll is built to run a Certificate Authority that can pass the audits CAs are held to. This page maps the
controls those audits examine to what Sigyll does today, with the evidence in this repository, and lists what is
still to be built. How the controls work is described in [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md).

## What an audit certifies

CA audits such as **WebTrust for Certification Authorities** and **ETSI EN 319 411**, and healthcare trust
frameworks built on them such as **DirectTrust**, certify a CA *operator*: its software, people, procedures and
facilities together. No software is certified on its own. What software must do is enforce the technical controls
and produce the evidence an auditor asks for. That is Sigyll's job, and this page tracks it.

The criteria used below come from those audit schemes and from the standards they reference:

- WebTrust Principles and Criteria for Certification Authorities
- CA/Browser Forum Network and Certificate System Security Requirements
- NIST SP 800-57 (key management) and FIPS 140-3 (cryptographic modules)
- RFC 3647 (Certificate Policy and Certification Practice Statement framework) and RFC 5280 (certificates and CRLs)

## Status

**In place**: built, tested and in use. **Partial**: the core exists, with named gaps. **Planned**: not built yet.

| Control area | Status | What Sigyll does | Evidence |
|---|---|---|---|
| CA and RA separation | In place | The RA (Sigyll.Portal) vets requesters and never holds CA keys; the CA signs. The RA's identity can only request end-entity certificates and revoke ones issued through it | `Sigyll/Program.cs` (RA API), `Sigyll.Portal` |
| Role-based access and least privilege | In place | Auditor, CaOperator, Admin and KeyCustodian roles; key export is its own role, outside Admin, and granting it takes two independent Admins: not the one who created the account, set its password or reset its second factor, and an account loses it when an Admin does either of the last two; the first operator of a new install holds both roles until a second Admin changes that; every service method checks a permission, enforced by a test | `Sigyll.Common/Security/SigyllRoles.cs`, `Sigyll/Services/OperatorAccountService.cs`, `ServiceBoundaryTests`, `KeyCustodianGrantTests` |
| Audit logging of CA events | In place | Issuance, import, every scan of the import folder, revocation, deletion, key export, CRL, Vault and operator events recorded with actor, target and outcome; every sign-in (with the factors used), refused sign-in (with the reason), lockout and sign-out, and every change an operator makes to their own sign-in security; append-only in the database, and outside Development neither app starts with a database role that could switch that off; key export refused if the record can't be stored. The RA portal keeps the same record of its own accounts | `V8__audit_trail.sql`, `V42__audit_trail_identity.sql`, `AuditTrailOwnership.cs`, `AuditTrailRolePostgresTests`, `Sigyll.Common/Services/Audit`, `Sigyll.ServiceDefaults/AuditedSignInManager.cs`, `AuditedUserManager.cs`, `AuditTrailTests`, `SignInAuditFlowTests` |
| Revocation and CRLs | In place | RFC 5280 reason codes; CRL regenerated on revocation; increasing CRL numbers; scheduled renewal before `nextUpdate`; public CRL and AIA publication | `CrlGenerationService`, `CrlAutoRenewalJob`, `CertificatePublishingService`, `Sigyll.FileSystem`, `Sigyll.Gcp` |
| Secure development lifecycle | Partial | Build, unit and end-to-end tests (against PostgreSQL), vulnerable-package and licence gates, CodeQL, container scan and SBOM on every change; Actions pinned by commit; Dependabot; tagged releases publish the scanned container image and the BOMs with signed build provenance, once a reviewer of the `release` environment approves. Changes reach `main` only through pull requests that pass those gates, with no bypass for administrators, force-pushes or branch deletion. **Gap:** one maintainer, so no second-person review yet; add a reviewer and require one approval | [`.github/workflows`](../../.github/workflows), `tools/licence-check` |
| CA private key protection | Partial | Keys can be held in Vault Transit or Google Cloud KMS, where they never leave; Cloud KMS keys are created in Cloud HSM (FIPS 140-2 Level 3) unless configured otherwise, and each key's protection is recorded as the key service reports it. An Admin can make a trust domain require HSM-held CA keys: new roots and intermediates then need an HSM key, and CAs with keys elsewhere can't issue. CA keys can also be held on an HSM through PKCS #11, generated on the token as never extractable, with every signature made there; tested against SoftHSM on every change, and against OpenSC with a Nitrokey HSM 2 by an opt-in test (`Pkcs11HardwareTokenTests`, `tools/opensc/run-hardware-tests.ps1` or `.sh`; steps in `HSM-TESTING.md`). Local keys are encrypted with a master key held in Vault. **Gap:** key ceremonies under multi-person control | `Sigyll.Vault`, `Sigyll.Gcp`, `Sigyll.Pkcs11`, `KeyPasswordProtection.cs`, `HardwareKeyPolicyTests`, `Pkcs11SoftHsmTests`, `Pkcs11HardwareTokenTests` |
| Operator authentication | In place | No self-registration; every operator must have a second factor (a passkey, or an authenticator app with time-based codes) before using Sigyll and can't remove their last one; five failures lock an account for 15 minutes; sessions end after 30 idle minutes or 8 hours; no remembered devices; role changes and Admin factor resets end open sessions, and unlocks and resets are audited. RA portal staff must also have a second factor, and portal sessions have the same two limits | `Sigyll/Components/Account` (`OperatorMfa.cs`, `OperatorSession.cs`), `Sigyll.Portal/Components/Account` (`StaffMfa.cs`, `PortalSession.cs`) |
| Certificate content control | Partial | Certificate profiles fix key algorithm, extensions, key usage and SAN types; CSR proof of possession checked; DNS names must be domain-validated unless an RA approved the request; a name of a type the CA does not know or the profile does not list is refused on every route; whether a request needs review is decided from the CA's own profile. **Gap:** the CA takes the portal's word that RA staff approved a request (the approval reference is recorded, not verified) | `CertificateIssuanceService`, `DomainValidationService` |
| Serial and lifecycle integrity | Partial | Archive instead of delete; renewal lineage kept; revocation history kept; an issued certificate is deleted only after it expired or was revoked and is on the CRL; a CA with children or issued certificates cannot be deleted, and moves between trust domains only with everything under it, by an Admin. **Gap:** tombstones so no issued serial is ever forgotten, trust domain deletion takes unexpired certificates with it, an unrevoked CA that issued nothing can be deleted | [ROADMAP.md](../../ROADMAP.md) Phase 13 |
| System hardening | Partial | Non-root containers with pinned images; security headers, HSTS, HTTPS redirect; generic error pages; the RA portal signs each call to the RA API with its own key (one signature for one request, taken once), and the CA holds only public keys it can revoke; the shared key of earlier releases, where a deployment still sets it, is compared in constant time, and outside Development Sigyll won't start with the published placeholder or a short key; URLs from certificates and requesters, and the portal's sign-in provider, can't reach private, loopback or cloud-metadata addresses unless the deployment lists the host, with size and redirect limits; folder import reads only from one folder the deployment names, and no other page takes a path on the server; publishing stays inside deployment-approved folders with plain file names. a content security policy that refuses inline scripts, enforced on the CA and the RA portal. **Gap:** mutual TLS for the RA API is not built (its calls are signed instead), and a signed call's one-time id is remembered per CA instance, not across instances | `Sigyll.ServiceDefaults/SecurityHeaders.cs`, `Sigyll.ServiceDefaults/OutboundFetch.cs`, `PublishingPathPolicy.cs`, `Sigyll/Dockerfile` |
| Multi-person control | Planned | Two authorized people required for CA key generation, CA key export or destruction, and CA deletion | |
| Tamper-evident audit | Planned | Hash-chained audit records with periodic checkpoints signed by an HSM key; export for the auditor; retention policy | |
| Certificate status (OCSP) | Planned | RFC 6960 OCSP responder alongside CRLs | [ROADMAP.md](../../ROADMAP.md) Phase 7 |
| Policy and practice documents | Planned | A Certificate Policy and Certification Practice Statement in RFC 3647 form, key ceremony scripts, incident response and business continuity procedures | |

## Plan

The remaining work is sequenced so each step leaves Sigyll more defensible than the last.

1. **Secure foundation.** CI gates (including licences), signed releases, container and web hardening with an
   enforced content security policy, and the outbound and publishing limits are done. Operators and RA staff must
   use a second factor, with lockout and session limits, and every sign-in and security change is audited. Still to
   do: a second reviewer and one required approval on the main branch. Mutual TLS for the RA API comes with the API
   work, after step 3.
2. **Keys under control.** Cloud HSM keys, trust domains that require HSM-held CA keys, and CA keys on a PKCS #11
   HSM are done. Still to do: tests against the chosen HSM model (FIPS 140-3 Level 3), and multi-person control for
   key ceremonies, export and destruction.
3. **Nothing happens unseen.** A tamper-evident audit trail with signed checkpoints and auditor export; the
   lifecycle integrity work, so no issued serial can be lost.
4. **Ready for an auditor.** A Certificate Policy and Certification Practice Statement, key ceremony scripts,
   incident response and continuity procedures, and a readiness assessment against the WebTrust criteria.

This page is updated as each item lands.
