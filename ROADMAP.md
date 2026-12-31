# Sigyll Roadmap — Toward EJBCA Feature Parity

**Vision**: A modern, .NET-native Certificate Authority and PKI management platform with first-class UDAP/FHIR support. Lightweight enough for dev/test, capable enough for production.

**Audit readiness**: the controls CA audits examine, their status and the plan for the rest are tracked in
[Sigyll/docs/AUDIT-READINESS.md](Sigyll/docs/AUDIT-READINESS.md).

## Phase 1: Foundation (Complete)
- [x] Project scaffolding (Blazor Server, FluentUI v4, PostgreSQL, Serilog)
- [x] Data model: Community, CaCertificate (self-ref hierarchy), IssuedCertificate, CRL, CertificateRevocation, CertificateProfile, Job/JobExecution
- [x] Trust Domains page (first called Trust Domains page): tree view + detail panel (extensions, SANs, general info)
- [x] Drag & drop import: .pfx, .cer, .pem, .crl with auto-detection (role, chain matching via AKI/SKI)
- [x] CRL import with signature validation, CRL number tracking, next update
- [x] Bulk import from PKI generator certstores directory
- [x] Communities page (CRUD)
- [x] ASN.1 structure viewer (collapsible tree with OID friendly names, parsed values)
- [x] Dashboard page (expiry warnings, community summary, deep-linking to certs)

## Phase 2: Certificate Issuance & Profiles (Complete)
- [x] Profile CRUD page with preset profiles (Root CA, Intermediate CA, UDAP Client, SSL Server)
- [x] Certificate generation engine using .NET CertificateRequest + BouncyCastle
- [x] "Issue Certificate" flow from Explorer: select issuing CA → pick profile → fill subject/SANs → generate
- [x] Root CA self-signed generation
- [x] Intermediate CA generation (signed by parent)
- [x] End-entity cert generation with full extension control
- [x] ECDSA support alongside RSA
- [x] Certificate download (.pfx, .cer, .pem)
- [x] Certificate renewal (re-key with new key pair, re-sign with same key)

## Phase 3: Revocation & CRL Management
- [x] Revoke certificate action from Explorer (select reason code)
- [x] CRL generation using BouncyCastle X509V2CrlGenerator
- [x] Auto-increment CRL number from last known CRL
- [x] CRL publishing endpoint (HTTP GET returns DER-encoded CRL) — `Sigyll.Certificate.Server`
- [ ] CRL viewer in Explorer (show revoked serials, dates, reasons)
- [ ] Delta CRL support

## Phase 4: Job Scheduler & Monitoring
- [x] BackgroundJobScheduler — `RecurringJobHostedService` with cron schedules in the `RecurringJobs` table
- [x] CRL auto-renewal job (regenerate before NextUpdate)
- [ ] Certificate expiry reminder job (configurable window: 30/60/90 days)
- [ ] Jobs page: CRUD, execution history, manual "Run Now"
- [ ] Dashboard integration: expiring certs widget, overdue CRLs, job status
- [ ] Email/webhook notifications for expiry and job failures

## Phase 5: Certificate Store Providers
- [ ] ICertificateStoreProvider interface finalization
- [ ] File system provider (read/write PFX/PEM on disk)
- [ ] Database provider (current default — PFX bytes in PostgreSQL)
- [x] PKCS#11 / HSM provider (private keys never leave HSM) — `Sigyll.Pkcs11`, tested against SoftHSM in CI
- [ ] Google Cloud KMS provider
- [ ] HashiCorp Vault provider (Transit secrets engine for signing, PKI engine for issuance)
- [x] Export to Vault KV, per file: the `.cer`/`.p12`/`.crl` buttons write to a KV v2 secret that mirrors the trust domain hierarchy
- [x] Back up a whole trust domain to Vault KV (per-trust-domain switch in Settings; P12 files only for a KeyCustodian who asks)
- [ ] Export to Vault KV: saved export sets a key custodian sends to a KV v2 secret (design: Sigyll/docs/VAULT-KV-EXPORT.md)
- [ ] Azure Key Vault provider
- [ ] AWS CloudHSM / KMS provider
- [ ] Provider configuration UI (select per-community or per-CA)

## Phase 6: Protocol Support
- [ ] **EST (RFC 7030)** — Enrollment over Secure Transport (simpleenroll, simplereenroll, cacerts, csrattrs)
- [ ] **SCEP** — Simple Certificate Enrollment Protocol (legacy device support)
- [ ] **CMP (RFC 4210)** — Certificate Management Protocol (cert requests, revocation, key update)
- [ ] **ACME (RFC 8555)** — Automated Certificate Management Environment (Let's Encrypt-style) — see **Phase 12** for the full breakdown (portal-first sequencing, EAB, ARI) and UDAP applicability analysis
- [ ] **REST API** — Full CRUD for certs, CRLs, profiles, communities, jobs
- [ ] API authentication (API keys, mTLS, OAuth2)

## Phase 7: OCSP Responder
- [ ] OCSP responder endpoint (RFC 6960)
- [ ] Delegated OCSP signing certificate support
- [ ] OCSP response caching
- [ ] OCSP stapling support
- [ ] Configurable per-CA (CRL-only vs OCSP vs both)

## Phase 8: UDAP/FHIR-Specific Features
- [ ] UDAP community trust chain validation (full chain build + CRL check)
- [ ] UDAP metadata generation (.well-known/udap)
- [ ] UDAP-specific certificate profiles (SANs with FHIR URIs, UDAP EKUs)
- [ ] TEFCA certificate support (tracked on the [TEFCA project board](https://github.com/users/JoeShook/projects/3)):
  - [ ] TEFCA certificate presets ([#62](https://github.com/JoeShook/Sigyll/issues/62))
  - [ ] TEFCA certificatePolicies extension ([#63](https://github.com/JoeShook/Sigyll/issues/63))
  - [ ] NPI otherName in the SAN ([#64](https://github.com/JoeShook/Sigyll/issues/64))
  - [ ] TEFCA SAN builder, waiting on the published SAN format ([#65](https://github.com/JoeShook/Sigyll/issues/65))
  - [ ] Exchange-purpose authorization and bulk revocation ([#66](https://github.com/JoeShook/Sigyll/issues/66))
  - [ ] TEFCA conformance check ([#67](https://github.com/JoeShook/Sigyll/issues/67))
- [ ] Certification & Endorsement JWT generation
- [ ] Community trust anchor distribution
- [ ] Conformance testing integration (validate certs against UDAP spec)

## Phase 9: Security & Compliance
- [x] Role-based access control (RBAC) — Admin, CaOperator, Auditor, KeyCustodian (key export only; Admin does not include it). RA roles come with the portal
- [x] Full audit logging (who did what, when, to which cert) — append-only `AuditEvents` table, enforced by the database
- [x] Audit log viewer (Audit Trail page); export and tamper-evident checkpoints still to come
- [ ] Multi-person control for CA key generation, key export or destruction, and CA deletion
- [x] Mandatory MFA for operators (authenticator app or passkey), account lockout, idle and maximum session length
- [ ] RA (Registration Authority) workflows — request/approve/reject
- [ ] Key escrow / key recovery
- [ ] FIPS 140-3 compliance mode (HSM-only key generation) — Cloud HSM keys, the per-trust-domain "CA keys in an HSM" rule and the PKCS #11 provider are done; tests against the chosen HSM model still to come
- [ ] Certificate Policy / Certification Practice Statement (RFC 3647), key ceremony scripts
- [ ] **CAA record checking at issuance (RFC 8659)** — enforce `issue`/`issuewild`/`iodef` for every issuance path (portal + ACME), with DNSSEC-validated lookups (SC-085v2, mandatory Mar 2026 for public CAs). *Baseline CAA was a roadmap gap; see Phase 12b for the ACME-specific RFC 8657 extensions.*
- [ ] Certificate transparency (CT) log submission — record precerts/SCTs (effectively mandatory in browsers since 2018); consider exposing high-assurance CT *monitoring* (known-good inventory vs. CT stream) as a product feature
- [ ] Policy constraints enforcement (name constraints, path length)

### 9a: Operator single sign-on (OpenID Connect)
Let operators sign in through the organization's identity provider (Entra ID, Okta, ADFS, Keycloak, Ping) so the
provider's own MFA, such as an enforced Duo prompt, applies, and leaving the organization ends Sigyll access.
Generic OpenID Connect only: no provider names or tenant details in the repository; they come from configuration
and Vault. *Changes how operators sign in — design to be agreed with Joe before building.*
- [ ] OpenID Connect sign-in (authorization code + PKCE) alongside local accounts; provider, client ID and scopes
      from configuration, the client secret from Vault
- [ ] Accept the provider's MFA: require an `amr`/`acr` value that shows a second factor (configurable), and refuse
      the sign-in otherwise rather than falling back to a password-only session
- [ ] Map provider groups to Sigyll roles (Admin, CaOperator, Auditor, KeyCustodian), or keep role assignment in
      Sigyll; decide which. KeyCustodian stays assignable only in Sigyll either way
- [ ] Just-in-time operator records linked by the provider's subject, so the audit trail names the person
- [ ] Break-glass: at least one local account with its own second factor stays usable when the provider is down,
      and every break-glass sign-in is audited
- [ ] Session limits (idle, maximum length) still apply to SSO sessions; sign-out ends the Sigyll session
- [ ] Optional: OpenID Connect back-channel logout so disabling someone at the provider ends open sessions
- [ ] Desktop integration testing: a Keycloak container in the AppHost (opt-in), with a realm imported from the
      repository holding test users, groups and TOTP/WebAuthn required actions; automated tests drive sign-in
      against it
- [ ] Later: the same for the RA portal's staff (RA officers), separate from requesters' passkey sign-in

## Phase 10: Operations & Scale
- [ ] High availability (multi-instance with shared DB)
- [ ] Database support: PostgreSQL (primary), SQL Server, MySQL
- [ ] OpenTelemetry integration (traces, metrics)
- [ ] Health check endpoints
- [ ] Docker / Kubernetes deployment manifests
- [ ] Backup/restore for cert stores and DB
- [ ] Import/export in standard formats (PKCS#7 bundles, PEM chains)
- [ ] Bulk operations (renew all expiring, revoke by profile, etc.)

## Phase 11: Advanced CA Features
- [ ] Cross-certification (bridge CA)
- [ ] Certificate hold / unrevoke (reason code 6)
- [ ] Name constraints (permitted/excluded subtrees)
- [ ] Policy mapping between communities
- [x] Certificate archival (soft delete with retention)
- [ ] Subordinate CA provisioning (issue sub-CA certs for external CAs)
- [ ] Multi-algorithm support (RSA, ECDSA, Ed25519, Ed448)
- [x] Post-quantum certificates (local keys, .NET 10): ML-DSA-44/65/87, all 12 SLH-DSA parameter sets, composite ML-DSA (draft-ietf-lamps-pq-composite-sigs), and ML-KEM-512/768/1024 subject keys. Covers issuance, CSR proof-of-possession, CRL signing, chain checks, and PFX import. Requires OpenSSL 3.5+ or Windows CNG with PQC. Vault Transit and GCP KMS cannot sign these keys.
- [x] Post-quantum chain policy per trust domain (Allow / Warn / Refuse) for a post-quantum certificate under a classical CA anywhere up to the root, applied to profile, CSR and re-sign issuance; key algorithm and a mixed-chain warning in chain validation. See [PQC-CHAINS.md](Sigyll/docs/PQC-CHAINS.md).
- [ ] Post-quantum CA keys in hardware: ML-DSA through PKCS #11 3.2 (`CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`; Luna firmware 7.9+, SoftHSMv2 after 2.7.0).

## Phase 12: Certificate Request Portal & ACME Automation
**Sequencing**: Build the authenticated request portal first (manual / RA-driven issuance), then layer ACME automation on top once the issuance + approval flows are proven. The portal establishes the vetted trust relationship that ACME (via EAB) automates.

### 12a: Certificate Request Portal (authenticated)
- [ ] **Authentication: ASP.NET Core Identity (.NET 10) with passkeys (WebAuthn/FIDO2)** as the primary, phishing-resistant login — built-in support via `SignInManager.MakePasskeyCreationOptionsAsync` / `PerformPasskeyAttestationAsync` / `PasskeySignInAsync` and `IdentityPasskeyOptions`. The Blazor Web App template ships passkey management + login UI out of the box.
  - [ ] Explicitly set `IdentityPasskeyOptions.ServerDomain` (Relying Party ID) — don't rely on the host header for a CA
  - [ ] Cross-device (hybrid) flow supported automatically by the browser/authenticator (scan QR with phone → biometric → done)
  - [ ] External OIDC login as a fallback/alternative (reuse Duende IdentityServer, or external IdP)
  - [ ] *Note: passkeys prove key possession (authentication), NOT that the requester is a real, vetted person/org — see identity proofing below*
- [ ] **Identity proofing ("real person / real org")** — a separate layer from authentication, since a CA must not issue to an imposter:
  - [ ] Third-party proofing for individuals (Persona / Stripe Identity / Onfido / ID.me) for higher assurance (NIST IAL2-ish: gov-ID + liveness)
  - [ ] Organizational vetting for orgs: domain control + business validation, surfaced to the RA
  - [ ] Optional phone/SMS OTP for phone-number ownership (weaker; SIM-swap risk — not a substitute for the above)
  - [ ] **The proofing gate is what mints the EAB credential consumed by ACME in 12b** — one-time human vetting enables later automation
- [ ] Self-service "Request a Certificate" wizard: pick community/trust domain → profile → subject/SANs → submit (upload CSR or generate key pair)
- [ ] Request queue + RA approval workflow (request → review → approve/reject → issue) — ties into Phase 9 RA roles
- [ ] CSR upload, parse, and validation against the selected certificate profile
- [ ] Requester dashboard: track request status, download issued certs, view expiry
- [ ] Email notifications on request state changes
- [ ] Account scoping: a logged-in user may only request under authorized communities/trust domains

### 12a-sec: RA ↔ CA authentication
- [x] **Signed calls.** The portal signs every call to the RA API with its own key, EC P-256 (ES256) or ML-DSA-65,
      each key under its one algorithm and the CA's list of algorithms a setting (one token for one request: method, path, body hash, 60 seconds, taken once); the CA holds only public keys, registered on its
      Portal Keys page or named in `Ra:CallerKeys`, with expiry, overlap for replacing a key, and revocation. The same
      in every environment: the AppHost makes a key pair for each run. See `Sigyll/docs/guide/portal-ca-connection.md`
- [ ] Delete the shared key (`X-RA-ApiKey`, `Ra:ApiKey`, `Portal:RaApiKey`, `RaApiKey.cs`) once every deployment has
      moved over; until then it is taken only where `Ra:ApiKey` is still set
- [ ] One memory of used token ids for all CA instances (today each instance keeps its own)

**Mutual TLS, if still wanted on top.** The mTLS mode in `RaAuth` can't work yet: Kestrel never requests a client
certificate, the portal attaches none, nothing issues one, and in Development the portal accepts any server
certificate. *Changes where a private key is held — design to be agreed with Joe before building.*
- [ ] A dedicated HTTPS endpoint on Sigyll for the RA API (e.g. 7201) with `ClientCertificateMode.RequireCertificate`;
      `/api/ra/*` answers only there, so operators' browsers on 7200 are never asked for a certificate
- [ ] Sigyll issues the portal's client certificate from an RA CA it holds; the RA API accepts a caller only if its
      certificate chains to that CA, carries the clientAuth EKU, is in date and not revoked (allow-list as a backstop).
      Issuance and revocation are recorded in the audit trail
- [ ] The portal's private key lives in Vault KV (no key files, no copied passwords): on first run the AppHost has
      Sigyll issue the certificate into Vault, and the portal loads it at startup
- [ ] The portal validates Sigyll's server certificate (drop `DangerousAcceptAnyServerCertificateValidator`); trust the
      Aspire development certificate in Development
- [ ] Renewal before expiry, and revocation that takes effect without a restart
- [ ] Tests: no certificate, wrong CA, expired, revoked and wrong-EKU callers are refused; the portal's calls succeed

### 12b: ACME Server (RFC 8555)
The first slice runs in the portal (`Sigyll.Portal/Services/Acme`, off unless `Acme:Enabled`) and issues through the RA API. See `Sigyll/docs/guide/acme.md`.
- [x] ACME directory + newNonce endpoints
- [ ] Account management (newAccount, JWS-signed requests, key rollover)
  - [x] newAccount, account lookup, contact update and deactivation; requests signed with ES256, ES384 or RS256
  - [ ] Key rollover (keyChange)
- [x] Order flow: newOrder → authz → challenge → finalize → certificate (DNS names; no wildcards yet)
- [ ] Challenge validation: http-01, dns-01, tls-alpn-01 (RFC 8737)
  - [x] http-01
  - [ ] dns-01 and tls-alpn-01
  - [ ] Wildcard names (need dns-01)
  - [ ] Authorization reuse across orders, and authorization deactivation
  - [ ] **DNSSEC-validated lookups** for CAA + DNS-based DCV — CA/B Forum Ballot SC-085v2, mandatory for publicly-trusted CAs since **March 2026**
- [ ] **CAA enforcement (RFC 8659 baseline)** at issuance — check `issue`/`issuewild` before signing (applies to *all* issuance, see Phase 9)
- [ ] **ACME CAA extensions (RFC 8657)** — honor `accounturi` (lock issuance to a named ACME account; maps to EAB-vetted accounts) and `validationmethods` (restrict accepted challenge types). CA/B Forum Ballot SC-098v2 → mandatory for publicly-trusted CAs **March 2027**; Chrome Root Program already requires it for ACME-supporting CAs (**Feb 2026**). *Scope note: Baseline Requirements bind publicly-trusted CAs, not private UDAP trust — implement for UDAP server certs that may need public trust and as an EJBCA differentiator.*
- [x] CSR-driven issuance applying Sigyll certificate profiles (one profile and trust domain, set by id in `Acme:ProfileId` / `Acme:TrustDomainId`)
- [ ] Revocation (revokeCert)
- [x] **External Account Binding (EAB)** (RFC 8555 §7.3.4) — bind ACME accounts to portal-vetted accounts so automated issuance stays scoped to vetted identities
  - [ ] Portal pages for RA staff to create and revoke external account keys (the service exists; there is no UI yet)
  - [ ] List ACME-issued certificates on the requester's dashboard
- [ ] Rate limits on newNonce and newAccount per client address
- [ ] **ARI (RFC 9773)** — renewalInfo endpoint advising clients on renewal windows / load staggering
- [ ] ACME profiles (draft-ietf-acme-profiles) — let clients request a named cert profile (e.g. `udap-server`)
- [ ] Test against Certes / certbot

### UDAP applicability (analysis)
- **UDAP server certs — good fit.** The URI SAN authority is a reachable FHIR host, so domain-control challenges (http-01/dns-01/tls-alpn-01) are meaningful. Sigyll issues with the UDAP profile (URI SAN + KU/EKU) under the community anchor. Renewal automation is high-value for long-running servers.
- **UDAP client certs — pure ACME DV is a poor fit.** Client identifiers aren't necessarily web-reachable, and UDAP communities require organizational vetting that ACME's unattended domain-validation model doesn't provide.
- **EAB is the bridge.** The portal/RA performs the one-time vetting and issues EAB credentials; ACME then automates (re)issuance + renewal scoped to that vetted account's authorized identifiers — for both server and client certs. This is *why the portal comes first*.
- **No standardized "ACME-for-UDAP" profile exists today** — this would be a Sigyll / UDAP-community design effort (likely building on draft-ietf-acme-profiles).

## Phase 13: Certificate Lifecycle Integrity & Key-Egress Auditing
**Principle**: a CA must never forget a serial number it signed until that serial expires, and must never lose the ability to sign a CRL that covers it. Today a few clicks can violate both: deleting an unrevoked issued cert erases the serial (making it unrevocable — there is no revoke-by-serial), and deleting a CA removes its CRLs, its `CertificateRevocations` history, and destroys its remote signing key.

**Sequencing matters** — each item depends on the previous:

1. [x] **Authentication on the CA app** — the main Sigyll host currently has no login; download endpoints (including `.p12` with private keys) are anonymous. Prerequisite for any "who did this" attribution, and closes an open key-disclosure hole. Reuse the 12a Identity/passkey stack or the RA endpoints' mTLS/API-key pattern.
2. [x] **Key-egress / download audit table** — part of the audit trail (`key.exported`, recorded before the key is released) — record every artifact that leaves the CA: cert id + entity type, artifact kind (`p12`, `p12+chain`, `cer`, `pem`, `key-clipboard`), whether it contained private key material, authenticated user, remote IP, user agent, timestamp. Download counts fall out as queries.
   - "Copy Key" (clipboard PKCS#8 export) is a release event, same as a download
   - CSR-issued and portal-issued certs are **released at birth** — the CA never held the key
   - Remote-key certs (Vault/KMS, no PFX) are provably contained unless the cert itself was exported
   - "To where" is honestly limited to IP + user agent; final destination is unknowable server-side
3. [x] **Revoke-before-delete gate** — done in 1.87.2 as a refusal instead: an issued certificate that is neither revoked nor expired cannot be deleted, wherever its key is, and a revoked one only once it is on the CRL. The original idea: deleting an unexpired cert whose key material ever left containment (per the audit table) auto-revokes + regenerates the CRL first, so the serial lands in `CertificateRevocations` before the row dies. Provably-contained certs may delete silently; expired certs are exempt (CRLs may drop entries after expiry). Fix the inverted delete-impact warning: today the safe case (already revoked) warns and the dangerous case (live cert) is silent.
4. [ ] **Tombstones + lineage family table** — a retained record (serial, thumbprint, subject, notAfter, family id, monotonic version counter) that survives any delete. One table solves: version-index reuse after delete, revocability of deleted certs, lineage gaps when a middle generation is deleted (`RenewalOfId` is SetNull), and gives ACME ARI (12b) a durable "replaces" handle. Builds on the `Version`/`RenewalOfId` columns already shipped.
5. [ ] **CA-deletion hardening** — block CA deletion while any unexpired issued serial exists (including archived/tombstoned); never delete `CertificateRevocations` history; make remote key destruction its own explicit, loudly-confirmed step instead of a delete side effect (a destroyed CA key = permanent loss of CRL signing for the whole subtree).
6. [ ] **UI posture** — archive as the prominent action; hard delete demoted to a danger zone gated on the rules above.

## Done: Rename "Community" to "Trust Domain"
- [x] Rename entity `Community` → `TrustDomain` and `CommunityBaseUrl` → `TrustDomainBaseUrl`
- [x] Rename `CommunityId` foreign keys across all entities (CaCertificate, IssuedCertificate, etc.)
- [x] Rename tables and columns in PostgreSQL
- [x] Update all services, ViewModels, and UI references
- [ ] **Rationale**: "Community" conflicts with the UDAP specification's use of the same term. "Trust Domain" is standard PKI terminology for a group of entities sharing a common trust anchor and policy.

## Backlog: Fluent UI 5 migration
Fluent UI Blazor 5 (`Microsoft.FluentUI.AspNetCore.Components` 5.x) rewrote the component API, so moving to it is a
UI migration rather than a package bump. Dependabot holds the packages at 4.x (`.github/dependabot.yml`) until then.
- [ ] Inventory the breaking changes against Sigyll's use: 46 Razor files across `Sigyll`, `Sigyll.UI` and
      `Sigyll.Portal` (heaviest: FluentButton, FluentTextField, FluentSelect, FluentDialog, FluentDataGrid, FluentTreeView)
- [ ] Known breaks from the first attempt: `FluentSelect` needs `TValue`, `bind-Value`/`bind-Mode` bindings changed,
      `DesignThemeModes` and the theme toggle (`MainLayout.razor`, the Portal's `ThemeToggle.razor`)
- [ ] Recheck the DataGrid resize workaround (`sigilFreezeResizableGrids`, `.actual-resize-handle`) and the tree's
      shadow-DOM hooks in `wwwroot/js/sigyll.js` (context menu, highlight, drag-to-renew)
- [ ] Recheck the content security policy: no new inline scripts
- [ ] Remove the Fluent UI ignore rule from `.github/dependabot.yml`

## Standards Watch (CA/Browser Forum mandates)
Tracked because they shape Phase 9 (CAA/CT) and Phase 12b (ACME). These are **Baseline Requirements for publicly-trusted CAs** — they do not legally bind private UDAP/FHIR trust, but matter for UDAP server certs needing public trust and as an EJBCA differentiator.

| Requirement | Ballot / source | Status |
|---|---|---|
| DNSSEC validation for CAA + DCV | CA/B Forum SC-085v2 (Jun 2025) | Mandatory **Mar 2026** (live) |
| ACME CAA support required of ACME CAs | Chrome Root Program Policy | Live since **Feb 2026** |
| RFC 8657 ACME CAA extensions (`accounturi`, `validationmethods`) | CA/B Forum SC-098v2 (May 2026) | Mandatory **Mar 2027** |
| Baseline CAA checking (RFC 8659) | CA/B Forum Baseline Requirements | Mandatory since Sep 2017 |

Background reading (Red Sift, Ivan Ristic):
- RFC 8657 ACME CAA extensions — https://redsift.com/blog/acme-caa-extensions-rfc-8657
- High-assurance CT monitoring — https://redsift.com/guides/a-guide-to-high-assurance-certificate-transparency-monitoring

## Architecture Notes
- **Stack**: .NET 10+, Blazor Server (InteractiveServer), FluentUI v5, PostgreSQL, BouncyCastle, Serilog
- **Location**: its own repository (extracted from udap-dotnet's `examples/CA/` with history)
- **UI patterns**: Follow TouchStoneNginxProxy and MimeScope (FluentUI v4, code-behind, dark theme)
- **Trust Domains**: Generic PKI hierarchy separator (formerly "Communities"), not tied to UDAP semantics
- **Key principle**: Import-first + generate. Support both bringing in existing PKI and creating new hierarchies.

## EJBCA Comparison Reference
EJBCA is the benchmark for feature completeness. Key differentiators for Sigyll:
1. **UDAP-native** — first-class UDAP/FHIR community support (EJBCA has none)
2. **.NET ecosystem** — integrates naturally with ASP.NET Core, Duende IdentityServer
3. **Modern UI** — FluentUI vs EJBCA's JSF/PrimeFaces
4. **Lightweight** — single app vs EJBCA's JBoss/WildFly stack
5. **Developer-friendly** — designed for PKI management workflows, not just CA operations
