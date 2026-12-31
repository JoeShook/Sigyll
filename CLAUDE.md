# CLAUDE.md

Guidance for Claude Code (claude.ai/code) when working in the **Sigyll** repository.

## Project Overview

**Sigyll** is a modern, .NET-native Certificate Authority (CA) and PKI management platform with first-class UDAP/FHIR support — a lightweight, developer-friendly alternative to EJBCA. It provides a Blazor web UI for creating, importing, and managing X.509 certificate hierarchies, CRLs, DIDs, and Verifiable Credentials, with local or remote (HashiCorp Vault Transit, GCP KMS) signing.

- **Repository**: https://github.com/JoeShook/Sigyll
- **Maintainer**: Joe Shook (joeshook@gmail.com)
- **Heritage**: Extracted from `JoeShook/udap-dotnet` (`examples/CA/`, then named **Sigil**) on 2026-06-07 with full git history preserved, then renamed Sigil → Sigyll. See memory `sigyll-extraction` for the case-sensitive rename gotchas.

## Stack
- .NET 10, Blazor Server (InteractiveServer), Microsoft FluentUI v5
- PostgreSQL (Npgsql + EF Core), BouncyCastle, Serilog; recurring jobs via the built-in `RecurringJobRunner` (Cronos)
- .NET Aspire orchestration (AppHost) + HashiCorp Vault (Transit signing)

## Solution layout (`Sigyll.slnx`)
- **Sigyll** — Blazor Server host (Program.cs, DI, config, download API)
- **Sigyll.Common** — entities, EF Core (`SigyllDbContext`), services, ViewModels (no UI deps)
- **Sigyll.UI** — Razor Class Library (all Blazor components/pages)
- **Sigyll.Did / Sigyll.Vc** — DID documents + Verifiable Credential issuance/verification
- **Sigyll.Vault / Sigyll.Vault.Hosting** — Vault Transit signing + Aspire hosting integration
- **Sigyll.Gcp** — GCP KMS signing + publishing
- **Sigyll.FileSystem** — filesystem CRL/cert publishing
- **Sigyll.Certificate.Server** — static host for CRLs/certs
- **Sigyll.AppHost / Sigyll.ServiceDefaults** — Aspire orchestrator + defaults
- **Sigyll.Status.App** — .NET MAUI status app (read-only; signs in through the browser). Not in `Sigyll.slnx`: it needs the MAUI workloads. See its README
- **_tests/Sigyll.Signing.Tests** — xUnit + Shouldly

## Build / Run / Test
```bash
dotnet build Sigyll.slnx

# Full stack via Aspire (Vault + Sigyll + cert server) — opens an Aspire dashboard.
# Sigyll runs in a Linux container by default (OpenSSL 3.5, every post-quantum algorithm); a code change needs the image rebuilt.
dotnet run --project Sigyll.AppHost/Sigyll.AppHost.csproj
# The same with Sigyll directly on this machine (debugger, hot reload, only the algorithms this OS has)
dotnet run --project Sigyll.AppHost/Sigyll.AppHost.csproj --launch-profile https-native

# Standalone app (local signing, no Vault) — https://sigyll.dev.localhost:7200 (portal: https://sigyll-portal.dev.localhost:7124)
# Needs ConnectionStrings:SigyllDb in user secrets, once (see Database)
dotnet run --project Sigyll

# Tests — use Shouldly, NOT FluentAssertions (see Conventions)
dotnet test _tests/Sigyll.Signing.Tests

# PKCS #11 token tests against SoftHSM in a Linux container (they skip in a plain run without SoftHSM)
./tools/softhsm/run-token-tests.ps1

# The same tests on Windows, with SoftHSM reached over TCP like a network HSM (tools/pkcs11-relay/README.md)
./tools/pkcs11-relay/run-token-tests.ps1
./tools/pkcs11-relay/run-token-tests.sh    # the same on macOS and Linux

# Pictures of every admin page, a few dialogs and the phone menu (desktop and phone, light and dark) from a throwaway Sigyll; look at them after a UI change
SIGYLL_LOOK_SHOTS=<folder> dotnet test _tests/Sigyll.Integration.Tests --filter FullyQualifiedName~LookScreenshots
# Only some of them: SIGYLL_LOOK_ONLY=dark-dialog,phone-light-jobs (parts of the picture names)
# The same for the portal's pages
SIGYLL_LOOK_SHOTS=<folder> dotnet test _tests/Sigyll.Portal.Integration.Tests --filter FullyQualifiedName~PortalLookScreenshots

# A browser signs a new person in to a running portal through the accounts server: confirmed address, authenticator
# app, lockout, forgotten password (needs the AppHost up; skipped without SIGYLL_PORTAL_URL; _tests/Sigyll.Portal.E2E/README.md)
# Rule: tests that set off a limit (lockout, rate limits) are marked [RateLimitFact] and run only against a portal and accounts server on this machine, never a deployed one
SIGYLL_PORTAL_URL=https://sigyll-portal.dev.localhost:7124 SIGYLL_MAILPIT_URL=http://localhost:8025 dotnet test _tests/Sigyll.Portal.E2E

# SQL style check for Flyway migrations
python tools/sql-lint/check_sql.py
```

Under the AppHost, mail goes to `dev-mailpit`, a persistent container shared with other AppHosts that describe it the same way (inbox at http://localhost:8025; `Mail` in `Sigyll.AppHost/appsettings.json`). The portal signs people in through an accounts server at https://accounts.dev.localhost:7300 (`LocalAccounts`, see `Sigyll.AppHost/LocalAccounts.cs`): the one already answering on that port if there is one, otherwise the AppHost runs it as a project from its source beside this repository, and with neither the portal signs people in itself.

The CA's Import page reads only from the folder in `Import:Folder` and is off without it. Under the AppHost set `Sigyll:ImportFolder` (a full path on this machine) in its user secrets; container mode mounts it read-only at `/import`. The AppHost also lists the accounts server's host in the portal's `OutboundFetch:AllowedHosts`, since the portal connects to no sign-in provider at an inside address that is not listed.

## Version
Sigyll's version is `<Version>` in `Directory.Build.props` (semantic versioning, started at 1.10.0 on 2026-12-16) and shows in the System panel as `1.10.0 (commit), built ...`. Raise it in the PR that earns it: last number for a fix, middle for a new feature, first for a change that breaks an upgrade. Docs-only and test-only changes leave it alone.

## Database
Under the AppHost, PostgreSQL is an Aspire persistent container (default `sigyll-postgres`; name, volume, image tag and the shared-container Aspire version stamp come from `Sigyll.AppHost/appsettings.json`, overridable in the AppHost's user secrets to share an existing container, e.g. one other AppHosts use). Aspire creates the `sigil` and `portal` databases and injects `ConnectionStrings__SigyllDb` / `ConnectionStrings__PortalDb`. Sigyll.AppHost must stay on the same Aspire version as any AppHost it shares the container with (`SharedPostgresGuard.cs`).
Standalone runs take the connection string from user secrets, set once per project: `dotnet user-secrets set "ConnectionStrings:SigyllDb" "Host=localhost;Database=sigil;Username=sigil;Password=<your password>" --project Sigyll` (portal: `ConnectionStrings:PortalDb`, `--project Sigyll.Portal`). No connection string or database password goes in a committed file, and an app without one stops at start-up and says so (`Sigyll.ServiceDefaults/DatabaseConnection.cs`).
**The app never signs in as the role that owns the tables** (since 1.87.5): Flyway runs as the owner (`postgres` locally), the apps as roles that own nothing (AppHost: `sigyll_app` and `sigyll_portal_app`, made by `AppDatabaseRole.cs`, passwords made by Aspire in user secrets; standalone: `sigil`), set up by `dist/AlloyDB/app_role.sql`. Outside Development an app whose role owns the audit table, or is a superuser, refuses to start (`Sigyll.ServiceDefaults/AuditTrailOwnership.cs`). Tests do the same: `FlywaySchema.CreateAppRoleAsync`; use `OwnerConnectionString` for DDL.
The DB/schema name is lowercase **`sigil`** (see Conventions → case-sensitive heritage); the portal uses database/schema `portal`. The model sets its schema (`HasDefaultSchema`), so connection strings need no `Search Path`.

**Schemas are owned by Flyway, not EF** (since 2026-10-22): `dist/AlloyDB/<db>/<schema>/tables/V*.sql`, run by the `sigil-flyway` / `portal-flyway` AppHost resources before the apps start. Never add EF migrations or call `MigrateAsync`. Every new V file must pass `tools/sql-lint/check_sql.py`: UPPERCASE DDL keywords and types, lowercase unquoted identifiers (`USING btree`), quoted PascalCase table/column names, and `COMMENT ON TABLE`/`COMMENT ON COLUMN` for every table and column. Rules and the add-a-migration steps: `dist/AlloyDB/README.md`. After adding a V file, restart the flyway resource, then rebuild the app.

## Current focus — Phase 12 (see `ROADMAP.md`)
**Certificate Request Portal & ACME Automation**, sequenced **portal-first**:
- **12a Portal** — ASP.NET Core Identity (.NET 10) **passkeys** (WebAuthn/FIDO2) for auth, plus a *separate* **identity-proofing** layer (Persona/Stripe Identity/Onfido/ID.me for individuals; domain + business validation for orgs) and an RA approval workflow.
- **12b ACME server (RFC 8555)** — directory/nonce/account/order/challenge/finalize, revocation, **EAB (RFC 8555 §7.3.4)**, **ARI (RFC 9773)**, ACME profiles (`draft-ietf-acme-profiles`).
- **Key decision**: passkeys are *authentication only*; the **RA/proofing gate mints the EAB credential** that lets ACME automate issuance/renewal for already-vetted accounts. UDAP server certs fit ACME domain-validation; UDAP client certs need EAB on top of portal vetting. No standardized ACME-for-UDAP profile exists yet.

## Conventions & gotchas (learned the hard way)
- **Naming is settled — read `Sigyll/docs/NAMING.md` before renaming anything.** Issuance definitions are **Certificate Profiles** (never "templates"; that word is kept for string templates such as `SubjectTemplate`/`CdpUrlTemplate`, and for DID Templates). Groups of CA hierarchies are **Trust Domains** (never "CA pools", "trust communities" or "realms"). The doc holds the standards, product and healthcare-framework evidence (2026-10-22); revisit it, don't re-argue from taste.
- **Things refer to each other by id, never by name.** A name is for people to read and can change; it is not a reference. A table relates to another by a foreign key to its id: no column that holds another row's name as the link, and no delimited list of names (use a join table). What another service, a client or an export must refer to (a trust domain, a certificate profile, a recipe) has a permanent `PublicId` (`Sigyll.Common/Data/Entities/PublicIds.cs`: `td_...`, `prof_...`, `rcp_...`), set once and never reused; contracts and APIs carry it, and a name beside it is only a label. A name copied onto a record is a snapshot of what the thing was called then, for history, and is commented as one. Look for name-keyed lookups (`x.Name == ...`) when designing a change and raise them before building.
- **The portal's API for apps (`/api/v1`, `/connect/token`) is documented for client developers in `Sigyll/docs/portal-api/`.** Any change an app can see (a route, a field, a problem code, a limit, a default) updates those pages and adds a line to `changelog.md` under the version that ships it, in the same PR. The operator's side is in `Sigyll/docs/guide/` (one page per subject, indexed in its `README.md`; `FEATURES.md` only points there): a change an operator can see updates the fitting guide page in the same PR, and anything about upgrading (deploy order, a setting that must exist, what old data becomes) goes in `Sigyll/docs/UPGRADING.md` under the version that ships it. A guide page says what the product does now; class, file and table names go in `ARCHITECTURE.md` or `SECURITY-ARCHITECTURE.md`. The OpenAPI document (`openapi.json` there, served at `/api/v1/openapi.json`) is made from the endpoints and the XML comments on their types in `Sigyll.Portal/Services/ApiAccess/`: after changing either, write it again with `SIGYLL_WRITE_OPENAPI=1 dotnet test _tests/Sigyll.Portal.Integration.Tests --filter FullyQualifiedName~ApiOpenApiTests`; without the variable that test fails when the copy is stale. `samples/Sigyll.Portal.ApiSample` is the client the docs point at, and `ApiSampleTests` runs it.
- **Tests: use Shouldly (MIT), never FluentAssertions** — FA v8 is paid for commercial use, and this code is used in a for-profit solution.
- **Case-sensitive heritage**: the Sigil→Sigyll rename replaced capital `Sigil` only. Lowercase `sigil` was preserved on purpose because it ties to persisted/external state — do NOT blindly "fix" these:
  - PostgreSQL DB/user/schema name `sigil`
  - JS helper `window.sigilFreezeResizableGrids`, attribute `data-sigil-frozen`
- **Vault (Aspire)**: answers over TLS only, with the development certificate: `https://localhost:8200` from this machine, `https://vault.dev.internal:8200` from another container. Export to Vault refuses any address that is not https. Transit has no folders: Sigyll's keys are the entries named `sigyll-<what it is for>-<id>` (e.g. `sigyll-ca-my-root-ca-3f9a1c2e`) in the shared **`transit`** engine (AppHost `Vault:TransitMountPath`), and its AppRole policy is limited to the `sigyll-` prefix. An engine left at `transit/sigyll` or `sigyll/transit` (both used briefly) is moved back once at start-up, keys included. Persistent init state (unseal key and root token, in plain text: development machine only) at `%LOCALAPPDATA%/Sigyll/vault-vault-init.json`; that random root token is the only one, the fixed `root-token` of earlier versions is revoked on the next start, and no token is ever logged; data in Docker volume **`vault-vault-data`** — never `docker volume rm` it. The `vault-vault` container is persistent, like PostgreSQL: it keeps running after the AppHost stops and the next run reuses it. If it ever gets stuck, `docker rm -f vault-vault` (container only); the next run recreates it and unseals from the volume.
- **Recurring jobs** (Hangfire was removed 2026-10-22): a job is a DI-registered `IRecurringJobDefinition` (stable `JobId` + default cron); its schedule and last outcome live in the `RecurringJobs` table, keyed by `JobId`, so renaming the class is safe but changing `JobId` orphans the row. `RecurringJobHostedService` polls every 30 s (Run Now wakes it); a PostgreSQL advisory lock keeps multiple instances from running the same job.
- **FluentUI v5 DataGrid**: `window.sigilFreezeResizableGrids()` (`Sigyll/wwwroot/js/sigyll.js`) freezes minmax/fr/auto tracks to px at init, so a resize handle works from the first drag. Use `Class="multiline-text"` for wrapping cells. The v5 handles are the `[resize-handle]` and `[actual-resize-handle]` elements in each header cell.
- **Passkeys (LastPass and other authenticators)**: Identity requires `clientExtensionResults` on `PublicKeyCredential<T>` (a required `JsonElement`). LastPass omits it when no extension ran, and `JSON.stringify` also drops the key when `toJSON()` sets it to `undefined`. Adding a passkey then fails with: the attestation credential JSON had an invalid format, missing required property `clientExtensionResults`. Sign-in hits the same rejection. `PasskeyCredentialJson.EnsureClientExtensionResults` (called from `AuditedSignInManager`, so both the operator app and the portal) fills a missing or null map with `{}`, which is what `getClientExtensionResults()` returns when nothing was requested, and leaves a map the authenticator sent alone. Both `PasskeySubmit.razor.js` copies do the same in `serializeCredential` before posting; keep those two files the same. A lapsed prompt is still refused, and `{}` is not a successful attestation. Tests: `_tests/Sigyll.Auth.Tests/PasskeyCredentialJsonTests.cs`. A separate case: an authenticator may give no transports list. Saved as it is, that is a JSON null PostgreSQL's provider can't read back (`Invalid token type: 'Null'`), and every page fails for that user; SQLite reads it fine, so only the PostgreSQL tests catch it. `AuditedUserManager.AddOrUpdatePasskeyAsync` saves an empty list instead (`_tests/Sigyll.Integration.Tests/PasskeyWithoutTransportsTests.cs`).
- **Line endings**: working tree is LF (global git `autocrlf=true`). Prefer the Edit tool / `perl -i` for in-place edits; avoid tools that strip line endings.
- **Git identity / push**: commits are authored `Joe Shook <joeshook@gmail.com>`. Push via **GitHub Desktop** (the `JoeShook` GitHub account) — the machine's active `gh` account is a different org account without write access here.

## Relationship to udap-dotnet
Sigyll has **no code dependency** on the udap-dotnet SDK today. When Phase 8 (UDAP/FHIR features) lands, consume the published `Udap.*` NuGet packages rather than project references.
