# Sigyll — .NET PKI Management Tool

Sigyll is a modern Certificate Authority (CA) and PKI management platform built with .NET. It provides a web-based UI for creating, importing, and managing X.509 certificate hierarchies with support for local and remote (HashiCorp Vault Transit) key storage.

Designed as a lightweight alternative to enterprise CA tools like EJBCA, Sigyll is suitable for development, testing, and production PKI workflows — with first-class support for [UDAP](https://www.udap.org/) (Unified Data Access Profiles) healthcare security.

## Built for audited PKI

Sigyll is a Certificate Authority with a separate Registration Authority, built to run a CA that can pass the
audits CAs are held to (WebTrust for CAs, ETSI EN 319 411, and healthcare frameworks such as DirectTrust).

- **CA and RA separation.** The RA portal vets requesters and never holds CA keys; only the CA signs.
- **Keys outside the application.** CA keys can live in HashiCorp Vault Transit or Google Cloud KMS and never leave
  them; locally held keys are encrypted with a master key kept in Vault.
- **Least privilege.** Auditor, CA Operator, Admin and Key Custodian roles; private-key export is its own role.
- **An append-only audit trail** of every issuance, revocation, key export, operator change and sign-in, enforced
  by the database.
- **Secure development.** Every change is built, tested, scanned with CodeQL, checked for vulnerable packages,
  licences and container vulnerabilities, and gets a software bill of materials. Releases carry signed build
  provenance (see [Verifying a release](#verifying-a-release)).

| Read | For |
|---|---|
| [Architecture](Sigyll/docs/ARCHITECTURE.md) | A map of who reaches Sigyll, through which door, and what relying parties read |
| [Security architecture](Sigyll/docs/SECURITY-ARCHITECTURE.md) | How Sigyll protects keys, issuance, revocation and the audit record |
| [Operator guide](Sigyll/docs/guide/README.md) | What Sigyll does, one page per subject, for the people who run the CA and the portal |
| [Upgrading](Sigyll/docs/UPGRADING.md) | Upgrade notes by version: deploy order, settings that must exist, what old data becomes |
| [Portal API](Sigyll/docs/portal-api/README.md) | The reference for apps that call the portal: tokens, certificates, recipes, errors and limits |
| [Audit readiness](Sigyll/docs/AUDIT-READINESS.md) | The controls CA audits examine, what is in place, and the plan for the rest |
| [Security policy](SECURITY.md) | How to report a vulnerability |

## Features

- **Trust Domains** — Hierarchical tree view of Root CA > Intermediate CA > End-entity > CRL chains with detail panel, ASN.1 viewer, and chain validation
- **Certificate Issuance** — Generate Root CAs, Intermediate CAs, and end-entity certificates from configurable profiles (RSA, ECDSA, and post-quantum ML-DSA, SLH-DSA, composite ML-DSA, and ML-KEM)
- **Certificate Profiles** — Preset and custom profiles controlling key algorithm, extensions, key usage, EKU, CDP, AIA, SANs, and more (the standards' term, not "template" — see [docs/NAMING.md](Sigyll/docs/NAMING.md))
- **Import & Auto-Detection** — Drag-and-drop import of .pfx, .cer, .pem, .crl files with automatic role detection and chain matching
- **Chain Validation** — Offline and online validation with CRL checking, AIA issuer resolution, and CDP CRL fetching
- **Renewal** — Re-key (new key pair) and re-sign (same key, new validity) with in-place entity update to preserve child relationships
- **Remote Signing** — HashiCorp Vault Transit or Google Cloud KMS (private keys never leave them)
- **Hybrid Signing** — Issue end-entity certs with local PFX private keys signed by Vault-backed CAs
- **Revocation & CRLs** — RFC 5280 reason codes, CRL generation and scheduled renewal, public CRL and AIA publishing
- **Registration Authority** — Request portal with passkey sign-in, domain validation and an RA approval queue
- **Audit Trail** — Append-only record of every CA operation and operator change
- **Dashboard** — Trust domain health, expiring/expired certs, overdue CRLs, and deep-link navigation
- **Trust Domains** — Independent PKI hierarchies (communities, tenants, environments) — see [docs/NAMING.md](Sigyll/docs/NAMING.md)
- **Download API** — REST endpoints for .cer, .pfx, .pem, and .crl downloads, with key export limited to Key Custodians

See the [operator guide](Sigyll/docs/guide/README.md) for what Sigyll does, subject by subject, [UPGRADING.md](Sigyll/docs/UPGRADING.md) for upgrade notes, and [ROADMAP.md](ROADMAP.md) for planned phases.

## Architecture

```
Sigyll/                       # The CA: Blazor Server host (Program.cs, DI, config, RA and download APIs)
Sigyll.Common/                # Entities, services, ViewModels (no UI dependencies)
│   ├── Data/Entities/        # TrustDomain, CaCertificate, IssuedCertificate, Crl, AuditEvent, ...
│   ├── Security/             # Roles, permissions and the operator context
│   ├── Services/             # Issuance, validation, parsing, import, CRL, audit trail, ASN.1
│   └── Services/Signing/     # ISigningProvider, LocalSigningProvider
Sigyll.UI/                    # Razor Class Library (all CA pages and components)
Sigyll.Portal/                # The RA: request portal, domain validation, RA approval queue
Sigyll.Certificate.Server/    # Lab tool: lists and serves published CA certificates and CRLs
Sigyll.Vault/                 # Vault Transit signing, AppRole login, KV export
Sigyll.Gcp/                   # Google Cloud KMS signing and publishing
Sigyll.Did/, Sigyll.Vc/       # DID documents and Verifiable Credentials
Sigyll.AppHost/               # .NET Aspire orchestrator (PostgreSQL, Flyway, Vault, apps)
Sigyll.ServiceDefaults/       # OpenTelemetry, health checks, security headers
dist/AlloyDB/                 # Flyway schema migrations
```

**Key design principle:** `Sigyll.Common` has zero UI dependencies and can be consumed by CLI tools, APIs, or test harnesses independently.

**Stack:** .NET 10, Blazor Server (InteractiveServer), FluentUI v5, PostgreSQL, BouncyCastle, Serilog

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- [PostgreSQL](https://www.postgresql.org/download/) (15+ recommended)
- [Docker](https://www.docker.com/) (Flyway migrations; Vault Transit via Aspire)

## Getting Started

With the Aspire AppHost (`dotnet run --project Sigyll.AppHost`), steps 1 and 2 happen for you: it runs
PostgreSQL in a persistent container, creates the databases and applies the schema before Sigyll starts. To
use a PostgreSQL container you already run for other projects, see
[Sharing a Postgres you already run](dist/AlloyDB/README.md#sharing-a-postgres-you-already-run).

### 1. Create the PostgreSQL Databases (standalone only)

```sql
CREATE USER sigil WITH PASSWORD '<your password>';
CREATE DATABASE sigil;
CREATE DATABASE portal;
```

Run this as a superuser such as `postgres`, which keeps the databases. `sigil` is the role the apps sign in as; it
gets to read and write rows, and owns nothing, so an app can't switch off its own audit trail
([The app's database role](dist/AlloyDB/README.md#the-apps-database-role)):

```bash
psql -h localhost -U postgres -d sigil -v ON_ERROR_STOP=1 -c "SET sigyll.app_role = 'sigil'" -f dist/AlloyDB/app_role.sql
psql -h localhost -U postgres -d portal -v ON_ERROR_STOP=1 -c "SET sigyll.app_role = 'sigil'" -f dist/AlloyDB/app_role.sql
```

### 2. Apply the Schema (Flyway)

The schemas live in [`dist/AlloyDB`](dist/AlloyDB) as Flyway migrations; the apps never create tables.
The Aspire AppHost runs them automatically before the apps start. Without it, run them as the owner, not as `sigil`:

```bash
read -rsp "postgres password: " FLYWAY_PASSWORD && export FLYWAY_PASSWORD
docker run --rm -e FLYWAY_PASSWORD -v "$PWD/dist/AlloyDB/sigil/sigil:/flyway/sql:ro" flyway/flyway:10 \
  -url=jdbc:postgresql://host.docker.internal:5432/sigil -user=postgres \
  -schemas=sigil -defaultSchema=sigil -locations=filesystem:/flyway/sql migrate
```

See [`dist/AlloyDB/README.md`](dist/AlloyDB/README.md) for the SQL style rules, adding a migration, and
upgrading a database created by older (EF-migrated) builds.

### 3. Run Sigyll (Standalone)

No connection string is in the repository. Set yours once, in the project's user secrets, with the password you gave
the database user in step 1:

```bash
dotnet user-secrets set "ConnectionStrings:SigyllDb" "Host=localhost;Database=sigil;Username=sigil;Password=<your password>" --project Sigyll
dotnet run --project Sigyll
```

The portal has its own: `ConnectionStrings:PortalDb`, with `Database=portal` and `--project Sigyll.Portal`. Without a
connection string either app stops at start-up and says which setting is missing. The AppHost sets both by itself,
and what it sets wins over user secrets.

Sigyll will be available at **https://sigyll.dev.localhost:7200** (any `*.localhost` name reaches your own machine,
and the .NET development certificate covers `*.dev.localhost`).

All certificate signing uses local PFX-based keys by default.

### 4. Run with Aspire + Vault Transit (Optional)

To enable remote signing via HashiCorp Vault Transit:

```bash
dotnet run --project Sigyll.AppHost
```

This starts:
- **Vault** (a persistent Docker container, for a development machine only) with the Transit engine; its unseal key and
  root token are in a plain file on your machine ([where, and what that means](Sigyll/docs/guide/signing-keys.md#the-vault-the-apphost-runs))
- **Sigyll** in a Linux container, with `Signing.Provider=vault-transit` and Vault connection injected via environment variables

The Aspire dashboard provides observability for both services.

#### Sigyll in a Linux container (the default)

The AppHost runs Sigyll from `Sigyll/Dockerfile` (Ubuntu 26.04, OpenSSL 3.5), not as a process on your machine.
That is the default because the container has every algorithm Sigyll offers, and most desktops don't: Windows
can't put a composite ML-DSA key in a certificate, and macOS has none of the post-quantum algorithms. The
**System** panel in the header shows what the running host supports.

- It runs as Development, like the project, and reads the Sigyll project's `appsettings.Development.json` and user
  secrets (both mounted read-only; neither is in the image).
- Trust domains that publish to a folder on your machine need that folder mounted. List the folders in the AppHost's
  user secrets, and a publishing path under one keeps working as it is written in the database:

  ```bash
  dotnet user-secrets set "Sigyll:PublishFolders:0" "C:\Source\certs\wwwroot" --project Sigyll.AppHost
  ```

- The Import page reads from one folder on your machine, and only when you name it, with its full path. It is mounted
  read-only, as `/import`:

  ```bash
  dotnet user-secrets set "Sigyll:ImportFolder" "C:\Source\certs\import" --project Sigyll.AppHost
  ```

- A code change needs the image rebuilt (the resource's Rebuild command, or restart the AppHost); there is no hot
  reload and no debugger.

#### Sigyll directly on your machine

```bash
dotnet run --project Sigyll.AppHost --launch-profile https-native
```

This runs Sigyll as a project, at the same address and against the same database and Vault, with a debugger and
hot reload. It publishes to folders on your machine with nothing to mount, and `Sigyll:ImportFolder` is read where it
is. The algorithms are the ones your own
system has, so on Windows and macOS some post-quantum choices are refused.

## Configuration

### appsettings.json

```json
{
  "Signing": {
    "Provider": "local"
  }
}
```

### Settings that hold a secret

These are never in `appsettings.json`: a run on your own machine takes them from user secrets, a deployment from its
secret store, as environment variables.

| Variable | Description |
|----------|-------------|
| `ConnectionStrings__SigyllDb` (CA), `ConnectionStrings__PortalDb` (portal) | The PostgreSQL connection string. Outside Development it needs a password, a `Passfile` or an `SSL Certificate`, unless the server is on the same machine (a database proxy beside the app that signs in for it) |
| `KeyProtection__MasterKey` | Base64 of 32 random bytes, a different one for each app. The CA encrypts the passwords of its private keys and its sign-in keys with it, the portal its sign-in keys. Outside Development neither starts without one; the CA can take its key from Vault instead (`Vault__KeyProtectionPath`) |

### Vault Transit (via environment variables or appsettings)

When running via Aspire AppHost, these are set automatically:

| Variable | Description | Default |
|----------|-------------|---------|
| `Signing__Provider` | `local` or `vault-transit` | `local` |
| `Vault__Address` | Vault address | `https://localhost:8200` |
| `Vault__RoleId` / `Vault__SecretId` | AppRole credentials Sigyll logs in with | — |
| `Vault__MountPath` | Transit engine mount path | `transit` |
| `Vault__KeyProtectionPath` | KV v2 path of the key-password master key | — |

### Signing Modes

When Vault Transit is configured, the certificate issuance dialog offers a **Key Storage** selector:

| Mode | End-Entity Key | Signing Key | PFX Export |
|------|---------------|-------------|------------|
| **Local (PFX)** | Generated locally | Local CA or Vault CA | Yes |
| **Vault Transit** | Generated in Vault | Vault CA | No (key never leaves Vault) |

This enables a hybrid workflow: Vault-backed CAs can issue end-entity certificates with exportable local private keys.

## Quick Start Workflow

1. **Create a Trust Domain** — On the Trust Domains page, click "Add Trust Domain"; it becomes the top node of the tree
2. **Create a Root CA** — On the Trust Domains page, click "New Root CA", select a Root CA profile
3. **Create an Intermediate CA** — Select the Root CA, click "Issue Certificate", pick an Intermediate CA profile
4. **Issue End-Entity Certs** — Select the Intermediate CA, issue client or server certificates
5. **Download** — Use the download buttons for .cer, .pfx, or .pem files
6. **Validate** — Click "Revalidate" or "Validate Online" to verify chain integrity

## Project Dependencies

| Package | Purpose |
|---------|---------|
| Npgsql.EntityFrameworkCore.PostgreSQL | PostgreSQL provider |
| BouncyCastle.Cryptography 2.6.2 | X.509 operations, CRL generation, chain validation |
| Microsoft.FluentUI.AspNetCore.Components | Blazor UI component library |
| Serilog.AspNetCore | Structured logging |
| Aspire.Hosting (optional) | .NET Aspire orchestration |

## Verifying a release

Each release tag publishes the Sigyll container image to the GitHub container registry and the CycloneDX BOMs to the
GitHub release, each with a signed statement of the workflow and commit that built it. With the
[GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify oci://ghcr.io/joeshook/sigyll:<tag> --repo JoeShook/Sigyll
gh attestation verify Sigyll.cdx.json --repo JoeShook/Sigyll
```

## Making a release

Pushing a `v*` tag starts [`release.yml`](.github/workflows/release.yml), and a tag alone publishes nothing:

1. The image is built once, checked and scanned, and the BOMs and notices are written. These jobs can't publish.
2. The **Publish** job waits for a reviewer of the GitHub environment named `release`. Look at the run, then approve or
   reject it there. A run nobody approves within 30 days fails.
3. Once approved, the image that passed is pushed (compared by SHA-256, never rebuilt), attested by its digest, and the
   GitHub release is made.

**Set up once, by the repository's owner:** in *Settings > Environments*, add an environment named `release`, add at
least one *required reviewer*, and under *Deployment branches and tags* allow only tags matching `v*`. Until it has a
reviewer, every release run stops at its first job.

## License

See [LICENSE](LICENSE).

Sigyll ships with third-party packages under their own permissive licences. Their licences, copyright notices and
notice files are collected into `THIRD-PARTY-NOTICES.txt` whenever Sigyll is built: it is in the container image at
`/app/THIRD-PARTY-NOTICES.txt` and attached to each GitHub release (see
[tools/third-party-notices](tools/third-party-notices/ThirdPartyNotices.cs)).
