# Signing keys

A CA's key can be held by Sigyll itself, in HashiCorp Vault Transit, in Google Cloud KMS or on a PKCS #11 token
(an HSM). This page covers the providers, their settings, the three ways a certificate can be signed, and running
the providers under the AppHost. How each kind of key is protected is in
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#key-protection).

## Providers

The signing provider is chosen in configuration: `local`, `vault-transit` or `gcp-kms`.

### Local

- In-memory RSA and ECDSA keys; the default provider
- The passwords of the stored keys are encrypted with a master key kept outside the database: in Vault
  (`Vault:KeyProtectionPath`) or in the deployment's secret store (`KeyProtection:MasterKey`, base64 of 32 random
  bytes). Outside Development Sigyll does not start without one. Keep a copy of it: without it the stored keys can't
  be used

### HashiCorp Vault Transit

- Private keys never leave Vault; Sigyll signs through Vault's REST API
- Key lifecycle: create, get public key, sign, delete

### PKCS #11 tokens

For HSMs; SoftHSM in development and CI.

- Keys are generated on the token as sensitive and never extractable; RSA (PKCS #1 v1.5) and ECDSA P-256/384/521
- Configured by `Pkcs11:LibraryPath`, `Pkcs11:TokenLabel`, `Pkcs11:UserPin` (from a secret store) and
  `Pkcs11:HardwareProtected` (set only for a FIPS 140-3 HSM; SoftHSM is never recorded as hardware)
- A Nitrokey HSM uses OpenSC's `opensc-pkcs11.dll`. The token is initialized once with `sc-hsm-tool`, not by
  Sigyll. On Windows, if that library is not in `C:\Program Files\OpenSC Project`, Sigyll points `OPENSC_CONF` at
  the `profiles` folder shipped beside it so OpenSC can create keys
- `tools/opensc/run-hardware-tests.ps1` runs the opt-in tests against a token that already has a user PIN; with
  `-Replug` it runs the one test that needs the token removed and put back while it runs
  (`run-hardware-tests.sh` does the same on macOS and Linux). [HSM-TESTING.md](../HSM-TESTING.md) lists every HSM
  test step and its guide; `tools/luna/README.md` covers a Luna Cloud HSM
- **PKCS #11 Terminal** (Admin, `/admin/pkcs11`): a command line onto the configured libraries
  (`Pkcs11:LibraryPath` and `Pkcs11:TerminalLibraries`) to list slots, tokens, mechanisms and objects, log in with
  a typed PIN, and run a self-test that signs with a temporary key and destroys it. It never initializes a token or
  sets a PIN; logins and self-tests are audited. See [PKCS11-TERMINAL.md](../PKCS11-TERMINAL.md)

### Google Cloud KMS

- Private keys never leave Cloud KMS; new keys are Cloud HSM keys unless `GcpKms:ProtectionLevel` is `SOFTWARE`
- Records each key's protection level as Cloud KMS reports it (`CloudHsm` or `CloudKms`)
- Uses Application Default Credentials (gcloud CLI or service account)
- Sigyll sends a digest it worked out itself and Cloud KMS signs it
- The key ring is created when it is missing, and key versions are managed for each key

## Three signing paths

1. **Full Remote**: key generation and signing both in the remote provider (Vault or GCP KMS); no PFX export
2. **Hybrid**: local key generation (PFX exportable) with remote CA signing (for example an end-entity certificate
   with a local key, signed by a Vault-backed CA)
3. **Full Local**: both key and signing local

## Requiring an HSM for CA keys

A trust domain's settings say whether CA keys must be held in an HSM
(see [Trust domains](trust-domains.md#editing-exporting-and-deleting)). What that rule holds new and existing CAs
to is in [SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#key-protection).

## Under the AppHost and in containers

- The AppHost runs a **Vault container** with the Transit engine set up for it
  ([The Vault the AppHost runs](#the-vault-the-apphost-runs))
- **Hosting modes** are chosen by launch profile: `docker` (the default: Sigyll in a Linux container with OpenSSL
  3.5, so every post-quantum algorithm works whatever the desktop is), `docker-gcp`, `project` (Sigyll directly on
  the machine, for a debugger and hot reload)
- **Signing providers** are switched with `Sigyll:SigningProvider`: `vault-transit` or `gcp-kms`
- **Launch profiles**: `https` (container), `https-native` (directly on the machine), `https-docker`,
  `https-docker-gcp`, `https-docker-gcp-kms`, `http`
- **Visual Studio launch profiles**: Sigyll (desktop), Docker, Docker-GCP
- **Dockerfile** builds the image; **Dockerfile.gcp** is the same with the gcloud CLI installed and a persistent
  credential volume
- **GCP credentials** are kept apart in a Docker named volume (`sigil-gcloud-config`), never committed to source
- Containers are given the trusted development certificate

### The Vault the AppHost runs

It is for a development machine only: one unseal key, and what opens it in plain files. Never point a deployment at it
or keep a key there that matters.

| File in `%LOCALAPPDATA%\Sigyll` | What it holds |
|---|---|
| `vault-vault-init.json` | The unseal key and Vault's root token. The AppHost needs it to unseal Vault after each restart; without it the data on the volume `vault-vault-data` can't be opened again |
| `vault-vault-master-key.txt` | A copy of the master key that encrypts Sigyll's stored key passwords, to put back if Vault loses it |

- Anyone who can read your user profile can read them; they are not encrypted. Don't copy them, share them or commit
  them
- Sigyll itself never gets the root token: it signs in with an AppRole limited to its own keys and master key
- To sign in to the Vault UI, use the `rootToken` in `vault-vault-init.json`. The AppHost never writes it to a log.
  Earlier versions also made a root token with a fixed name; the next start revokes it
