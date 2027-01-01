# Import and export

Certificates, keys and CRLs come into Sigyll as files dropped on the Trust Domains page, and leave it as downloads,
clipboard copies or a zip of a whole trust domain. This page covers each. Exporting to HashiCorp Vault is on its
own page: [Export to Vault](export-to-vault.md).

## Importing certificates

- Drag and drop file upload (`.pfx`, `.p12`, `.cer`, `.crt`, `.pem`, `.der`, `.crl`)
- Folder upload with recursive file discovery (up to 500 files)
- **Auto-detection** of the certificate's role (Root CA, Intermediate CA, End-entity) from BasicConstraints
- A `.cer` file that holds PEM text is read as PEM
- **Batch import** sorts by detected role first (Root → Intermediate → End-entity → CRL) and makes a retry pass
- A PKCS #12 file that carries its issuing CA certificates brings them in too, without keys, so its certificate
  finds its issuer in a trust domain that doesn't hold the CAs yet
- PFX files that need a password are asked for one after another
- A confirm dialog shows a preview of the parsed certificate
- **Chain matching** by authority and subject key identifiers, falling back to the distinguished name with the
  signature verified
- **CA selection dialog** for unmatched or untrusted certificates (for test harness scenarios)
- Duplicates are detected and merged (a certificate held without its key is upgraded by a PFX; a certificate whose
  key is in Vault Transit, KMS or an HSM keeps only that key)
- A CA's key in a file is refused where the trust domain requires CA keys held in an HSM; its certificate alone
  can come in
- Importing a CRL is covered in [CRLs and publishing](crls-and-publishing.md#crls)

## Importing from a folder on the server

The **Import** page makes trust domains from folders that are already on the server, one for each folder. It needs the
Admin role.

- It reads from one folder only, the **import folder**, which the deployment names in `Import:Folder` (environment
  variable `Import__Folder`): the full path of a folder kept for imports, not a whole drive. Unset, folder import is
  off and the page says how to turn it on. Sigyll only reads there, so mount or share it read-only
- An Admin scans the whole import folder, or names a folder in it. A path that ends up anywhere else, through `..` or
  a link, is refused, in the same words whether or not anything is there. A link inside a trust domain's folder that
  leads out of the import folder is left out, and the page names it
- Each folder found holds a trust domain's root CAs as `.p12` or `.pfx` files, and in `intermediates`, `issued` and
  `crl` folders the rest. A file the common password doesn't open is asked for by itself
- Every scan is in the audit trail as `import-folder.scanned`: who, which folder and how many items were found, also
  when it was refused or nothing is imported after it. Each import is there as `tree.imported`, with how many items
  were found and how many came in; one that was turned away is recorded as failed

Under the AppHost, name a folder on your own machine in `Sigyll:ImportFolder`; see the
[README](../../../README.md#sigyll-in-a-linux-container-the-default).

CSR from File, like every other page that takes a file, takes an upload from the browser and no path on the server.

## Downloads

| Address | What it returns |
|---|---|
| `GET /api/ca/{id}/download/cer` | PEM-encoded CA certificate |
| `GET /api/ca/{id}/download/p12` | CA certificate with private key (P12, `?chain=true` adds the issuing CA certificates) |
| `GET /api/ca/{id}/download/pem` | PEM format (.pem extension) |
| `GET /api/issued/{id}/download/cer` | PEM-encoded end-entity certificate |
| `GET /api/issued/{id}/download/p12` | End-entity with private key (P12, `?chain=true` adds the issuing CA certificates) |
| `GET /api/issued/{id}/download/pem` | PEM format (.pem extension) |
| `GET /api/crl/{id}/download` | DER-encoded CRL |

- The P12 download dialog takes an optional password for that one file (typed twice). Sigyll does not keep it and
  the stored key keeps its own password; left empty, the file opens with the stored password. The typed password
  never goes in an address: the file is built in the operator's session and handed to the browser. The audit record
  says which kind of password protected the file, never the password
- A P12 needs the KeyCustodian role; `.cer` and `.crl` need CaOperator or KeyCustodian. Exporting a private key
  also asks the operator to [confirm it's them](audit-and-confirmation.md#confirm-its-you)

## Copy Key and Copy Cert

- **Copy Key**: extracts the private key as PKCS#8 PEM and copies it to the clipboard (equivalent to
  `openssl pkcs12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt`)
- **Copy Cert**: extracts the certificate as base64-encoded DER and copies it to the clipboard (for `x5c` JWT
  headers in UDAP registration and token requests)
- Keys stored in an HSM or a cloud KMS cannot be exported

## Export and import between Sigyll instances

- **Export** in the Trust Domains page toolbar, or **Export…** on the trust domain's right-click menu, saves the
  selected trust domain as one zip; **Export…** on a CA's right-click menu saves that CA with everything under it
- To bring it in on another Sigyll, drop the zip on the Trust Domains page's **Import Certificate** zone, the
  same place a certificate file goes. A dialog shows what the file holds, asks for the password when it carries
  keys, and says why when the import is refused. A CA export goes into the trust domain that is open

### What the file holds

- The zip holds `manifest.json`, each certificate as PEM and each CA's current CRL. The manifest carries the
  hierarchy, revocations, CRL numbers, the certificate profiles the certificates and CA certificates were issued from, and the trust
  domain's settings, with the names of the certificate profiles it offers. Certificates are tied together by
  thumbprint, never by row id
- Left behind: where the trust domain publishes, its Vault settings, replaced CRLs, DIDs and credentials

### Private keys

- **Private keys** go in only when the operator ticks *Include private keys*: that needs the KeyCustodian role and
  a recent passkey or authenticator confirmation. Each key file is encrypted with AES-256-GCM under a key derived
  from a password the operator types (PBKDF2-HMAC-SHA256, 600,000 iterations; the dialog warns under 12
  characters) and is bound to its certificate's thumbprint. Sigyll does not keep the password; the manifest and
  certificates stay readable
- Keys held in Vault Transit, KMS or an HSM can't be exported. The manifest records which store and key each uses.
  The other Sigyll uses such a key only when it signs with that kind of store, finds the key there and the key is
  the certificate's; how well the key is protected comes from the store, not from the file. A key that isn't the
  certificate's stops the import. A certificate whose key is in a store the other Sigyll does not sign with comes
  without a key, and the import says so

### What an import does

- A **trust domain** export is imported as a new trust domain (Admin role) and refused when one of that name
  exists. A **CA** export is added to a trust domain the operator picks; the CAs above it come as certificates
  only, and one that is already in that trust domain is used as it is. An operator may do that, but a file that
  creates certificate profiles or names keys in the key store needs the Admin role. A profile the profile editor
  would not accept stops the import
- An imported trust domain offers the certificate profiles its file names. A name with no profile here is left out
  and the import says so, without stopping
- Nothing is merged: a certificate already stored anywhere stops the import. The preview lists every reason before
  anything is written, and the whole file is stored in one save or not at all
- Audit actions `tree.exported` and `tree.imported`; an export with keys also records `key.exported`
