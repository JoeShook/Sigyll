# Export to Vault

Sigyll can write certificates, CRLs and P12 files to a HashiCorp Vault KV v2 mount, one at a time or as a full
backup of a trust domain. This page covers turning it on, where secrets go, the full backup, and keeping Vault
current after a renewal. The design notes are in [VAULT-KV-EXPORT.md](../VAULT-KV-EXPORT.md).

Exporting P12 files is for development and lab CAs: in production, keys stay in an HSM and only certificates leave
the CA (Settings says so too).

## Turning it on

- An Admin turns it on in **Settings** → Export to Vault (`/admin/settings/vault`): Vault address and KV v2 mount
  (default `secret`)
- The address is https, always, the Vault on a developer's machine included: a token goes there with every call,
  and private keys with a P12. The Vault the AppHost runs is `https://vault.dev.internal:8200` from Sigyll's
  container and `https://localhost:8200` from Sigyll run directly on the machine
- Once on, the certificate, P12 and CRL download buttons open a menu: **Download file** or **Export to Vault**
- The operator pastes their own Vault token (Vault UI → user menu → Copy token), so Vault's policies decide what
  they can write. Sigyll keeps it in memory for the browser session only and asks again when Vault refuses it
- Same rules as a download: P12 needs KeyCustodian; `.cer` and `.crl` need CaOperator or KeyCustodian

## Where a secret goes

- Each trust domain exports under its own folder of the mount, its *namespace* (e.g. `team-a`). Only an Admin
  chooses it: in Settings, or when making the trust domain's first export (which lists the folders the Admin's
  token can see). Until then, nobody else can export that trust domain
- The secret path mirrors the hierarchy, one secret per certificate:
  `<mount>/<namespace>/<trust domain>/<root CA>/…/<certificate>`. Names are made path-safe; an unrelated sibling
  with the same name gets the end of its serial number; a renewal keeps its predecessor's path
- Fields are named like the downloaded files (`name.cer`, `name.p12`, `name-chain.p12`, `CA name.crl`); a P12
  (PKCS #12, RFC 7292) is base64 with its key password beside it in `password`. Each export merges into the secret
  with check-and-set, so exporting the certificate keeps an earlier P12, and KV versions keep history

## Full backup of a trust domain

- An Admin turns it on per trust domain in Settings; the Trust Domains page then shows **Back up to Vault** for it
- One run writes every certificate to the same secrets single exports use, plus each CA's latest CRL when *Include
  each CA's latest CRL* is ticked (off by default), and the P12 files when a KeyCustodian ticks *Include private
  keys* (optionally with the chain, as `name-chain.p12` below each root)
- Certificates whose key Sigyll doesn't hold (HSM, Vault Transit, KMS, CSR-issued) are backed up as the
  certificate only; a renewal writes its newest generation
- Secrets are written eight at a time, and a secret that already holds the same files is left alone (a P12 counts
  as the same when it opens with the same password and holds the same certificates and key, since each export
  encrypts it afresh)
- A failed secret is reported and the run carries on; a refused token stops it
- Afterwards the dialog lists the secrets under the trust domain's folder that no certificate uses any more
  (deleted or moved certificates; a trust domain sharing the folder counts as using its own), each with a checkbox
  to delete it from Vault for good, all versions included, after a confirmation
- Last backup time and operator show in Settings
- A CaOperator can leave a certificate out of the backup (certificate details, *Vault Backup*). It covers the whole
  renewal lineage, which shares one secret; leaving out a CA keeps what it issued

## Keeping Vault current

- Sigyll records when each certificate was written to Vault. When one is renewed or rekeyed (a renewal keeps its
  first generation's path, even when renamed), the Trust Domains page shows a banner and, right after a change made
  there, opens **Update Vault**, asking for the token if the session has none
- The update writes the new generation with the same kinds of files the secret holds (P12, chain P12, CRL) and
  removes the earlier generation's; refreshing P12 files needs KeyCustodian
- Only for trust domains with full backup on, and not for certificates left out of it

Every Vault export, backup, update and secret removal is in the [audit trail](audit-and-confirmation.md#audit-trail).
So is every change to where exports go (`vault.settings-changed`): the address and mount, turning export on or off, a
trust domain's namespace, also when a first export sets it, and its full backup switch.
