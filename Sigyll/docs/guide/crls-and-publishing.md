# CRLs and publishing

Each CA signs a CRL and publishes it, with its own certificate, at the addresses its certificates name. This page
covers CRLs, a CA's published addresses, checking that the addresses answer, and the safe download URLs Sigyll
downloads from.

## CRLs

- A CRL can be imported, only for the CA whose key signed the CRL: that CA's next CRL continues from its number and
  keeps its revocations. A CRL that merely names the CA is refused
- Every CRL a CA signs lists every certificate it revoked, archived ones included, and keeps the entries of the CRL
  before it, so a revoked certificate stays listed after it is deleted
- Sigyll tracks each CRL's number and next update date
- A new CRL is numbered after the highest one already out: before signing, Sigyll reads the CRL at each place the
  CA publishes. When that CRL is signed by the same CA and is ahead of the stored one (a CA brought in from another
  system that kept publishing), the new CRL takes the next number after it and keeps its revocations. Publishing
  never puts an older CRL over a newer one, and leaves a location alone when it can't read what is there
- A CRL is signed with [the hash its CA signs with](issuing-certificates.md#the-hash-a-ca-signs-with)
- The Dashboard shows overdue CRLs and each trust domain's CRL runway, with **Renew now**: see
  [The dashboard](dashboard-and-status.md#the-dashboard)

How revocation and scheduled CRL renewal are protected is in
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#certificate-lifecycle-integrity).

## Published addresses

- Where a CRL goes is the CA's own list of published addresses: the CRL is written at every CRL address on the
  list that lies under a publishing location of the trust domain, and the CA certificate at every certificate
  address. An address only old certificates carry stays on the list as "also published at", so it keeps being
  published after newer certificates name another. Nothing is written at a place no address names
- **Published addresses** on a CA's page: the CRL and certificate addresses, each marked "Written into
  certificates" or "Also published at", whether Sigyll writes the file there or someone else must, and whether a
  certificate in use names it; a copy button on each. An Admin edits the list (add, remove, change which are
  written, add the default layout); removing an address a certificate in use names asks first. Saving writes the
  CA certificate and current CRL at any new address Sigyll publishes to
- A CA that never had addresses is given its first ones when someone who may operate it opens its page. Someone who
  may only view is shown what they would be, and nothing is stored
- Certificates in use that name another address than their CA writes now are listed on the
  [Profile check](certificate-profiles.md#profile-check) page

Where the list comes from, who reads it and what a new CA gets is in
[ARCHITECTURE.md](../ARCHITECTURE.md#published-addresses-belong-to-the-ca). Where files may be written, and
publishing to a storage bucket, is in [SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#publication). A trust
domain's base URLs and publishing paths are set in its
[Edit… dialog](trust-domains.md#editing-exporting-and-deleting).

## Check the addresses

**Check the addresses**, on the Published addresses section of a CA's page, downloads each published address the
way a relying party would and says what is there: this CA's certificate or a CRL it signed (with its next update),
another file, no answer, or "Not on the safe list" for an address under no safe download URL, which is not asked.
It runs on demand; nothing is stored.

## Safe download URLs

**Safe download URLs** (`/admin/safe-downloads`, Admin) are the only places Sigyll downloads CRLs and CA
certificates from.

- The list is empty by default, and with nothing listed nothing is downloaded
- An https URL also covers the http addresses of its host, which are then fetched over https
- The page lists a URL from what is typed or with one click from a trust domain's base URL, removes one, copies
  one, and has a "Try an address" box that says whether an address is covered and how it would be fetched, without
  downloading
- Redirects are followed only to listed addresses; changes are in the audit trail

The full rule for what an entry covers is in
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#outbound-requests).
