# Certificate profiles

A certificate profile says what a certificate is for: key usage, extended key usage, names, validity, policies and
the keys it may have. This page covers the profiles Sigyll starts with, what a profile holds, the keys it allows,
merging two profiles, the ids profiles are known by, and the Profile check page.

## The Certificate Profiles page

- A grid of the profiles with an Add/Edit/Clone/Delete dialog
- **Preset profiles** are made at start-up and cannot be deleted:
  - Root CA (RSA-4096, 10yr, CertSign+CrlSign)
  - Intermediate CA (RSA-4096, 5yr, DigSig+CertSign+CrlSign, CDP+AIA)
  - UDAP Client (RSA-2048, 2yr, DigSig, TLS Client Auth EKU, CDP+AIA, URI SANs)
  - SSL Server (RSA-2048, 1yr, DigSig, TLS Server Auth EKU, CDP, DNS SANs)
  - mTLS Client (RSA-2048, 2yr, DigSig + KeyEncipherment, critical TLS Client Auth EKU, CDP+AIA, any SANs)
  - mTLS Server (RSA-2048, 2yr, DigSig + KeyEncipherment, critical TLS Server Auth EKU, CDP+AIA, DNS SANs)
- Clone a preset profile to customize it
- The Add/Edit dialog has a resize handle on its right edge and is at least 900px wide

## What a profile holds

- General: Name, Description, Certificate Type, Validity Days
- Keys: a default key (RSA 2048/3072/4096, ECDSA P-256/P-384/P-521, or a post-quantum parameter set) and the
  other keys the profile allows. The hash a certificate is signed with is not the profile's: it is the
  issuing CA's (see [The hash a CA signs with](issuing-certificates.md#the-hash-a-ca-signs-with))
- Extensions: Key Usage (checkbox flags), Key Usage criticality, BasicConstraints (CA + path length),
  BasicConstraints criticality
- **EKU picker**: checkboxes for 10 common OIDs with friendly names (TLS Client/Server Auth, Code Signing, S/MIME,
  etc.) plus a custom OID text field
- Distribution: whether a certificate carries a CRL address and an issuer address. The addresses themselves are
  the issuing CA's own: see [CRLs and publishing](crls-and-publishing.md#published-addresses). A profile's CDP
  and AIA URL templates (`{CAName}` stands for the CA's name) are used only to propose the addresses of a CA
  that has none yet, and only where every profile the trust domain offers spells out the same one
- Subject Alternative Name types: URI, DNS, Email, IP, NPI. **A certificate must carry a name of each type
  checked, and no other type is taken**, whichever way it is asked for:
  `Certificate Profile 'UDAP Client' takes only names of type URI. Not allowed: DNS:app.example.org.`
  With none checked, any type is taken. In a trust domain that follows TEFCA an NPI is taken without being checked

## The keys a profile allows

A profile says what a certificate is for (key usage, extended key usage, names, validity, policies). More than one
kind of key can serve that purpose, so a profile is not tied to one algorithm.

- A profile has a **default key**, the one Sigyll makes when nobody asks for another, and a list of **other keys
  allowed**. Keys go by the names API clients send: `RSA-2048`, `RSA-3072`, `RSA-4096`, `ECDSA-P256`, `ECDSA-P384`,
  `ECDSA-P521`, and a post-quantum parameter set by its own name (`ML-DSA-65`, `ML-KEM-1024`, `SLH-DSA-SHA2-128s`,
  a composite's id). The Certificate Profiles grid shows each profile's keys, the default in bold
- **Every way of issuing is held to the list**: a key Sigyll makes on the Issue dialog, a requester's CSR, an API
  client's order with a CSR or with a key made by the CA, and a recipe's entry. A key not on the list is refused
  with the list in the message:
  `Certificate Profile 'UDAP Client' does not allow a ECDSA-P256 key. It allows: RSA-2048, ECDSA-P384.`
  The last check before a certificate is stored looks at the key as well
- **Issue dialog**: when the chosen profile allows more than one key, a **Key** picker appears, on the default
- **One profile, one kind of certificate.** An ML-KEM key only encrypts, so a profile for it lists ML-KEM keys
  only; a key that signs has a profile of its own. A key that cannot do what the profile's key usages ask (ML-DSA
  with key encipherment, say) cannot be ticked. The form says so and the save is refused
- A new install's general profiles start with a list: UDAP Client and SSL Server allow RSA 2048/3072/4096, ECDSA
  P-256/P-384 and ML-DSA-44/65/87; mTLS Client and mTLS Server, which ask for key encipherment, allow the RSA and
  ECDSA ones. TEFCA profiles keep RSA-2048 only
- A trust domain export carries each profile's list (`AllowedKeys`)

### Key algorithm pickers

- A profile's **Key Algorithm** list says what each one is for ("ML-DSA: signing only (post-quantum)", "ML-KEM:
  encryption only, cannot sign (post-quantum)"), with the signing algorithms first and ML-KEM last. The CSR
  pickers show the same line under the selected algorithm
- A warning appears under the picker as soon as a post-quantum algorithm and the key usages disagree: ML-KEM with a
  signing usage or on a CA profile, or a signature algorithm with an encryption usage. RSA and elliptic-curve keys
  do both jobs and are never flagged
- A profile refused as "not available here" is explained in the
  [System panel](dashboard-and-status.md#the-system-panel), which shows whether the post-quantum algorithms work on
  this host

## Merging two profiles into one

Profiles that were made once per key ("Client (RSA)", "Client (ML-DSA-87)") can become one profile that allows
those keys. **Delete** on a profile's row (Admin only), then **Move to another profile**, does it:

- Choose the profile that stays, among those of the same certificate type. The dialog says what would move before
  anything does: issued certificates in the profile's history, recipe entries, the trust domains that offer it
  (and how many would newly offer the one that stays), and SAN lists the one that stays does not have yet.
- Two profiles that make different certificates are not merged, and the dialog lists what differs: certificate
  type, key usage and its criticality, extended key usage and its criticality, certificate policies, the CA flag,
  basic-constraints criticality and path length, SAN types, subject template, whether the CRL and issuer addresses
  are included, the two portal flags (issued without review, needs RA approval), and keys that sign against keys
  that only encrypt. A different validity alone can be accepted with a tick box; the one that stays keeps its own.
- A tick box, on by default, lets the one that stays also allow the keys the other allowed. Without it, a recipe
  entry that asks for such a key stops the merge, and earlier certificates with such a key show on Profile check.
- The profile that stays **answers to the other's id** from then on, and to any the other answered to. A grant,
  request, order, certificate or ACME setting that holds the merged profile's id goes on working and means the
  profile that stays. The merged profile's name is kept only as a record: another profile may take it, and a preset
  that was merged is not made again at start-up.
- All of it happens in one save or not at all, and is in the audit trail (`certificate-profile.merged`) with the
  counts. The merged profile is removed, a preset included.

## Ids

A trust domain, a certificate profile and a recipe each get a public id when they are made (`td_`, `prof_`, `rcp_`
and 32 hex digits). It never changes and is never given to another, and it shows with a copy button where each is
edited. Each entry of a recipe has an id of the same kind (`rce_`); see
[Recipes](recipes.md#entries-and-their-ids).

- The catalogue the portal reads carries the ids, and everything in the portal (grants, requests, orders,
  certificates, ACME settings, organizations) refers to all three by id
- The CA's API for the portal takes ids only: a call that names a trust domain, profile or recipe without its id
  is refused
- A name is what people read, and a rename changes nothing else

## Profile check

The **Profile check** page (`/profile-check`, Certificate Profiles menu, View permission) runs, over the
certificates already issued, the same check every new certificate gets before it is stored.

- It lists each certificate that differs with what differs, its trust domain, profile, issuing CA and serial (with
  a copy button), and links to the certificate. Read only
- Certificates with no profile on record are counted, not checked
- It lists certificates already issued whose key their profile does not allow
- Below it, **Certificates that name other addresses**: certificates in use whose CRL or issuer address is not the
  one their issuing CA writes now, with what each names and what the CA writes. An end-entity certificate says
  "Renew it". A CA certificate whose key and issuer's key are both held in P12 files has a **Re-sign** button
  (Operator): same key, subject, dates and extensions, a new serial number and the issuer's current addresses,
  after a confirmation that says what changes. The certificate is replaced in place and published over the old
  file
