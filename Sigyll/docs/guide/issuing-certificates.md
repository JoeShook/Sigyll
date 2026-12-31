# Issuing and renewing certificates

An operator issues root CAs, intermediate CAs and end-entity certificates from the Trust Domains page, each from a
certificate profile the trust domain offers. This page covers the issue dialog, the rules every certificate is
held to, the hash a CA signs with, and renewal by re-key and re-sign.

## Issuing from the Trust Domains page

- **New Root CA** in the page header makes a self-signed root (Root CA profiles only)
- **Issue Certificate** is on a CA's details when the CA has a private key
- The issue dialog has:
  - Profile selector (filtered by certificate type, and to the profiles the trust domain offers)
  - Subject DN field
  - Display name field
  - Validity date pickers (worked out from the profile, clamped to the issuer)
  - The CRL and issuer addresses the certificate will carry (shown when the profile includes them), for reading
    only: they are the issuing CA's [published addresses](crls-and-publishing.md#published-addresses)
  - SAN entries that can be added and removed, each with a type (URI/DNS/Email/IP/NPI)
  - PFX password
  - A summary of the profile's key parameters
  - A **Key** picker when the profile allows more than one key
    (see [The keys a profile allows](certificate-profiles.md#the-keys-a-profile-allows))
- The dialog shows the addresses and does not take others. When the profile makes a CA, it shows where the new CA
  will publish (the default layout) and lets the operator change that before the CA exists
- The dialog has a resize handle on its right edge and is at least 900px wide
- Afterwards a toast shows the thumbprint and the tree refreshes

### Checks before the certificate is made

- **CDP/AIA URL validation**: HEAD requests check that the endpoints are reachable (5s timeout)
- Warns about a missing CDP or AIA when the profile has them enabled
- Warns about unreachable endpoints with the HTTP status or error details
- The operator can proceed anyway or cancel to fix the URLs

## What Sigyll makes

- RSA and ECDSA key generation
- Self-signed root CAs, and CA-signed intermediate and end-entity certificates
- Extensions built from the profile: BasicConstraints, KeyUsage, SKI, AKI, EKU, CDP, AIA, SANs
- Serial numbers are 16 random bytes
- **Validity clamping**: NotAfter is clamped to the issuing CA's NotAfter
- The certificate is stored in the database and can be exported as PFX and PEM

## Rules every certificate is held to

**One gate for every route.** An operator's order, a portal request, ACME, an API order, an API renewal and a
recipe pass the same ordered rules before an end-entity certificate is signed.
[ARCHITECTURE.md](../ARCHITECTURE.md#the-issuance-gate) lists them. On the admin site, an end-entity certificate
is held to the profile's validity days, and nothing is issued in a disabled trust domain.

More rules are decided in the core, whoever asks (the drawing and the reasons are in
[ARCHITECTURE.md](../ARCHITECTURE.md#issuance)):

- A certificate is issued in a trust domain only from a profile the trust domain offers
  (see [Trust domains](trust-domains.md#certificate-profiles-a-trust-domain-offers))
- CRL and issuer addresses are the issuing CA's written addresses. The profile says only whether a certificate
  carries them, and requests carry no address lists. A profile that includes an address the CA does not have is
  refused: "Certificate Profile '…' includes a CRL address, and CA '…' has no CRL address to write into
  certificates. Set one under Published addresses on the CA's page."
- An issuing CA that is revoked, archived, disabled or expired cannot issue
- A request with a CSR cannot ask for more days than the profile's validity, or for an end before its start, and
  an RSA key in a CSR must be at least 2048 bits
- A Subject Alternative Name of a type the CA does not know is refused on every route, and so is one of a type the
  profile does not list, where it lists any. The Issue dialog says which name it is before anything is sent
- A profile that needs Registration Authority approval, or does not allow issuing without review, is not issued
  from on domain validation alone. The CA goes by its own copy of the profile, whatever the portal sends
- The finished certificate is compared with its profile (basic constraints, key usage, extended key usage,
  policies, kinds of name, validity, CRL and issuer addresses, issuer) before it is stored or returned; a
  difference refuses issuance. The [Profile check](certificate-profiles.md#profile-check) page runs the same check
  over certificates already issued
- **A certificate is linked only to the CA that signed it.** The issuer's name must match and its signature must
  verify before a certificate is saved in issuance, re-sign, manual CA assignment during import, and confirmed
  import
- The audit entry of a certificate issued from a CSR names the route, who asked, and on whose word the names and
  exchange purposes were taken

Rules that hold only in some trust domains come from the frameworks a trust domain adopts: see
[Frameworks](trust-domains.md#frameworks).

## The hash a CA signs with

**Signature hash** on a CA's page: the hash the CA signs with belongs to the CA, so every certificate and CRL one
CA signs uses the same one, whatever Certificate Profile a certificate came from.

- A CA with none chosen uses the hash that goes with its key (RSA and P-256: SHA-256, P-384: SHA-384, P-521:
  SHA-512); a post-quantum CA uses none
- An Admin can choose SHA-256, SHA-384 or SHA-512 after a confirmation, and the change is in the audit trail
  (`ca.signature-hash-changed`); certificates and CRLs already signed stay as they are
- A certificate that signs itself (a new root) uses the hash that goes with its own key
- A trust domain export carries each CA's hash

## Renewal

An operator renews a certificate in one of two ways.

### Re-key (new key pair)

- Available on all certificate types
- Creates a new certificate with a new key pair, new serial and new validity
- Pre-fills subject, name and SANs from the existing certificate
- SANs are read in every format they are shown or stored in: `URL=`, `DNS Name=`, `RFC822 Name=`, `IP Address=`,
  and the database's own format

### Re-sign (same key, new validity)

- Available on Root CA and Intermediate CA certificates with private keys
- **Updates the existing record in place**, so everything issued under the CA stays under it
- Uses the existing private key from its PFX, and the same public key
- Copies all extensions from the original certificate (keeps SKI, AKI, BasicConstraints, etc.)
- Signs with the parent CA (or self-signs for roots)
- New serial number and new validity period, with validity clamped to the parent CA's NotAfter
- The certificate it replaces keeps working until it expires, so it is kept: revoking the CA puts the serial
  numbers of its unexpired earlier certificates on the issuer's CRL too, and an export takes them along
- Refused for a revoked CA, and when the parent CA is revoked, archived, disabled or expired
- Certificates issued under the CA continue to validate (the AKI to SKI match is unchanged)

A CA certificate that names addresses its issuer no longer writes can be re-signed from the
[Profile check](certificate-profiles.md#profile-check) page.

### Warnings when renewing

- **CDP/AIA URL change warning**: when renewing a certificate, if the selected profile would change the CDP or AIA
  URLs compared to the original certificate, a warning banner in the issue dialog lists each added and removed URL
- Warnings are advisory: the operator can proceed or adjust the profile
