# Post-quantum chains

A post-quantum certificate is only as quantum-safe as the chain above it. Sigyll can issue a post-quantum certificate
(ML-DSA, SLH-DSA, composite ML-DSA, or an ML-KEM subject key) under any CA. If that CA, or any CA above it up to the
root, signs with RSA or ECDSA, a quantum computer that can forge the classical signature can also forge the
certificate. The certificate then gives no quantum protection.

This matters now. NIST IR 8547 deprecates RSA and elliptic-curve signatures after 2030 and disallows them after 2035.
A root or intermediate built today will probably still be in use by then.

## Build a separate post-quantum hierarchy

Keep post-quantum certificates in their own hierarchy, either in their own trust domain or as a parallel root next
to the classical one. The certificate profile presets cover it:

| Preset | Use |
|---|---|
| Root CA (ML-DSA-87) | Post-quantum root (FIPS 204, NIST level 5) |
| Intermediate CA (ML-DSA-87) | Post-quantum intermediate under it |
| Root CA (SLH-DSA-SHA2-128s) | Hash-based root (FIPS 205) |
| Root CA (ML-DSA-87 + P-384) | Composite (hybrid) root: both signatures must verify |
| Intermediate CA (ML-DSA-87 + P-384) | Composite intermediate under a post-quantum root |

Under these, issue the post-quantum end-entity presets: UDAP Client, SSL Server, and the Direct signing and
encryption pair.

Composite ML-DSA counts as post-quantum: its ML-DSA signature still has to verify. ML-KEM can't sign, so it can never
be a CA.

Post-quantum keys are local (P12) only for now. Vault Transit, GCP KMS and the PKCS #11 provider can't make or use
them, so a trust domain that requires CA keys in an HSM can't have a post-quantum CA yet.

On Linux every post-quantum algorithm needs OpenSSL 3.5 or newer, which is why the container image is built on
Ubuntu 26.04. Composite certificates need it too. Windows CNG today makes composite keys but can't put them in a
certificate.

## The trust domain policy

Each trust domain has a setting for post-quantum certificates under a classical CA. An Admin changes it in the
Trust Domains page: select the trust domain at the top of the tree and choose Edit.

| Setting | What happens |
|---|---|
| Allow (the default) | No check. Existing trust domains behave as before. |
| Warn | The certificate is issued. The operator sees a warning naming the classical CA, and the warning is written to the audit trail with the issuance. |
| Refuse | Issuance fails with a message naming the classical CA. |

The rule looks at the whole chain, not just the issuing CA. An ML-DSA intermediate under an RSA root is still
forgeable at the root.

It applies to every way a certificate is made:
- issuing from a profile on the Trust Domains page, including the Direct PQC pair;
- issuing from a CSR, which is what the RA portal uses;
- re-signing a CA with its parent.

When the issuing CA belongs to another trust domain, the stricter of the two policies applies.

The reverse case, a classical certificate under a post-quantum CA, is fine and is never flagged.

"Refuse" can't be combined with "Require CA keys held in an HSM". No HSM provider makes post-quantum keys yet, so no
post-quantum CA could exist in that trust domain. Sigyll refuses to turn on both; use Warn there instead.

## Seeing it on a certificate

The Chain Validation panel on the Trust Domains page shows each certificate's key algorithm. In a mixed chain it shows a
warning, and a "Mixed chain: classical CA" badge on each classical CA above the post-quantum certificate. A mixed
chain is still cryptographically valid, so it doesn't make the chain "UNTRUSTED".

The TEFCA conformance check reports the same rule as "Post-quantum chain". It is skipped for a classical key and is a
warning, not a failure.
