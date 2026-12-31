# Recipes

A recipe is a named set of test certificates Sigyll makes in one go for an API client of the portal, keys
included. Some can be wrong on purpose, to show software that should refuse them. This page is the operator's side:
writing a recipe, its faults, and where it runs. What an app sends and gets back is in the API reference:
[Recipes](../portal-api/recipes.md).

## Writing a recipe

- **Recipes** (`/recipes`, under Certificate Profiles in the menu) lists them; an Admin makes, changes and deletes
  them
- A recipe has a name, a description and up to 25 certificates. Each certificate has a label (lowercase letters,
  digits and hyphens: it names the P12, as `<label>.p12`), a description, an end-entity certificate profile, the
  key to make (the keys the CA makes for an API client that the entry's profile allows), how long it is valid (the
  profile's when left out) and at most one fault
- A recipe is not saved with a key its profile does not allow, and a recipe whose profile was narrowed afterwards
  is not run: the run is refused before anything is issued
- A certificate profile a recipe uses cannot be deleted; the message names the recipe
- Audit: `recipe.created`, `recipe.changed`, `recipe.deleted`, `trust-domain.recipes-changed`, `recipe.run`
- A trust domain export does not carry recipes or which are offered

## Entries and their ids

- Each certificate of a recipe is an entry with an id of its own (`rce_` and 32 hex digits). It stays with the
  entry when anything about it is edited (label, order, profile, key, validity, fault, description) and is never
  given to another: one taken out and put back, even under the same label, is a new entry with a new id
- The portal and its API clients refer to an entry by it; the label is what people read and what names the P12.
  The list has a button that copies it
- A run makes every entry, only those named by id (`entryIds`: in the recipe's order, named as in a full run), or
  one that replaces a certificate (`onlyEntryId`: under exactly the names sent). An id the recipe does not have
  stops the run before anything is made

## Faults

| Fault | What the certificate is |
|---|---|
| `expired` | valid for its days, ending a day ago |
| `revoked` | revoked straight after it is issued (reason cessationOfOperation), on the CA's next CRL |
| `wrongName` | named for something other than what the client sent |
| `untrusted` | signed by a CA made for this one certificate and thrown away, so nothing trusts it |

### Names

- A certificate without a fault carries the subject alternative names the client sent, those of the types its
  profile names
- A certificate with any fault carries those names with its label added, so its name says which certificate it is
  and nobody takes it for a good one: a URI gets a last path segment (`https://app.example.org/client/1` becomes
  `https://app.example.org/client/1/expired`), a DNS name a first label, an email address a `+label`. That is all
  `wrongName` does
- A run must include at least one name of every type a certificate's profile names. A name of a type no
  certificate's profile names is not used

### The `untrusted` fault

- The `untrusted` certificate is what its profile calls for in every way but its issuer: it goes through the same
  issuance rules as any other (the profile and trust domain, names, validity, extensions, and the last check
  against the profile), and only the signer differs
- The throwaway CA is a self-signed root named
  `CN=Untrusted test CA <8 hex digits>, OU=Made for one test certificate and discarded, O=Not a certificate authority`,
  with a key of the same kind as the certificate's own (RSA of the same size, ECDSA on the same curve, the same
  ML-DSA; ECDSA P-384 for a key that cannot sign). The key is made in memory and discarded after the one
  signature; the root is never stored as a CA, never published and cannot sign again
- The run returns that root as the certificate's chain, and the P12 always holds it, whatever the trust domain's
  setting for roots
- Nothing is published for the throwaway CA, so where the profile puts a CRL address or an issuer address in the
  certificate, they are `http://untrusted-test-ca.invalid/crls/untrusted-test-ca.crl` and
  `http://untrusted-test-ca.invalid/certs/untrusted-test-ca.cer`: the extensions are present as on a good
  certificate, and `.invalid` is a reserved name that never resolves, so no one's server is asked
- The CA does not store the `untrusted` certificate among its issued certificates: it is not the CA's, and no CRL
  of the CA will ever list it. It cannot be revoked. The audit trail has it as `certificate.untrusted-made`
  (subject, serial number, the throwaway CA's name), beside the run's `recipe.run`

## Where a recipe runs

- A recipe runs only in a trust domain that offers it. None is offered anywhere until an Admin ticks it under
  **Recipes offered in this trust domain** in the trust domain's settings, and the trust domain must also
  [make keys for API clients](trust-domains.md#settings-for-orders-from-the-portal)
- The CA checks both when a run arrives, and that the trust domain still offers each certificate's profile; a fault
  can be had no other way
- Everything that can be checked is checked before the first certificate is issued. If one still fails after
  that, the others are made and the answer says which failed
- An app runs a recipe only when portal staff gave it that recipe in that trust domain: see
  [API clients](portal-api-clients.md#recipes-an-app-may-run)
