# The portal for requesters

A requester is a person who signs in to the portal to ask for certificates. This page covers the pages a requester
sees, asking for a certificate, what is issued without review, and exchange purposes on a request. Signing in is
on [its own page](portal-sign-in.md).

## A person's own pages

- Signed in, the home address (`/`) is theirs: what needs them (a request waiting on their domain proof, a
  certificate within 30 days of its end), their certificates in use, their requests under way, and for RA staff how
  many requests wait for review. Someone with nothing yet gets the three steps to a first certificate
- **Certificates** (`/certificates`) lists every certificate issued to them, in use first, then expired or revoked,
  each with its certificate and chain downloads
- A visitor still gets the page that says what Sigyll is, which stays at `/about` for anyone
- The side menu is grouped: Home, Certificates and Requests for everyone, then For apps, Review (RA staff) and
  Administration (portal admins)
- The name in the header opens the account menu: account settings, the sign-in provider when one is in use, About,
  Sign out
- Every page uses the same words for where a request stands

## Asking for a certificate

- **Asking for a certificate starts from what is on offer** (`/requests/new`): every Certificate Profile in the CA's
  catalog, grouped by who it is for (a server; a client or an app), each with its description, how long it is valid,
  the names it takes and how it is issued (on domain proof, or after a reviewer approves)
- Choosing one opens the request for it (`/requests/new?profile=<the profile's id>`), which states what was chosen,
  with its certificate policy OIDs when it has any, and, when there is only one trust domain, states that too
  instead of asking
- A profile is listed only when a trust domain offers it, and the request for it can be made only in the trust
  domains that do; a request for any other pair is not taken

## What is issued without review

- **The subject of a requested certificate is vouched for.** The portal reads the subject from the CSR it stores,
  never from the request page, so what a reviewer is shown is what the CSR says
- A request is issued without review only when the CSR's subject is empty or is one common name equal to a DNS name
  being validated; any other subject goes to the RA queue
- On approval the portal sends the subject the reviewer saw (`approvedSubject`, required with `raApprovalRef`) and
  the CA refuses a CSR whose subject is another
- The CA holds both rules itself, and also: a non-DNS name is refused where names stand on domain validation, and
  domain validation alone is enough only for a profile that allows issuing without review (which the ACME profile
  must therefore be)
- **A CSR for a key the portal's own system cannot check is still taken**, such as ML-DSA where the system's
  OpenSSL is older than 3.5: the portal reads its subject and names, and the CA checks its signature when it issues
- A DNS name must be a bare host name (a leading `*.` is allowed). One with a scheme, a port or a path is refused
  when the request is sent
- A passed domain check stands for 7 days. If the certificate has not been issued by then, the name is checked again
  first, so the file must still be served
- A request is decided and issued once. When two people, or two open pages, act on the same request, the first one
  counts; the reviewer who comes second is told that it was already decided, and nothing changes

## Exchange purposes on a request

- **A requester is told about exchange purposes before a request is sent**: for a client certificate in a trust
  domain that follows TEFCA, the request page says that a URI name must carry an exchange purpose and where in the
  name it goes
- A request the CA would refuse for its names whoever approved it (no purpose on a client certificate, or a code
  TEFCA does not list) is refused when it is sent, with the CA's own words, and nothing is stored
- A purpose the organization is not yet authorized for is still taken and flagged, since staff can authorize it

The rules themselves are in [Frameworks](trust-domains.md#tefca).

## How the portal looks

- **The portal wears the same look** as the admin app: the same fonts, ink frame, indigo accent and dark theme
- Its account forms sit on a card
- On a phone-width screen its menu opens from a header button, and the header keeps to icons
- The offer to sign in with another service shows only when one is set up
