# Sigyll Architecture

How the parts of Sigyll fit together when it runs as a service: who reaches it, through which door, and what the
rest of the world reads from it. For how keys, issuance and the audit record are protected, see
[SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md).

## Deployment map

![People and programs reach the Sigyll portal through its web pages, REST API and ACME server. Only the portal asks the CA to sign. The CA publishes CRLs and CA certificates that relying parties read.](images/deployment-map.svg)

Black lines are in use today. Gold lines are the ACME path, drawn as if it were finished; see
[What exists today](#what-exists-today). A dashed line is a call made in the other direction, or one that does
not involve Sigyll.

The drawing uses Google Cloud Run as the example host. Nothing in it depends on that host: the same parts run
under the Aspire AppHost on a desktop, with Vault in place of Secret Manager.

### What the map says

- **Every request to sign takes the same road.** A person in the portal's pages, an app on the REST API and an
  ACME client all end at the portal, and the portal makes one RA API call to the CA. The portal holds no CA key.
- **People reach the CA only through the sign-in proxy.** The admin app has no public door.
- **Relying parties never talk to Sigyll.** They read CRLs and CA certificates from the publication point, so a
  certificate can be checked while Sigyll is down.
- **Sigyll is not in the call when a certificate is used.** A client presents its UDAP certificate to an
  authorization server, which checks the chain and the CRL on its own.

### The parts

| Part | What it is | Reached by |
|---|---|---|
| Sigyll admin (the CA) | Issues, renews and revokes; signs CRLs on a schedule; holds trust domains, certificate profiles, recipes and the audit trail | Operators, through the sign-in proxy; the portal, through the RA API, each call signed with the portal's own key |
| Sigyll portal (the RA) | Requests and the approval queue, API clients and their grants, ACME accounts and orders | People in a browser, apps on the REST API, ACME clients |
| Accounts service | An OpenID Connect provider the portal hands sign-in to | The portal, with a signed client key |
| Publication point | A web server or storage bucket holding CRLs and CA certificates | The CA writes; anyone reads |
| Database | One PostgreSQL server with a CA database and a portal database, both owned by Flyway scripts | The CA and the portal, each its own database |
| Secret store | The master key that wraps CA keys. Until a deployment retires it, also the RA API's shared key of earlier releases | Both apps, at start |

### The three doors of the portal

| Door | Who uses it | How the caller is known |
|---|---|---|
| Web pages | Requesters, RA staff, portal admins | Sign-in at the accounts service |
| REST API (`/api/v1`) | Apps such as UdapEd, ordering one certificate or a recipe of them | A token from a signed key, bound to the sender (DPoP) |
| ACME server (`/acme`, RFC 8555) | Servers and clients that renew on their own: an EHR client, a FHIR server, later UdapEd | An ACME account bound to a vetted portal account |

## How a server keeps its UDAP certificate current

The ACME path once it is finished:

1. A person at the organisation signs in to the portal once and RA staff vet them.
2. RA staff issue that account an ACME binding credential.
3. The ACME client on the server registers an ACME account with the credential. From here no person is involved.
4. The client orders a certificate for its name. The portal proves the name by fetching a challenge file from
   the server (http-01).
5. The client sends its certificate request. The portal passes it to the CA over the RA API; the CA signs with
   the trust domain's certificate profile and issuing CA.
6. The client downloads the certificate and chain and installs them.
7. Before expiry the client repeats steps 4 to 6 on its own schedule.

## What exists today

As of December 2026. [FEATURES.md](FEATURES.md) and [ROADMAP.md](../../ROADMAP.md) are the record; this table
only says which lines of the map to trust.

| Path | State | Detail |
|---|---|---|
| Operator to admin app | In use | |
| People to portal pages | In use | Sign-in goes to the accounts service |
| Apps to the REST API | In use | UdapEd is the first client |
| Scheduled CRLs to the publication point | In use | |
| Portal to CA, signed calls | Built; each deployment switches over once | The portal makes its key on its CA Connection page and an Admin registers the public half on the CA's Portal Keys page. Until then, and while `Ra:ApiKey` is still set, the shared key of earlier releases lets the portal in. See [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md), "Separation of duties" |
| ACME accounts, orders, http-01 | Built, off by default | Behind `Acme:Enabled`. Not yet tried with a real ACME client |
| Page for the binding credential | Not built | The service exists; RA staff have no page for step 2 |
| UDAP names over ACME | Not built | ACME orders take DNS names only. A UDAP client certificate carries a URI name, so step 4 needs a rule for it |
| Certificate profile per order | Not built | One profile and one trust domain for the whole ACME server |
| Renewal timing advice (ARI), revocation over ACME | Not built | |

## Changing the drawing

`images/deployment-map.svg` is written by hand: plain shapes and text on a 1200 by 690 grid, with the colours in
the `<style>` block at the top. Edit it in a text editor and look at it in a browser.
