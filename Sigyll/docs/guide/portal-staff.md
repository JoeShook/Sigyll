# The portal for staff

The portal's staff are its RA staff (the RA role) and its portal admins (the PortalAdmin role). This page covers
who is staff, organizations, exchange purposes, the All Certificates page, the System Status page, the portal's own address and its account
mail. Other staff pages have guide pages of their own: [sign-in](portal-sign-in.md),
[API clients](portal-api-clients.md) and the [CA connection](portal-ca-connection.md).

## Staff

- **Staff** page (`/ra/staff`, PortalAdmin only): lists every account with the RA or PortalAdmin role and whether
  it has a second factor. An admin gives a role to an account that is already registered, by its email address,
  and takes a role away. An account that has not confirmed its address yet can't be given one
- An admin can't take their own PortalAdmin role, and the last PortalAdmin can't be removed
- A role that is taken away stops counting at once for anything that changes something: approving or rejecting a
  request, revoking, deciding on apps and organizations, ACME keys, other people's roles and the settings pages. A
  page the person still has open answers "Your account no longer has a staff role, so nothing was done." It can go
  on showing what it lists until the session ends
- A change ends the account's open sessions within a minute (the sign-in is checked against the account every
  minute), so the next sign-in carries the new roles; staff must then set up a passkey or an authenticator app.
  Sign-in codes by email are turned off for an account given a role
- Audit actions `staff.role-granted` and `staff.role-removed`
- The first PortalAdmin comes from `Auth:BootstrapAdmin` at first start

## Organizations

- **Organizations** page (`/ra/organizations`, RA and PortalAdmin): lists the organizations people request
  certificates for. Staff add an organization, enable or disable it, put registered accounts in it by email address
  and take them out, give it the trust domains it may request from or withdraw them, and list the DNS domains it
  controls
- An organization holds a trust domain by the trust domain's id, so the authorization follows a rename on the CA;
  the page shows the name the CA has now. Only a trust domain the CA offers and has enabled can be given. A held
  trust domain the CA has disabled or no longer has is marked
- What it changes today: on each request that waits for review, the policy reason tells the reviewer whether the
  requester belongs to an enabled organization that holds the request's trust domain. It decides nothing by itself:
  a request is not issued or refused because of it, and an ACME order is accepted or not regardless. A disabled
  organization authorizes nothing
- **Domains it controls**: staff add a domain once they have confirmed the organization controls it; the portal
  does not check DNS itself. A domain is kept as DNS has it (`*.Clinic.Example.ORG` becomes `clinic.example.org`);
  an address, a path, an IP address or a whole top-level domain is refused. An ACME credential that acts for the
  organization then orders only those names and names under them (see [ACME](acme.md)). With none listed, its ACME
  credentials are not kept to any domain, so removing the last one lifts the limit; the page says so
- An organization's exchange purposes are not changed here (they have their own page)
- Audit actions `organization.created`, `organization.enabled`, `organization.disabled`,
  `organization.trust-domain-authorized`, `organization.trust-domain-withdrawn`, `organization.member-added`,
  `organization.member-removed`, `organization.domain-added` and `organization.domain-removed`

## Exchange purposes

Exchange purposes belong to the TEFCA framework a trust domain can adopt
(see [Frameworks](trust-domains.md#frameworks)).

- **The portal shows exchange purposes only where they are used**: the Exchange Purposes page, its menu item, the
  exchange purposes of an organization are shown while at least one enabled trust domain follows TEFCA. Otherwise the page says that none does. What staff recorded is kept and counts again
  once a trust domain adopts TEFCA
- **Staff authorize only the exchange purposes TEFCA lists**: on the Exchange Purposes page the code is chosen
  from TEFCA's list, less the ones the organization already has, and the service refuses any other. The CA
  issues for no other code, so such an authorization could never be used. A code recorded before can still be
  withdrawn
- **Withdrawing a purpose finds every certificate of the organization that carries it**, whichever way it was asked
  for: a person's request on the web pages, an order or renewal by an app, or a recipe an app ran. The page says how
  many there are by each route and lists them, and **Revoke** revokes them all with reason `privilegeWithdrawn`,
  then says how many were revoked by each route. ACME certificates are not among them: their names are DNS names,
  and an exchange purpose is carried by a URI name. A recipe's `untrusted` certificate is left out, as no CA can
  revoke it
- Withdrawing alone revokes nothing: it stops new certificates. Neither the people nor the apps whose certificates
  are revoked are notified by the portal
- An app's certificate counts for the organization the app acted for when it asked for it. Where the portal has no
  record of that (some from before 1.87.6), it counts for the one the app acts for now
- The CA checks every certificate again and leaves out one it has on record for another organization. The page and
  the audit trail (`certificate.bulk-revoked`) say which were left out and why
- Which organization an app acts for is chosen by its owner when the app is registered, and not changed
  afterwards: see
  [API clients](portal-api-clients.md#the-organization-an-app-acts-for)

## All Certificates

The **All Certificates** page, for RA staff and portal admins, lists every certificate the portal had issued, newest
first, however it was asked for: by an app through the API, by a person on the portal's pages, or by an ACME
client.

- **Search** takes part of a subject, a name on the certificate, a serial number, a trust domain or profile, an
  app's name or client id, what an app said of whom it asked for, an organization's name, or a person's email
  address. Case does not matter
- The choices narrow the list to one organization, one person, one way of asking, and revoked or not
- Each row has a column for the **Organization** and one for the **Person** answerable: who made the request,
  who owns the app, or who the ACME account is bound to. Both are links to everything of theirs
- A certificate an app ordered links to **API Certificates**, opened on that certificate, where staff revoke it
- The page shows the newest 200 that match and says how many match in all. The address holds the search
- The organization shown for an app's certificate is the one the app acted for when it ordered; "None" when
  there was none or it has since been deleted

The CA has a page for the same question over every certificate it holds, including those its operators issued:
[Finding certificates and who asked for them](finding-certificates.md).

## System Status

- **System Status** page (`/ra/system-status`, PortalAdmin only; RA staff and requesters neither see the menu entry
  nor reach the page)
- Which build is running (version, commit, built, started), whether the database and the CA answer, whether
  account mail is set up, the limits for API clients, and what is waiting: requests and API clients for staff,
  and staff without a second factor
- The CA is asked last and separately, so the page shows at once when the CA is slow or down
- Counts, names and settings only: no secrets

## The portal's own address

**The portal's own address is a setting, `Portal:PublicUrl`** (such as `https://portal.example.org`), and outside
Development the portal does not start without it. Links in mail, the token issuer, the address of a DPoP proof and
the ACME server's URLs are built from it, never from the host name a request carries, which its sender chooses.
Where only `ApiAccess:Issuer` is set, that address is used. In Development it may be left out.

## Account mail

The portal sends its account mail (confirm an email address, reset a password) through any mail server that takes
authenticated SMTP: a mail provider's or one's own.

- Settings are under `Portal:Email`: `Host`, `Port` (587), `Security` (`StartTls`, `Tls`, or `None` in Development
  only), `Username`, `Password` (from the deployment's secret store), `FromAddress`, `FromName`. They are checked at
  start-up, so a mistake stops the portal there instead of at the first message
- With no `Host`, nothing is sent. Development then shows the confirmation link on the page
- Each message has a plain-text part and the same in HTML
- A message the mail server won't take is logged and dropped; the page says the same thing either way, and offers a
  way to ask again
- With a mail server configured, a requester may have a sign-in code mailed to them: see
  [A sign-in code by email](portal-sign-in.md#a-sign-in-code-by-email)
