# The dashboard and system status

The admin app opens on a dashboard that says what needs an operator today, and its header says which Sigyll this
is and what the host can do. This page covers the dashboard, the System panel, telling instances apart, the status
API and app, and how the admin app looks and behaves.

## The dashboard

- **What needs you**: the page opens with one line, "Nothing needs you today" or a count, followed by each thing
  that does: overdue CRLs, expired certificates, certificates expiring within 60 days, and a CRL that someone has
  to replace by hand within seven days. Each links to its list or trust domain. Under it, one sentence gives the
  number of trust domains, CAs, issued certificates and certificate profiles
- **CRL runway**: the next seven days, one line per trust domain. The bar ends when the trust domain's
  soonest-ending CRL stops being valid, and a diamond marks when the renewal job replaces it (24 hours before).
  A CA whose key Sigyll does not hold gets an amber bar and no diamond; a CRL already past its next update time
  gets a red striped bar. **Renew now** on a line signs and publishes a new CRL for every CA of that trust
  domain whose key Sigyll holds; it needs the Operate permission
- **Trust domain list**: one row per trust domain with its CA, certificate and CRL counts, anything expired,
  overdue or expiring, and a Healthy / Expiring / Action needed tag. The row opens the trust domain
- **Phone widths**: below 720 px the runway and the rows stack into one column
- **Expiring certificates table**: certificates within 60 days of expiry (not yet expired), sorted by NotAfter
- **Expired certificates table**: the most recent 20 expired certificates
- **Left to Expire**: certificates whose [Expiry Warning](trust-domains-page.md#a-certificates-details) is
  switched off
- **Overdue CRLs table**: CRLs past NextUpdate, sorted by days overdue
- **Revoked certificate count**
- A clickable name [opens the certificate](trust-domains-page.md#opening-a-certificate-from-a-link) on the Trust
  Domains page
- All tables leave out archived items

## The System panel

- The **System** panel in the header shows the operating system, the .NET runtime, the cryptography library with
  its version (OpenSSL on Linux, Windows CNG on Windows), and whether the post-quantum algorithms work on this
  host
- The same panel shows the **Build** (the version from `Directory.Build.props`, the source commit the image was
  built from, and when it was compiled) and when the process **Started**, so a deployment can be confirmed from
  the page. A container image gets the commit from the `SOURCE_REVISION` build argument; without one it reads
  "local build"

## Telling instances apart

- The header shows the Sigyll icon beside the name
- **Instance label**: set `Instance:Label` (for example `GCP demo`) and the header shows it as a coloured pill
  with a stripe along the top, so a deployed Sigyll can't be mistaken for a local one. `Instance:Color` is the
  colour, a hex value; left out, it is amber. With no label the header is plain

## The status API and app

- **Status API**: `GET /api/status` returns the running version, whether the database is reachable, counts, each
  trust domain's health, the newest CRL of every CA (number, dates, overdue or not), certificates expiring or
  expired, and each job's last outcome. Read-only, needs the View permission, and carries no keys or certificate
  bodies
- **Sign-in for apps**: a Sigyll app signs an operator in through the system browser (OAuth 2.0 authorization code
  with PKCE, `/connect/authorize` and `/connect/token`) and is given a 15-minute access token and a refresh token.
  A token reads the status API and nothing else, whatever the operator's role, and only while the account can
  still sign in and still has the View permission. Codes and tokens are protected with the database-held sign-in
  keys, so they outlive a restart. `AppSignIn:Issuer` names the issuer when the sign-in page and the token endpoint
  are reached by different host names
- **The operator is asked first**, each time an app is signed in: a page says what is asking, with the address the
  answer goes to, and what it gets, and has **Allow** and **Don't allow**. Any program on the computer can ask in
  the status app's name, so allow it only right after pressing Sign in in the app. Don't allow sends the app away
  with `access_denied`. An app that is not used for 14 days has to be signed in again
- **Status app** (`Sigyll.Status.App`, .NET MAUI): shows the status report on Windows and Android, signing in
  through the system browser; it reads and does nothing else

## Look and behaviour

- Dark/light theme toggle
- **One frame in both themes**: the header and the side menu are ink navy; the page is light paper with white
  cards in the light theme, and deeper navy with raised cards in the dark theme
- The navigation menu collapses
- **Phone-width screens**: at 640 px and narrower the header keeps to icons, the menu is hidden until the header's
  menu button opens it over the page, and closes when a link is followed or the page behind it is tapped; a wide
  table scrolls inside its card; and the status panel, settings panel and dialogs keep to the screen width
- Error and warning toasts stay for 15 seconds and have an icon-only copy button
- Success toasts stay for 5 seconds
