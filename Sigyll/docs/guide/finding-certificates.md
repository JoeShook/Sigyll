# Finding certificates and who asked for them

The **Certificates** page of the CA lists every end-entity certificate in every trust domain, newest first, and
finds one by what it is or by who asked for it. The Trust Domains page shows one CA's certificates at a time; this
page is for when you do not know where a certificate is, or want everything one person, app or organization holds.

## Searching

- **Search** takes part of a name, subject, alternative name, serial number or thumbprint. It also takes part of
  what a person, an app or an organization of the portal is called, and part of what an app wrote about whom it
  was asking for, and part of an app's client id or an organization's id. Case does not matter
- A person's name in Search also finds every certificate of the apps that person owns
- The choices under it narrow the list: one trust domain; issued by the portal or by an operator here; valid
  (which includes expiring), expiring (within 30 days), expired or revoked; one organization, one app, one person. Organization, app and
  person are offered once a certificate names one
- **Person** finds the certificates that name the person, and those that name no one and were issued to an app
  the person owns
- The page shows the newest 200 that match and says how many match in all
- The address holds the search, so a search can be bookmarked or sent to someone, and the browser's back button
  returns to the search before
- A certificate's name opens it on the Trust Domains page. Archived certificates, and those of an archived CA, are
  left out

## Who asked for a certificate

For a certificate the portal asked for, the CA keeps:

| What | Where it comes from |
|------|---------------------|
| The person answerable | Who made the request on the portal's pages; for an order from an app, the app's owner; for an ACME order, the person the ACME account is bound to |
| The app | The API client that ordered, by its client id |
| The organization | The organization the request or the app was for, by the portal's permanent id for it |
| Whom the app said it asked for | What the app wrote in its order, as a note. The CA does not check it |

The Certificates page has a column each for the **Organization**, the **Person** (their sign-in name, an email
address) and what it was **Asked for through** (the app, the portal's pages, or an operator here). A certificate's
details show the same under **Asked for by**, and so does the Revoke dialog beside the certificate's names, so you
can see whose certificate it is before it is revoked. Each is a link to every certificate of that person, app or
organization.

Staff of the portal have a page of their own for the same question, over the portal's records:
[The portal for staff](portal-staff.md#all-certificates).

- "An operator, here" means the certificate was issued or imported on the CA's own pages
- "The portal; who is not on record" (on the Certificates page: "Not on record" under Person) means the portal asked for it before the CA kept this (before 1.91.0). The
  audit trail's entry for the order still says who asked
- "owns the app" after a person means the certificate itself names no person (it was issued to an app before
  1.91.0) and the person shown is the app's owner now

The CA refers to a person, an app and an organization by the portal's id for each, and holds what each is called
once. The portal sends the names with every order, and all of them shortly after it starts and every 15 minutes, so
a rename on the portal shows on certificates issued before it. Until the portal has named something, its id is
shown in place of a name.
