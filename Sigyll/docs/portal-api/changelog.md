# Changelog

Changes to the API that an app can see, newest first. The number is the portal's version, shown on its System
page. Within `/api/v1` changes are additive, with the exceptions marked **Breaking** below: see
[Versioning](README.md#versioning).

## 1.90.0

- **Changed (Breaking):** the organization an app acts for is chosen by the account that registers it, on the
  Register an app page, from the organizations that account is a member of. It is not changed afterwards, by the
  owner or by staff, and an app registered for no organization never gains one: to act for another organization,
  register a new app. Before this version staff said which organization an app acted for, at any time.
- **Changed:** what the organization must be is checked on every [order](certificates.md#ask-for-a-certificate),
  [renewal](certificates.md#renew-a-certificate) and [recipe run](recipes.md), before the CA is asked. An app that
  acts for an organization is given certificates only while that organization is enabled and the account that
  registered the app is one of its members. In a trust domain that follows TEFCA the app must act for an
  organization, and the portal's staff must have authorized that organization for the trust domain.
- **Added:** the problem codes `organization-required`, `organization-disabled`, `owner-not-member` and
  `organization-not-authorized` (all 403) for those refusals: see
  [The app's organization](errors.md#the-apps-organization). Nothing is issued and the request does not count as
  answered, so the same `Idempotency-Key` can be sent again once the cause is put right. Before this version a
  disabled organization, and no organization in a trust domain that follows TEFCA, were refused by the CA as
  `issuance-refused` only when a name carried an exchange purpose.
- **What to change in an app:** nothing in the requests. An app registered before this version keeps the
  organization it had, and its owner was made a member of it. Show the `detail` of these four codes to the person
  who runs the app: each says who has to do what.

## 1.87.6

- **Changed:** when the portal's staff withdraw an exchange purpose from an organization and revoke its certificates,
  the ones its apps were given by an [order](certificates.md#ask-for-a-certificate), a
  [renewal](certificates.md#renew-a-certificate) or a [recipe](recipes.md) are revoked as well. Before this version
  only the ones people had asked for on the web pages were. They read `"status": "revoked"` with
  `"revocationReason": "privilegeWithdrawn"`. The app is not notified.
- **What to change in an app:** nothing in the requests. An app that keeps certificates should read a certificate's
  `status` (`GET /api/v1/certificates/{serialNumber}`) when one stops being accepted.

## 1.87.2

- **Changed:** a certificate carries only the types of name its profile lists in `sanTypes`. An
  [order](certificates.md#ask-for-a-certificate) with a name of another type, or a
  [renewal](certificates.md#renew-a-certificate) of a certificate that has one, is refused and nothing is issued.
  Before this version it was issued. A profile whose `sanTypes` is empty takes any type, as before, and in a trust
  domain that follows TEFCA an `npi` is taken without being listed.
- **Added:** the problem code `name-type-not-allowed` (400) for that refusal. `detail` names the types the profile
  takes and the names that were refused.
- **What to change in an app:** read `sanTypes` from `GET /api/v1/profiles` and send only names of those types.

## 1.85.0

- **Changed:** the `issuer` (an assertion's `aud`), the token endpoint discovery gives and the address a DPoP proof's `htu` must be on are the portal's
  configured public address. On a portal that had none configured they followed the host the request was sent to.
- **What to change in an app:** nothing when it reaches the portal at its public address and takes `aud` from
  discovery's `issuer`. An app that reaches the portal by another name signs for the public address.

## 1.83.0

In a trust domain that follows the TEFCA framework only. Nothing changed anywhere else.

- **Changed:** a client certificate must carry an exchange purpose (a TEFCA XP code such as `T-TRTMNT`) in at
  least one URI name: its fragment or its last path segment (or the query parameter the trust domain names, if it
  names one). An [order](certificates.md#ask-for-a-certificate), a [renewal](certificates.md#renew-a-certificate)
  or a [recipe run](recipes.md#run-a-recipe) for a client certificate with no such name is answered 400
  `issuance-refused` with the reason in `detail`, and nothing is issued. Before this version it was issued.
  A certificate may carry several names, each with a purpose. A server certificate needs none.
- **Changed:** a code in a name must be one TEFCA lists. A name carrying anything else that reads as a code
  (`T-` and upper-case letters, such as `T-NOTONE`) is refused the same way, on any certificate.
- **Changed:** in a recipe, a certificate that is wrong on purpose keeps the exchange purpose of the name sent.
  Its label is added at the end of the path: before a query or fragment, and before a last path segment that is a
  code. `https://app.example.org/client#T-TRTMNT` becomes `https://app.example.org/client/expired#T-TRTMNT`, and
  `https://app.example.org/client/T-TRTMNT` becomes `https://app.example.org/client/expired/T-TRTMNT`. A name with
  no query, fragment or code is made as before. See [Faults](recipes.md#faults).
- No route, field or problem code changed.
- **What to change in an app:** send at least one URI name with an exchange purpose the app's organization is
  authorized for when it asks for a client certificate in such a trust domain. If the app works out a faulted
  certificate's names itself, follow the rule above, or read them from the run's manifest.

## 1.82.0

- **Changed:** a name that carries an exchange purpose (a TEFCA XP code such as `T-TRTMNT`) is checked only in a
  trust domain that follows the TEFCA framework. In any other trust domain the name is issued as it is written and
  the code in it means nothing to the CA. Before this version such a name was refused there with 400
  `issuance-refused`. In a trust domain that follows TEFCA nothing changed: the organization the app acts for must
  be authorized for the code.
- No route, field or problem code changed.
- **What to change in an app:** nothing.

## 1.80.0

- **Added:** every certificate a recipe makes has a permanent `id` (`rce_...`) in
  [`GET /api/v1/recipes`](recipes.md#list-recipes) and in a run's manifest, and a certificate's `recipe` object
  carries it as `entryId`. The id stays with the entry when an operator edits it, its label included. Compare a
  set with its recipe [by id](recipes.md#what-changed-in-a-recipe), not by label.
- **Added:** `entryIds` on [`POST /api/v1/recipes/run`](recipes.md#make-only-some-of-a-recipe) makes only the
  entries named, so a set can gain a certificate that was added to the recipe after the set was made.
- **Changed:** a renewal finds a recipe certificate's entry by its id, so it still renews after the entry's label
  was edited. The new certificate's `recipe.label` is what the entry is labelled now. A certificate made before this
  version is found by its label once. An entry that was taken out is `entry-gone`, even when another entry has been
  given its label.
- **What to change in an app:** nothing has to change. To use the ids, keep `entryId` with each certificate.

## 1.79.0

- **Added:** `ECDSA-P521` is a key the CA can make. A profile that allows it lists it in `keyAlgorithms`, and an
  [order](certificates.md#ask-for-a-certificate) may send it as `keyAlgorithm`. Before this version a P-521 key
  could only come in a CSR.

## 1.78.0

- **Added:** `policyOids` on each entry of [`GET /api/v1/profiles`](certificates.md#what-the-app-may-ask-for):
  the certificate policy OIDs the CA writes into every certificate from that profile. Empty when the profile
  names none.

## 1.76.0

- **Changed:** a name that carries an exchange purpose (a TEFCA XP code such as `T-TRTMNT`, in a URI name's
  fragment, last path segment or query) is now checked on [an order](certificates.md#ask-for-a-certificate), a
  [renewal](certificates.md#renew-a-certificate) and a [recipe run](recipes.md#run-a-recipe). It is issued only in
  a trust domain that uses exchange purposes, and only when the portal's staff have said which organization the
  app acts for and that organization is authorized for the code. Otherwise the answer is 400 `issuance-refused`
  with the reason in `detail`, and nothing is issued. Before this version such a name was not checked.
- **Changed:** when the CA refuses an order for a reason other than "this trust domain takes CSRs only", the
  answer is 400 `issuance-refused` with the CA's reason. Some such refusals were answered 403
  `server-made-key-not-allowed` before.
- **What to change in an app:** nothing in the requests. If your names carry an exchange purpose, ask the
  portal's staff to set the organization your app acts for.

## 1.73.0

**Breaking.** Trust domains, certificate profiles and recipes are referred to by id, not by name. An id is given
by the CA when the thing is made (`td_…`, `prof_…`, `rcp_…`), never changes, and is never given to another.

- **Changed, breaking:** [`POST /api/v1/certificates`](certificates.md#ask-for-a-certificate) takes
  `trustDomainId` and `profileId`. `trustDomain` and `profile` are no longer read; an order without the ids is
  refused with `invalid-request`.
- **Changed, breaking:** [`POST /api/v1/recipes/run`](recipes.md#run-a-recipe) takes `trustDomainId` and
  `recipeId` in place of `trustDomain` and `recipe`, in the same way.
- **New fields:** `trustDomainId` and `profileId` in `GET /api/v1/profiles` and on every certificate;
  `trustDomainId` and `recipeId` in `GET /api/v1/recipes` and in a run's manifest; `profileId` on each
  certificate of a recipe. The name fields stay, for people to read.
- **Removed:** `formerNames` from `GET /api/v1/profiles`. The id of a profile merged into another keeps working
  and means the profile that stayed.
- **What to change in an app:** read the ids from `GET /api/v1/profiles` and `GET /api/v1/recipes`, keep those,
  and send them. Stop keeping or comparing names.

## 1.71.0

- **New:** `GET /api/v1/openapi.json` answers with the API's [OpenAPI 3.1 document](README.md#the-openapi-document),
  without a token. A copy is in this folder as [openapi.json](openapi.json).
- **New:** a [sample client](../../../samples/Sigyll.Portal.ApiSample) in C#.
- Nothing about the existing routes changed.

## 1.70.0

- **New:** [`POST /api/v1/certificates/{serialNumber}/renew`](certificates.md#renew-a-certificate) renews one
  certificate with the names it had and a new key.
- **New fields in `GET /api/v1/recipes`:** `version`, `changedAt` and `issuer` on each recipe, `fingerprint` on
  each certificate. See [What changed in a recipe](recipes.md#what-changed-in-a-recipe).
- **New fields in a run's manifest:** `recipeVersion`, and `fingerprint` on each certificate.
- **New fields on every certificate:** `replaces`, and `version` and `fingerprint` inside `recipe`.
- **New problem code:** `entry-gone` (409).
- **Changed:** a renewal counts as one request towards the limits. The `detail` of `rate-limited` now ends "A run
  of a recipe counts as one, and so does a renewal."

## 1.69.0

- A trust domain renamed at the CA still answers to the names it had. Grants, orders and runs that use an old
  name keep working; answers give the name it has now.

## 1.68.0

- A recipe renamed at the CA still answers to the names it had, in the same way.

## Earlier

Before 1.68.0 the API had, in the order they were added: token requests with a signed assertion; ordering,
listing, reading and revoking certificates; DPoP, then DPoP required; key expiry of at most one year; the app's
name rule (`uriPrefixes`); recipes; the `untrusted` fault and `revocable`; per-app limits (`limits`); the keys a
profile allows (`allowedKeys`, `defaultKey`, `key-not-allowed`); and merged profiles (`formerNames`).
