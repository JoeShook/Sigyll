# Changelog

Changes to the API that an app can see, newest first. The number is the portal's version, shown on its System
page. Within `/api/v1` changes are additive: see [Versioning](README.md#versioning).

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
