# The ACME server

The certificate request portal has an ACME server (RFC 8555), a first slice of the protocol. It is off unless
`Acme:Enabled` is true; while off, every `/acme` path answers like a path that does not exist. The portal holds no
CA key: a finalized order is issued by the CA through the RA API, like a request made in the portal's pages. This
page covers its endpoints, how requests are signed, external account binding, orders, http-01 validation and what
is not built yet.

## Endpoints

- `GET /acme/directory`, `HEAD|GET /acme/new-nonce`
- `POST /acme/new-account` (create, or find with `onlyReturnExisting`), `POST /acme/acct/{id}` (read, change
  contacts, deactivate), `POST /acme/acct/{id}/orders`
- `POST /acme/new-order`, `POST /acme/order/{id}`, `POST /acme/order/{id}/finalize`
- `POST /acme/authz/{id}`, `POST /acme/chall/{id}`, `POST /acme/cert/{id}` (PEM: the certificate, then its issuing
  CA certificates without the root)
- Resources are read with POST-as-GET. Every response carries `Replay-Nonce` and `Link: <directory>;rel="index"`;
  errors are problem documents with `urn:ietf:params:acme:error:*` types

## Request signing

- Flattened JWS as `application/jose+json`, signed with ES256, ES384 or RS256. Account keys are EC P-256 or P-384,
  or RSA of 2048 to 8192 bits
- `jwk` on newAccount only, `kid` (the account URL) everywhere else; the protected `url` must be the URL posted to
- Nonces are random, stored in the database, expire (`Acme:NonceLifetimeMinutes`, 15) and work once, also across
  several portal instances. A missing, unknown, expired or reused nonce gets `badNonce` with a fresh nonce
- URLs are on the portal's public address (`Portal:PublicUrl`); `Acme:BaseUrl` sets another for ACME alone

## External account binding

- Required by default (`Acme:RequireExternalAccountBinding`): a new ACME account must carry a binding (RFC 8555
  section 7.3.4) made with a credential the portal issued
- A credential is a key identifier and a 256-bit MAC key, made for a portal account, optionally acting for one of
  its organizations. Only RA staff and portal admins may make one. There is no page for it yet
- The MAC key is returned once. The stored copy is encrypted with the portal's data protection keys, and is erased
  when the credential is bound or revoked. A credential binds one account and expires if unused
  (`Acme:ExternalAccountKeyLifetimeDays`, 7)
- A credential can be revoked; the ACME account bound with it can then neither order nor finalize
- Creating and revoking credentials, new and deactivated ACME accounts, and each issued certificate go to the
  portal's audit trail

## Orders

- DNS names only: lower-cased, fully qualified, ASCII (`xn--` for internationalized names). Wildcards, IP addresses
  and `notBefore`/`notAfter` are refused
- One certificate profile and trust domain for all ACME issuance, set by their ids (`Acme:ProfileId` is the
  `prof_...` value, `Acme:TrustDomainId` the `td_...` value; the CA's admin app shows each with a copy button), so
  a rename on the CA changes nothing here
- The portal's issuance policy must rate the order as automatic issuance after domain validation, so a profile
  that needs RA approval cannot be issued through ACME
- What an account may order is read from its portal account on every newOrder and finalize: the credential must
  not be revoked and the portal account must still exist; a credential that acts for an organization also needs the
  organization enabled and the person still a member, and when the organization lists domains it controls (staff
  keep them on the [Organizations page](portal-staff.md#organizations)) each name must be one of them or fall
  under one
- Each name gets one authorization with an `http-01` challenge. A failed challenge makes the authorization and the
  order invalid; when every authorization is valid the order is ready. Orders expire (`Acme:OrderLifetimeHours`,
  24)
- finalize accepts a CSR whose signature verifies, whose key is not the account key, whose subjectAltName lists
  exactly the order's DNS names and nothing else, and whose subject is empty or a single common name from the
  order. A CSR that does not fit is `badCSR` and leaves the order ready. The CA is sent the order's names as the
  validated identifiers

## What a client is told, and what staff see

- When the CA does not issue, the order becomes `invalid` and its `error` holds one fixed sentence for the kind of
  refusal:

  | Kind of refusal | ACME error type |
  |---|---|
  | The key in the CSR is not one the CA certifies here | `badCSR` |
  | The CA does not accept the CSR for another reason | `badCSR` |
  | The certificate may not carry one of the names | `rejectedIdentifier` |
  | The profile, the trust domain or another rule does not allow it | `unauthorized` |
  | The CA could not be reached, or could not issue for a reason of its own | `serverInternal` |

- The CA's own words are never passed on, since they can name its CAs, files and settings. They are in the portal's
  audit trail as `acme.certificate-refused`, with the ACME account, the portal account behind it and the order, and
  in the portal's log
- newOrder does the same: an order that needs a person's review is `rejectedIdentifier` and one the server's
  settings stand in the way of is `serverInternal`. Which profile, trust domain or setting it was is in the audit
  trail and the log
- The audit trail takes at most 20 refusals an hour for one ACME account (`Acme:MaxRefusalRecordsPerAccountPerHour`).
  Further ones in that hour are refused the same way and are in the log only
- An external account credential the portal can no longer read is refused like one it does not have. The log says
  which it was; create another for the portal account

## http-01 validation

- Fetches `http://<name>/.well-known/acme-challenge/<token>` when the client answers the challenge, and compares
  the body with the key authorization
- Plain HTTP on port 80 only, no proxy, at most 2 redirects that must each be plain HTTP on port 80 to a DNS name,
  10 seconds per request, 2 KB of response
- Connects only to public addresses, checked on the address actually connected to: loopback, private,
  carrier-grade NAT, documentation and other special-purpose, link-local, multicast and unspecified addresses are
  refused. An IPv6 address that stands for an IPv4 one (NAT64, 6to4) is judged by that IPv4 address.
  `Acme:Http01:AllowPrivateAddresses` allows loopback and private ones for tests and development
- The client is told the same for a name that does not resolve and for one that resolves to a refused address

## Not yet

- revokeCert, keyChange, ARI, ACME profiles, CAA checks, wildcard names, dns-01, tls-alpn-01, and pages for
  external account keys

Where ACME stands in the whole design is in [ARCHITECTURE.md](../ARCHITECTURE.md#what-exists-today) and
[ROADMAP.md](../../../ROADMAP.md).
