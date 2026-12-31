# Signing in to the portal

The portal signs people in itself, or hands sign-in to an OpenID Connect provider. This page covers setting a
provider up, who is let in, the emergency sign-in for administrators, second factors, sign-out, session limits,
the portal's own accounts, and the sign-in code by email.

## Sign-in through an OpenID Connect provider

The portal can hand sign-in to an OpenID Connect provider. Any provider will do: the portal uses only the standard,
and everything about the provider is a setting. With no provider set up, nothing changes and the portal signs
people in itself. With one, the provider is the only way in: the portal keeps who each person is and their roles,
and the provider keeps the passwords, passkeys and second factors.

### What the portal uses

- The provider's discovery document: only the issuer is configured
- Authorization code flow with PKCE (`S256`)
- From the ID token: `sub`, `email`, `email_verified`, `auth_time`, `amr`, `acr`. Nothing provider-specific
- `max_age` when a recent sign-in is asked for, and RP-initiated logout when the provider publishes an
  `end_session_endpoint`

### Set up from the Sign-in Provider page

A portal admin sets the provider up on the **Sign-in Provider** page; no deployment setting is needed.

- The page shows the redirect and signed-out addresses to register at the provider, from the address the portal is
  reached on
- **The key**: the portal makes an EC P-384 key (ES384, `private_key_jwt`) and shows its public half as a JSON Web
  Key Set and as PEM, for the provider. The private half is stored encrypted with the portal's data protection
  keys (those keys are themselves encrypted with `KeyProtection:MasterKey`) and is never shown or logged. A
  new key waits beside the one in use until an admin puts it in use; the old one is then deleted. A public client
  (PKCE alone) can be chosen instead
- **The key expires**: a key the portal makes is good for one year. Its public half is given out as a certificate
  the key signed itself, ending on that date, and as a JSON Web Key with `exp`, so a provider that asks for a dated
  key takes either. The page shows the date and calls the key out 30 days before it, and when it has passed
- **The provider**: issuer, client id, button name, what counts as a second factor, whether someone new gets an
  account, the emergency sign-in, and an on/off switch
- A provider is switched on only when it answers under the issuer entered, exactly. The emergency sign-in closes
  only for an admin whose own account is already connected to the provider (Account, External logins)
- **Where the provider may be**: the portal connects to a provider at a public address. One at a private, loopback or
  other special address is refused, when it is verified and at every sign-in, until its host is listed in the
  portal's `OutboundFetch:AllowedHosts` (`OutboundFetch__AllowedHosts__0`, `__1` and so on) and the portal is
  restarted. The refusal names the host to list. The same goes for a host the provider leads on to, by a redirect or
  as the address of its keys or tokens. Link-local addresses, where cloud metadata services are, are always refused.
  These connections are made directly, not through a proxy
- A saved change is in force on that instance at once, and on other instances within
  `Auth:Provider:RefreshSeconds` (30 unless set; 0 never looks again). Every change is in the audit trail
- A provider named in the deployment's settings (below) wins, and the page then shows it and changes nothing.
  With a saved provider, `Auth:Provider:EmergencyAdminSignIn` = `true` in the deployment's settings still opens the
  emergency sign-in: the way back in if a saved provider locks every admin out. `Scopes`, `MaxAgeSeconds`,
  `OtherAddresses` and `ClientAssertionAudience` are deployment settings in both cases

**System Status** shows the provider in force in its Sign-in card, without any secret, and whether it answers under
the issuer that was set, or which host the portal would not connect to.

### Settings (`Auth:Provider`)

| Setting | |
|---|---|
| `Issuer` | the provider's issuer address; up to 128 characters. Sign-in through a provider is on when this and `ClientId` are set |
| `ClientId` | the portal's client id at the provider |
| `ClientSecret` | the portal's secret, for a provider that takes one |
| `ClientKey` or `ClientKeyPath` | in place of a secret: the portal's private key (PEM, EC or RSA) for `private_key_jwt`. `ClientKeyId` sets the `kid`. Exactly one of secret or key |
| `PublicClient` | `false` unless set: the portal is a public client at the provider, with no secret and no key, protected by PKCE alone. For a provider on a developer's machine; neither a secret nor a key may be given with it |
| `ClientAssertionAudience` | `issuer` (default) or `token_endpoint`: what the signed assertion names as its audience |
| `DisplayName` | the name on the button; "Single sign-on" unless set |
| `Scopes` | `openid email` unless set |
| `SecondFactor:Amr`, `SecondFactor:Acr` | how the provider says a second factor was used: one of these `amr` values or one of these `acr` values. With neither set, `amr` containing `mfa` (RFC 8176) |
| `MaxAgeSeconds` | when set, sent as `max_age`, and a sign-in whose `auth_time` is older is not taken |
| `AllowNewAccounts` | `true` unless set: whether someone new gets an account on a first sign-in |
| `OtherAddresses` | none unless set: addresses besides the issuer's that the provider's sign-in or sign-out pages are at. The portal's content security policy lets its sign-in and sign-out buttons go to the provider and to these, and nowhere else |
| `EmergencyAdminSignIn` | `false` unless set: opens the portal's own sign-in at `/Account/EmergencyLogin`, to PortalAdmin accounts only |

The provider needs the portal's redirect address `https://<portal>/signin-provider` and, for sign-out,
`https://<portal>/signout-callback-provider`. `CallbackPath` and `SignedOutCallbackPath` change those two paths
for a provider that already has the portal registered at others.

Under the AppHost, when an accounts server is on the developer's machine the portal signs in through it
(`LocalAccounts` in `Sigyll.AppHost/appsettings.json`): the one already answering on its port, or else one the
AppHost runs from source, with the administrators' emergency sign-in open until it is switched off there. The
AppHost lists that server's host in the portal's `OutboundFetch:AllowedHosts` itself.
An accounts server the AppHost starts has its limits per address (sign-in, sign-up, password reset, tokens)
switched off, since on a developer's machine everything comes from one address; `LocalAccounts:RateLimits` set
to `on` keeps them, for a run that proves them. The lock after wrong passwords is on either way.

### Who is let in

- A person is known by the provider's **issuer and subject together**, kept as the account's external login. An
  email never decides it
- A known pair signs in to its account, whatever email the provider now gives
- An unknown pair with an email the provider vouches for (`email_verified`) gets a new account under that email,
  already confirmed and without a password
- An unknown pair whose email already belongs to a portal account is **not** attached to it, and is turned away
- An unknown pair without a vouched-for email is asked for one, confirmed by mail. The link confirms it only in a
  browser that has just signed in at the provider as the same person; any other is asked to do that first. So
  nobody's sign-in gets an address because someone else followed the link
- With `AllowNewAccounts` off, an unknown pair is turned away

### The portal's own sign-in is closed

- Signing in goes straight to the provider: Sign in, and any page that needs an account, send the browser there
  with no page of the portal's in between, and bring it back to the page that was asked for
- A sign-in the provider did not finish ends on a page that says so and offers the provider again
  (`/Account/LoginStopped`). The same page, at the login address, is what someone already signed in gets. It
  takes no password or passkey
- Registering, password reset, the authenticator, emailed-code and recovery-code steps, and the passkey endpoints
  lead to the provider too; nothing posted to them is taken
- Under Account, the password, passkey, two-factor and external login pages are gone. Profile, email and personal
  data stay
- The rule also holds where a session is made, whatever page asked

### Emergency sign-in for administrators

- With a provider, signing in offers the provider and nothing else. `EmergencyAdminSignIn` opens the
  portal's own login form at its own address, `/Account/EmergencyLogin`, which no page links to or mentions
  but the Sign-in Provider page, which shows it with a copy button. Only an account in the PortalAdmin role
  gets in with it; anyone else is refused, and the refusal is in the audit trail. The address is not a secret
  and nothing rests on it being one. While the emergency sign-in is closed, the address leads to the provider
- Registering stays closed
- It is for two things: getting in when the provider can't be reached, and connecting an administrator's account
  from before the provider. That administrator (the bootstrap admin, say) logs in the portal's own way, adds the
  provider under Account, External logins, and from then on comes in through the provider. Turn the setting off
  afterwards
- An administrator who should be able to use it needs a password and a second factor on the portal account, set up
  while the setting is on

### Second factor

- Staff (RA, PortalAdmin) need a second factor. For a sign-in through the provider it is the provider's to report,
  by the `SecondFactor` settings above; nothing set up in the portal stands in for it. Staff signed in without one
  reach only their account pages and are told to add one at the provider and log in again
- An emergency sign-in is the portal's own, so the portal's own second factor is what counts for it
- What the provider said is kept for the session, through the portal's once-a-minute account check and when the
  session is renewed after an account change

### Sign-out

- Signing out of a session that came through the provider also sends the browser to the provider's
  `end_session_endpoint`, with `id_token_hint` and `client_id`, when it publishes one. A session the portal made
  itself is not the provider's business
- Sign-ins through the provider go to the audit trail (`user.signed-in`, `user.sign-in-failed`, `user.locked-out`)
  with the issuer
- A session that ended for a [limit](#session-limits) is over in the portal only: the provider's own session is
  the provider's. While it lasts, signing in again there may ask for nothing. `MaxAgeSeconds` makes the provider
  ask again when its sign-in is older than that

### Not yet

- `prompt=login` before a security change; the settings above cover `max_age` on every sign-in only
- DPoP toward the provider

## Session limits

Everyone who signs in to the portal, whichever way, is signed out after 30 minutes without activity, and 8 hours
after signing in however active. The CA's operators have the same limits. Apps using the API and ACME clients have
no session and are not affected.

- **Activity** is opening a page or using one: a click, a key, a movement of the pointer. Activity in one window
  counts for the person's other windows. A page left open on its own does not count
- An open page makes no requests of its own, so its script tells the portal while the person is active
  (`/Account/KeepAlive`) and leaves the page when they are not. The portal holds an open page to the limits without
  the script too: within a minute the page is sent away, and nothing clicked on it after that is carried out
- A changed role or password, or a removed account, also ends an open page within about a minute. What staff change
  is refused at once when the role is gone (see [staff](portal-staff.md#staff))
- **The page that says so** (`/Account/SessionExpired`) tells the person which limit it was and offers to sign in
  again, back to the page they were on. It does not go on to a sign-in provider by itself
- Each session that ends for a limit is in the audit trail as `user.session-ended`, with who and why. A browser that
  never comes back leaves nothing to record: its session is over all the same
- Nothing is remembered between browser sessions, so the login page has no "Remember me"

### Settings (`Auth:Session`)

| Setting | |
|---|---|
| `IdleTimeout` | `00:30:00` unless set: signed out after this long without activity |
| `MaxSessionLength` | `08:00:00` unless set: signed out this long after signing in |
| `AccountCheckInterval` | `00:01:00` unless set: how often a session is checked against its account. At most half of `IdleTimeout` |

Write times as `hh:mm:ss`: a bare number is read as days. The portal does not start with limits that make no sense.

## Accounts of the portal's own

This is for a portal that signs people in itself. With a sign-in provider, nobody registers here and the password
pages are closed.

- **Registering** takes an email address and nothing else. The portal mails a link to it; following the link confirms
  the address and leads to choosing a password. Until then the account can't sign in by any means
- **Confirming an address clears the account.** A password, passkeys, an authenticator app and recovery codes that
  were put on it before are removed, because whoever registered the address may not be the person who reads its
  mail. What was removed is in the audit trail (`user.security-changed`). A link followed again later removes nothing
- **Changing the address** takes a link mailed to the new one, opened in a browser signed in to the account that
  asked. Anyone else who opens it changes nothing
- **Resetting a forgotten password** takes a mailed link. It also removes a requester's passkeys, in case someone else
  added one; they add their own again after logging in. An authenticator app stays on. Staff keep their passkeys,
  since a passkey is their second factor and reading their mail must not be enough to act as staff; the page lists
  them so that one that isn't theirs is noticed

## Authenticator app codes

For the portal's own sign-in, an authenticator app's code is accepted once. A code already used, to sign in or to set
up the app, is refused like a wrong one, and so is any code from before it: wait for the app to show the next. A
refused code counts towards the account's lockout, and at sign-in it goes to the audit trail as a wrong code.

## A sign-in code by email

With a mail server configured (see [Account mail](portal-staff.md#account-mail)), a requester may have a code
mailed to them as the second step of signing in (Account, Two-factor authentication, Codes by email).

- Turning it on takes a code from a first email, so it can't be turned on for an address that gets no mail
- At sign-in the code goes out once the password is right. Another can be asked for after 30 seconds; wrong codes
  count towards the account's lockout
- It is the weakest second factor, so it is for requesters only. RA staff and portal admins are not offered it. A
  requester made staff has it turned off with the role, and is sent to set up an authenticator app or a passkey
- A code is mailed at sign-in, and accepted, only for an account that turned this on and is not staff. An account
  with the authenticator app can't finish signing in with a code by email instead; a try is in the audit trail as a
  failed sign-in
- Setting up the authenticator app takes over from it. Turning it on and off, and each sign-in with a code, go to
  the audit trail
- A portal without a mail server does not offer it
