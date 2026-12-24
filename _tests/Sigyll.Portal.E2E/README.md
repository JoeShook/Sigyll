# Sigyll.Portal.E2E

Tests that drive a running portal with a real browser (Playwright), through the accounts server it signs people
in with. They are skipped unless `SIGYLL_PORTAL_URL` names the portal, so a plain `dotnet test` of the solution
passes them by.

## What they cover

`PortalSignInTests`, as someone who is not portal staff:

- **With a mail inbox the test can read** (a developer's machine): a new account is made at the accounts server
  each run. Its address is confirmed from the email, an authenticator app is set up on the first sign-in (the
  portal asks for a second step), and the person signs in to the portal and out again. A forgotten-password email
  resets the password: the old one is refused and the new one signs in.
- **Limits, on a developer's machine only**: five wrong passwords lock a new account, so the right password is
  refused too, and a forgotten-password reset ends the lock.
- **With an account that already exists** (a deployed portal, where nobody's mail can be read): sign in with
  password and authenticator code, check the person is not staff, sign out.

`PortalNavigationTests`, with nobody signed in (needs only `SIGYLL_PORTAL_URL`): a page that is held back shows
the loading bar across the top until it arrives.

## The rule about limits

Tests that set off a limit on purpose (the lock after wrong passwords, and any rate limit added later) are never
run against a deployed portal or accounts server: there they would lock real accounts out and look like an attack.
Mark such a test `[RateLimitFact]`. It is skipped unless the portal is on this machine (`localhost`, a name under
`.localhost`, or a loopback address), and it calls `E2ESettings.RequireOnThisMachine` on the accounts server's
address before the first attempt, so a local portal pointed at a deployed accounts server stops there too.

## Run them

On a developer's machine, with the AppHost running (portal, accounts server and Mailpit):

```bash
SIGYLL_PORTAL_URL=https://sigyll-portal.dev.localhost:7124 \
SIGYLL_MAILPIT_URL=http://localhost:8025 \
dotnet test _tests/Sigyll.Portal.E2E
```

Against a deployed portal:

```bash
SIGYLL_PORTAL_URL=https://<portal> \
SIGYLL_ACCOUNT_EMAIL=<address> SIGYLL_ACCOUNT_PASSWORD=<password> \
SIGYLL_ACCOUNT_AUTHENTICATOR_KEY=<the key the authenticator app was set up with> \
dotnet test _tests/Sigyll.Portal.E2E
```

The account must not be portal staff. Keep its password and key in the place the run's secrets live (a GitHub
Actions secret, for example), never in the repository.

The first run on a machine needs Playwright's Chromium:
`pwsh artifacts/bin/Sigyll.Portal.E2E/debug/playwright.ps1 install chromium` (the path follows where the build
put the project).

| Setting | |
|---|---|
| `SIGYLL_PORTAL_URL` | the portal under test; without it every test is skipped |
| `SIGYLL_MAILPIT_URL` | the Mailpit inbox the accounts server sends to |
| `SIGYLL_ACCOUNT_EMAIL`, `SIGYLL_ACCOUNT_PASSWORD`, `SIGYLL_ACCOUNT_AUTHENTICATOR_KEY` | an existing account, for a deployed portal |
| `SIGYLL_E2E_HEADED` | `1` shows the browser |
| `SIGYLL_E2E_TRACES` | where a failed test's browser trace is kept (the temp folder unless set) |

A failed test writes a trace and prints its path; open it with `playwright show-trace <file>`. A trace can hold
what was typed, passwords and codes included, so treat it like a secret.

## Notes

- The accounts server also limits how often one address may sign in, sign up or reset a password (five sign-ups
  an hour, for one). Sigyll's AppHost starts it with those limits off (`LocalAccounts:RateLimits`), so these
  tests can be run again and again. An accounts server something else started keeps whatever that set: if a run
  stops at a "too many requests" page, that is why.

- Each mailbox run leaves one account named `regression-<time>@sigyll.dev.localhost` at the accounts server.
- The pages are found by `data-testid` hooks: the accounts server's own, and in the portal `provider-sign-in`,
  `portal-account-name`, `portal-sign-out` and `portal-sign-in`.
- An authenticator code is good once, so the tests wait for the next 30 seconds before using a second one.
