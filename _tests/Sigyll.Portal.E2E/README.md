# Sigyll.Portal.E2E

Tests that drive a running portal with a real browser (Playwright), through the accounts server it signs people
in with. They are skipped unless `SIGYLL_PORTAL_URL` names the portal, so a plain `dotnet test` of the solution
passes them by.

## What they cover

`PortalSignInTests`, as someone who is not portal staff:

- **With a mail inbox the test can read** (a developer's machine): a new account is made at the accounts server
  each run. Its address is confirmed from the email, an authenticator app is set up on the first sign-in (the
  portal asks for a second step), and the person signs in to the portal and out again. Five wrong passwords then
  lock the account, so the right password is refused too. A forgotten-password email resets the password, which
  ends the lock: the old password is refused and the new one signs in.
- **With an account that already exists** (a deployed portal, where nobody's mail can be read): sign in with
  password and authenticator code, check the person is not staff, sign out.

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

- Each mailbox run leaves one account named `regression-<time>@sigyll.dev.localhost` at the accounts server.
- The pages are found by `data-testid` hooks: the accounts server's own, and in the portal `provider-sign-in`,
  `portal-account-name`, `portal-sign-out` and `portal-sign-in`.
- An authenticator code is good once, so the tests wait for the next 30 seconds before using a second one.
