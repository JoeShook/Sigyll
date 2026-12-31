# Sigyll Status

A small app (.NET MAUI Blazor Hybrid) that shows what a Sigyll is doing: the running version, each trust
domain's health, the newest CRL of every CA, certificates expiring or expired, and each job's last outcome.
It only reads.

## How it signs in

The app never sees a password or a passkey. **Sign in** opens the system browser on Sigyll's own sign-in
page; when the operator has signed in, and has pressed **Allow** on the page that says what is asking and what
it gets, the browser hands the app a one-use code, and the app trades it for a 15-minute access token
and a refresh token (OAuth 2.0 authorization code with PKCE). The tokens are kept in the device's secure storage. A token reads `GET /api/status` and nothing else, and only while the operator's
account can still sign in and still has the View permission. Sigyll asks each time the app is signed in; **Don't
allow** sends the app back with an error, and it stays signed out.

- On a desktop the browser comes back to `http://127.0.0.1:<port>/callback`, a port the app opens for that
  one sign-in.
- On a phone it comes back to `sigyll-status://callback`, which only this app answers.

## Build and run

The app is not in `Sigyll.slnx`: it needs the .NET MAUI workloads, which the server's build does not.

```bash
# Windows
dotnet build Sigyll.Status.App -f net10.0-windows10.0.19041.0
dotnet run --project Sigyll.Status.App -f net10.0-windows10.0.19041.0

# Android
dotnet build Sigyll.Status.App -f net10.0-android
```

It starts pointed at a local AppHost, `https://sigyll.dev.localhost:7200`; type another address on the
sign-in screen. The Sigyll it talks to must be reachable from the device without anything in front of it
that wants its own sign-in.

## State

Built and started on Windows; compiled for Android. Not yet built for iOS or Mac, and not yet run on a
phone. The app icon and splash screen are still the template's.
