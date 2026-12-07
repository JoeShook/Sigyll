# PKCS #11 terminal

A command line in the Sigyll admin (**PKCS #11 Terminal** in the menu, `/admin/pkcs11`) for seeing what an HSM or
token offers and checking that it signs, without leaving Sigyll or installing vendor tools on your own machine. It
runs on the Sigyll server, through the same PKCS #11 libraries Sigyll signs with.

## What it can and can't do

It only looks:

- list the configured libraries, load one, and show what it reports
- list slots and tokens; show a token's details, flags and PIN warnings; list its mechanisms
- list objects (keys, certificates, data) with their attributes: label, ID, type, size or curve, and protection
  flags. Never key material: no private or secret values are read. A certificate's subject and dates are shown
  because a certificate is public
- log in as the user, with a PIN typed for that login
- run a **self-test**: make a temporary key, check it is sensitive and never extractable, sign, verify the
  signature in Sigyll, and destroy the key

It never initializes a token, sets, changes or unlocks a PIN, imports a key, or creates or deletes anything other
than the self-test's temporary key. Those stay with the token's owner and the vendor's tools.

## Who can use it

Admins only. Each login and each self-test is written to the audit trail (`pkcs11.terminal-login`,
`pkcs11.self-test`) with the library, token and result. The PIN is never stored, logged, echoed or audited.

## Which libraries it can load

Loading a PKCS #11 library runs its code inside Sigyll, so the terminal loads only libraries named in
configuration. It never takes a typed path.

- `Pkcs11:LibraryPath`, the library Sigyll signs with, appears as `signing`.
- `Pkcs11:TerminalLibraries` adds others, each with a `Name` and a `Path` on the Sigyll server:

```json
"Pkcs11": {
  "LibraryPath": "",
  "TokenLabel": "",
  "TerminalLibraries": [
    { "Name": "opensc", "Path": "C:\\Program Files\\OpenSC Project\\OpenSC\\pkcs11\\opensc-pkcs11.dll" }
  ]
}
```

Typical paths:

| Token | Windows | macOS | Linux |
|---|---|---|---|
| Nitrokey HSM (OpenSC) | `C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll` | `/Library/OpenSC/lib/opensc-pkcs11.so` | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` |
| SoftHSM | (none: use the relay) | `$(brew --prefix)/lib/softhsm/libsofthsm2.so` | `/usr/lib/softhsm/libsofthsm2.so` |
| SoftHSM through the relay | `%LOCALAPPDATA%\Sigyll\pkcs11-relay\v<n>\sigyll-pkcs11-relay.dll` | `tools/pkcs11-relay/Client/bin/relay-client/sigyll-pkcs11-relay.dylib` | `.../sigyll-pkcs11-relay.so` |

On a development machine, put these in the Sigyll project's user secrets rather than `appsettings.json`, for
example:

```powershell
dotnet user-secrets --project Sigyll set "Pkcs11:TerminalLibraries:0:Name" "opensc"
dotnet user-secrets --project Sigyll set "Pkcs11:TerminalLibraries:0:Path" "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"
```

Restart Sigyll after changing them.

## Commands

| Command | Does |
|---|---|
| `help` | Lists the commands |
| `libraries` | Lists the libraries the terminal may load |
| `use <name or #>` | Loads a library and shows its manufacturer and versions |
| `info` | Shows the loaded library's details again |
| `slots` | Lists slots and the tokens in them, numbered from 0 |
| `token <slot>` | A token's label, model, serial, versions, sessions, memory, flags and PIN warnings |
| `mechanisms <slot>` | The token's mechanisms, key sizes and what each can do |
| `login <slot>` | Logs in as the user; asks for the PIN |
| `objects [slot]` | Lists objects: public ones, or all of them once logged in |
| `selftest [p256\|p384\|rsa2048\|all]` | Logged in: temporary key, sign, verify, destroy (default `p256`) |
| `status` | The library and login in use |
| `logout` | Closes the terminal's session |
| `clear` | Clears the screen |

A slot is its number from `slots`, or its token label (in quotes if it has spaces): `login "SmartCard-HSM"`.
The up and down arrows step through earlier commands.

## A session with a Nitrokey HSM

```text
pkcs11> use opensc
Loaded opensc: C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll
  Manufacturer:     ...
  ...
pkcs11:opensc> slots
  #  Slot ID  Slot                                Token
  0  ...      (the reader's name)                 'SmartCard-HSM' (manufacturer and model)
pkcs11:opensc> token 0
pkcs11:opensc> login 0
User PIN for 'SmartCard-HSM': ********
Logged in to 'SmartCard-HSM' as the user.
pkcs11:opensc:SmartCard-HSM> selftest all
Self-test ECDSA P-256 with temporary key 'sigyll-selftest-...':
  generated on the token (...) in ... ms
  private key is sensitive, never extractable, and was generated on the token
  signed ... bytes on the token in ... ms
  signature verified in Sigyll with the public key
  destroyed the temporary key (2 objects)
...
pkcs11:opensc:SmartCard-HSM> logout
```

The exact labels and numbers depend on the token. A Nitrokey takes a while to make an RSA key, so `selftest all` can
take a minute.

## Things worth knowing

- **One wrong PIN, then stop.** Tokens lock the user PIN after a few wrong tries, and only the SO PIN unlocks it.
  The terminal shows the token's "count low" and "final try" warnings before asking for the PIN, and again after a
  refusal.
- **Login is shared within Sigyll.** In PKCS #11 a login belongs to the whole process. If Sigyll is already logged
  in to the token (because it signs with it, or another Admin's terminal is logged in), `login` says so and shares
  that login without asking for a PIN, since the token would accept any PIN without checking it. This is audited
  as a shared login.
- **`logout` closes the terminal's session** but does not call `C_Logout`, which would log Sigyll's signing out
  too. The token's login ends when its last session closes.
- **Session keys first.** The self-test asks for a session key, which the token discards when the session ends.
  Tokens that only make token keys get one that is destroyed at the end. If the
  self-test is interrupted, `objects` shows any leftover `sigyll-selftest-...` key; ask the token's owner before
  deleting it.
- **Sharing a library with signing.** When the terminal loads the same library Sigyll signs with, both use one
  initialised copy. If the signing side resets the library (after losing a network HSM, say), the terminal reloads
  it at the next `use`.

## Trying it against SoftHSM on Windows

SoftHSM has no Windows build, so use it through the relay (see `tools/pkcs11-relay/README.md`):

1. Get the relay client and start the relay with SoftHSM:

   ```powershell
   $dll = ./tools/pkcs11-relay/get-client.ps1
   docker build -t sigyll-pkcs11-relay tools/pkcs11-relay
   docker run -d --name sigyll-pkcs11-demo -p 127.0.0.1:5696:5696 sigyll-pkcs11-relay
   ```

2. Make a SoftHSM token to look at. This is a throwaway software token, not a hardware one; `softhsm2-util` asks
   for its SO PIN and user PIN, which you choose and type:

   ```powershell
   docker exec -it sigyll-pkcs11-demo softhsm2-util --init-token --free --label demo
   ```

3. Add the relay client to the terminal's libraries in user secrets (`Name` `relay`, `Path` the `$dll` path from
   step 1), restart Sigyll, open **PKCS #11 Terminal**, and run `use relay`, `slots`, `login demo`, `selftest all`.

4. When you're done: `docker rm -f sigyll-pkcs11-demo`.

## Watching it in a browser

`tools/walkthroughs/run-pkcs11-terminal.ps1` runs the whole thing in a real browser, as a regression test and as a
demonstration. It starts its own Sigyll (its own PostgreSQL in Docker, a free local HTTPS port), its own Admin,
and its own throwaway SoftHSM token behind the relay. It signs in, opens the terminal from the menu, and types
`help`, `libraries`, `use`, `slots`, `token`, `mechanisms`, `objects`, `login` (with the PIN), `selftest all`,
`objects`, `status` and `logout`, with a caption explaining each step. Nothing touches a running Sigyll or a real
token.

```powershell
./tools/walkthroughs/run-pkcs11-terminal.ps1                                   # visible, at a pace you can follow
./tools/walkthroughs/run-pkcs11-terminal.ps1 -Speed Slower                     # slower still
./tools/walkthroughs/run-pkcs11-terminal.ps1 -Pause 8000 -Typing 200           # or set the pace yourself (ms)
./tools/walkthroughs/run-pkcs11-terminal.ps1 -Video "$env:USERPROFILE\Videos\Sigyll"   # record a .webm
./tools/walkthroughs/run-pkcs11-terminal.ps1 -Speed Fast -Headless             # as a quick regression test
```

`-Pause` is the wait after each command's output, `-Typing` the delay between keys and `-SlowMo` the delay added to
every browser action. It needs Docker and Playwright's Chromium; if Chromium is missing, run
`pwsh _tests/Sigyll.Integration.Tests/bin/Debug/net10.0/playwright.ps1 install chromium` once. The test behind it
is `Pkcs11TerminalWalkthrough` in `_tests/Sigyll.Integration.Tests`; it is skipped unless `SIGYLL_WALKTHROUGH=1`.
