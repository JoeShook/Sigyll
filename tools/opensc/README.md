# Hardware token tests (Nitrokey HSM through OpenSC)

Runs Sigyll's PKCS #11 signing against a real token: a Nitrokey HSM 2 plugged into this machine, reached through
OpenSC's PKCS #11 library. It is the third step of the HSM test ladder described in
[`Sigyll/docs/HSM-TESTING.md`](../../Sigyll/docs/HSM-TESTING.md).

The same scripts run against any token that is already initialized, given its library and label; the Luna Cloud HSM
smoke test uses them that way ([`tools/luna/README.md`](../luna/README.md)).

> [!IMPORTANT]
> The tests never initialize or reset a token and never set or change a PIN. Initializing the Nitrokey, and
> choosing its SO PIN and user PIN, is done once by the token's owner with OpenSC's `sc-hsm-tool`, outside these
> scripts. If the token is not initialized yet, stop here and ask its owner.

## What the tests check

`Pkcs11HardwareTokenTests` (in `_tests/Sigyll.Signing.Tests`) logs in with the user PIN, then:

| Test | Shows |
|---|---|
| `EcdsaP256_SignsOnTheToken_AndTheKeyCannotLeaveIt` | A P-256 key is generated on the token, signs, and is sensitive and never extractable |
| `EcdsaP384_SignsOnTheToken` | P-384 signing |
| `Rsa2048_SignsOnTheToken` | RSA 2048 signing (PKCS #1 v1.5) |
| `TokenCa_IssuesACertificate_AndSignsItsCrl` | A root CA whose key is on the token issues a certificate that chains to it, and signs its CRL |
| `Signing_Continues_AfterTheTokenIsRemovedAndPutBack` | Only with `-Replug`: signing fails while the token is out, then works again with the same key |

Every key a test creates is deleted from the token when the test ends, pass or fail. Keys Sigyll makes are labelled
`sigyll-<guid>`, so anything left behind after an interrupted run is easy to spot. The tests use an in-memory
database: no PostgreSQL, Vault or AppHost is needed.

## What you need

- The [.NET 10 SDK](https://dotnet.microsoft.com/download) and a clone of this repository.
- [OpenSC](https://github.com/OpenSC/OpenSC/releases):
  - **Windows**: the 64-bit MSI. It installs `opensc-pkcs11.dll` under
    `C:\Program Files\OpenSC Project\OpenSC\pkcs11\`.
  - **macOS**: the OpenSC `.dmg` (library at `/Library/OpenSC/lib/opensc-pkcs11.so`), or `brew install opensc`
    (library under `$(brew --prefix)/lib`).
  - **Linux**: the distribution's `opensc` package, plus `pcscd` running (`sudo systemctl enable --now pcscd`).
- The Nitrokey HSM 2, already initialized, and its **user PIN**. Get the PIN from wherever its owner keeps it (we
  keep secrets in Vault); you type it when the script asks. Don't put it in a file, a script or a commit.

## 1. Check the token is visible

Plug the token in, then list the slots through OpenSC (`pkcs11-tool` ships with OpenSC; on Windows it is in
`C:\Program Files\OpenSC Project\OpenSC\tools\`):

```bash
pkcs11-tool -L
```

Expect a slot whose token label is `SmartCard-HSM`, often shown as `SmartCard-HSM (UserPIN)`, with the token
flags including `login required, rng, token initialized, PIN initialized`.

The label Sigyll needs is the token's `CK_TOKEN_INFO` label with trailing spaces removed. If you're unsure which
form it is, run the tests with the default first: a wrong label fails at once with
`No PKCS #11 token labelled '...' was found`, and nothing is changed on the token.

If the slot list shows no token:

- Windows: unplug and replug, and check the token shows under *Smart card readers* in Device Manager.
- macOS: unplug and replug; `system_profiler SPSmartCardsDataType` should list the reader.
- Linux: check `pcscd` is running and your user may use it.

If the token shows `token not initialized` or `PIN not initialized`, stop: initializing it is its owner's job.

## 2. Run the tests

Windows (PowerShell):

```powershell
./tools/opensc/run-hardware-tests.ps1
```

macOS or Linux:

```bash
./tools/opensc/run-hardware-tests.sh
```

The script finds OpenSC's library, asks for the user PIN without echoing it, and runs `Pkcs11HardwareTokenTests`.
On Windows it clears the PIN from the session when the run ends; the shell script only keeps it for its own run.
To use a library somewhere else, or a token with a different label:

```powershell
./tools/opensc/run-hardware-tests.ps1 -LibraryPath <path to opensc-pkcs11.dll> -TokenLabel "<label>"
```

```bash
./tools/opensc/run-hardware-tests.sh --library <path to opensc-pkcs11.so> --label "<label>"
```

If `SIGYLL_TEST_HSM_PIN` is already set in the shell, the scripts use it and don't ask.

### What a good run looks like

Four tests pass and the replug test is skipped:

```text
  Passed Sigyll.Signing.Tests.Pkcs11HardwareTokenTests.EcdsaP256_SignsOnTheToken_AndTheKeyCannotLeaveIt
  Passed Sigyll.Signing.Tests.Pkcs11HardwareTokenTests.EcdsaP384_SignsOnTheToken
  Passed Sigyll.Signing.Tests.Pkcs11HardwareTokenTests.Rsa2048_SignsOnTheToken
  Passed Sigyll.Signing.Tests.Pkcs11HardwareTokenTests.TokenCa_IssuesACertificate_AndSignsItsCrl
  Skipped Sigyll.Signing.Tests.Pkcs11HardwareTokenTests.Signing_Continues_AfterTheTokenIsRemovedAndPutBack
```

A Nitrokey HSM is slow next to software: RSA key generation can take tens of seconds, so allow a few minutes.

If every test is **skipped**, the script's variables did not reach the test run (library, label or PIN missing);
run it through the script rather than `dotnet test` on its own.

## 3. Run the replug test

This one needs a person at the machine.

```powershell
./tools/opensc/run-hardware-tests.ps1 -Replug
```

```bash
./tools/opensc/run-hardware-tests.sh --replug
```

When the test run starts, pull the token out, wait a few seconds, and put it back. The test passes when signing
fails while the token is away and works again afterwards with the same key. It fails if the token is never removed,
or if signing doesn't recover, within three minutes of the start.

## Troubleshooting

| Message | Meaning |
|---|---|
| `OpenSC's opensc-pkcs11 ... was not found` | OpenSC isn't installed where the script looks. Install it or pass the library path |
| `No PKCS #11 token labelled '...' was found` | The token isn't plugged in, or its label differs. Check with `pkcs11-tool -L` |
| `The PKCS #11 token '...' refused the user PIN (CKR_PIN_INCORRECT)` | Wrong PIN. **Stop after one wrong attempt and check the PIN with its owner**: a Nitrokey HSM locks the user PIN after a few wrong tries, and only the SO PIN can unlock it |
| `CKR_PIN_LOCKED` | The user PIN is locked. Only the token's owner can unlock it with the SO PIN. Don't try to reset it |
| Key generation fails with `CKR_GENERAL_ERROR` on Windows | OpenSC can't find its card profiles. Sigyll points `OPENSC_CONF` at the `profiles` folder beside the library when OpenSC isn't in `C:\Program Files\OpenSC Project`; a stale `OPENSC_CONF` in the environment overrides that, so clear it |

Leftover keys from an interrupted run can be listed with `pkcs11-tool --login --list-objects` (it asks for the PIN).
They are labelled `sigyll-<guid>`. Ask the token's owner before deleting anything from the token.

## In Sigyll itself

The tests stand in for this configuration of the running app:

| Setting | Value |
|---|---|
| `Pkcs11:LibraryPath` | The path of `opensc-pkcs11.dll` (or `.so`) |
| `Pkcs11:TokenLabel` | The token label, as above |
| `Pkcs11:UserPin` | From a secret store, never from `appsettings.json` |
| `Pkcs11:HardwareProtected` | `false`: a Nitrokey HSM is Common Criteria certified, not FIPS 140-3, so its keys are recorded as software-protected |
