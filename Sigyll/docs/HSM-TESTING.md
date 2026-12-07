# HSM testing

How Sigyll's PKCS #11 signing (`Sigyll.Pkcs11`) is tested, from a software token on every change to real hardware
by hand. Each step has its own guide with the commands; this page says what the steps are, what each one adds, and
where to start on a new machine.

```mermaid
flowchart LR
    s1["1. SoftHSM<br/>in a container"] --> s2["2. SoftHSM<br/>through the relay"] --> s3["3. Nitrokey HSM<br/>through OpenSC"] --> s4["4. Luna Cloud HSM<br/>trial, once"]
```

| Step | What it adds | Runs | Hardware or PIN needed | Guide |
|---|---|---|---|---|
| 1. SoftHSM in a container | The provider against a real PKCS #11 library: key generation, signing, CA issuance, CRLs | CI on every change; any machine with Docker | No: the test makes a throwaway token | `tools/softhsm/run-token-tests.ps1` / `.sh` |
| 2. SoftHSM through the relay | The library is reached over the network, as with a network HSM, and recovers from dropped connections and logouts | CI on every change; Windows, macOS, Linux | No | [`tools/pkcs11-relay/README.md`](../../tools/pkcs11-relay/README.md) |
| 3. Nitrokey HSM through OpenSC | A real token and vendor library: slow key generation, never-extractable keys, the token being pulled out | By hand, on a machine with the token plugged in | The token, already initialized, and its user PIN | [`tools/opensc/README.md`](../../tools/opensc/README.md) |
| 4. Luna Cloud HSM | Thales' library and a network HSM service | By hand, once, during the trial | The service's client package, an initialized partition and its Crypto Officer PIN | [`tools/luna/README.md`](../../tools/luna/README.md) |

## Ground rules

- **No step initializes or resets a hardware token or sets a PIN.** Only the SoftHSM steps make a token, and
  those refuse a token that isn't SoftHSM. A hardware token is initialized by its owner, with the vendor's tools.
- **PINs are typed, not stored.** The hardware scripts ask for the PIN without echoing it, or read it from
  `SIGYLL_TEST_HSM_PIN` if it's already set in the shell. PINs live in the secret store, never in the repository,
  a script or a test result.
- **Vendor HSM software never goes in the repository.** OpenSC and the Luna client are installed separately.
- **Tests clean up after themselves.** Every key a test makes is labelled `sigyll-<guid>` and deleted when the test
  ends. Ask the token's owner before deleting anything left behind by an interrupted run.
- **The relay is a test tool.** Its connection is neither encrypted nor authenticated; never use it for a real HSM.

## Starting on a new machine

1. Clone the repository and install the .NET 10 SDK and Docker.
2. Run step 1 to check the build: `./tools/softhsm/run-token-tests.ps1` (Windows) or
   `./tools/softhsm/run-token-tests.sh` (macOS, Linux).
3. Run step 2: `./tools/pkcs11-relay/run-token-tests.ps1` or `.sh`. On Windows without the C++ build tools, add
   `-UseRelease` to download the released relay client instead of building it.
4. For step 3, install OpenSC, plug in the token, and follow [`tools/opensc/README.md`](../../tools/opensc/README.md).
5. Step 4 only when there is a Luna trial to test: [`tools/luna/README.md`](../../tools/luna/README.md).

None of these need PostgreSQL, Vault or the AppHost: the tests use an in-memory database.

## Test classes

| Class | Step | Skipped unless |
|---|---|---|
| `Pkcs11SoftHsmTests` | 1, 2 | `SIGYLL_TEST_PKCS11_LIB` names SoftHSM or the relay client in front of it (the scripts and CI set it) |
| `Pkcs11ReconnectTests` | 2 | The relay's fault switches are on (`SIGYLL_TEST_PKCS11_RELAY_FAULTS`) |
| `Pkcs11HardwareTokenTests` | 3, 4 | `SIGYLL_TEST_HSM_LIB`, `SIGYLL_TEST_HSM_LABEL` and `SIGYLL_TEST_HSM_PIN` are set (the hardware scripts set them) |
| `Pkcs11HardwareTokenTests.Signing_Continues_AfterTheTokenIsRemovedAndPutBack` | 3 | Also `SIGYLL_TEST_HSM_REPLUG=1` (`-Replug` / `--replug`) |
| `Pkcs11EncodingTests`, `OpenScConfigurationTests` | Always | Nothing: no token needed |
