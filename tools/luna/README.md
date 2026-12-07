# Luna Cloud HSM smoke test

A one-off check that Sigyll signs on a Thales Luna HSM through Thales' own PKCS #11 library: generate keys on a
partition, sign, issue a certificate from a CA whose key is there, and sign its CRL. It is the last step of the HSM
test ladder in [`Sigyll/docs/HSM-TESTING.md`](../../Sigyll/docs/HSM-TESTING.md), run against a trial Luna Cloud HSM
service rather than an appliance. It is not part of CI and nothing day to day depends on it.

The tests are the same `Pkcs11HardwareTokenTests` the Nitrokey runs, through the same scripts in `tools/opensc`
(they work with any token that is already initialized). Read [`tools/opensc/README.md`](../opensc/README.md) first:
the test table, the expected output and the troubleshooting there all apply here.

> [!IMPORTANT]
> - **Thales software never goes in this repository.** Download the Luna client from Thales and keep it outside
>   the clone. Don't commit its configuration file either; it names the service and its credentials.
> - **The scripts never initialize a partition and never set a PIN.** Creating the service, initializing the
>   partition and setting its Crypto Officer PIN are the partition owner's steps, done with Thales' tools as Thales
>   describes them. If they're not done, stop and ask.

## What you need

- The .NET 10 SDK and a clone of this repository.
- A Luna Cloud HSM service from the trial, with its **client package** downloaded from the service's console. The
  package holds the Luna client for Windows or Linux, its configuration file (`crystoki.ini` on Windows,
  `Chrystoki.conf` on Linux) and the service's credentials. Thales' cloud client is published for Windows and
  Linux; run this test from one of those, not the Mac.
- An **initialized partition**, its **label**, and the **Crypto Officer PIN**, which is the PKCS #11 user PIN.
  Get the PIN from wherever the owner keeps it (we keep secrets in Vault); you type it when the script asks.

## 1. Set up the client

Follow Thales' instructions for the client package. In outline:

1. Extract the package somewhere outside this repository.
2. Point the client at its configuration file. Thales' instructions do this with the `ChrystokiConfigurationPath`
   environment variable (or its `setenv` script on Linux); it has to be set in the shell you run the tests from.
3. Check the client can reach the service with Thales' `lunacm`: the partition should be listed with its label.

The PKCS #11 library is in the client folder:

| System | Library (in the client package) |
|---|---|
| Windows | `cryptoki.dll` |
| Linux | `libs/64/libCryptoki2.so` (or `libCryptoki2_64.so`, depending on the client version) |

Check the library lists the partition the way Sigyll will see it. OpenSC's `pkcs11-tool` reads any PKCS #11
library:

```bash
pkcs11-tool --module <path to the Luna library> -L
```

The `token label` it prints, without trailing spaces, is the label to give the tests.

## 2. Run the tests

Windows (PowerShell), from the shell where the Luna client's environment is set:

```powershell
./tools/opensc/run-hardware-tests.ps1 -LibraryPath "<client folder>\cryptoki.dll" -TokenLabel "<partition label>"
```

Linux:

```bash
./tools/opensc/run-hardware-tests.sh --library "<client folder>/libs/64/libCryptoki2.so" --label "<partition label>"
```

The script asks for the Crypto Officer PIN without echoing it. Don't use `-Replug`: there is nothing to unplug.

A good run passes the same four tests as the Nitrokey and skips the replug test. Every key a test makes is
labelled `sigyll-<guid>` and deleted when the test ends, so the partition is left as it was. Over the network each
call is slower than on a local token; allow a few minutes.

## What it proves, and what it doesn't

It proves that Sigyll's provider loads Thales' library, finds the partition by label, logs in, generates keys
that are sensitive and never extractable, signs with them (ECDSA P-256 and P-384, RSA 2048), and that a CA held on
the partition issues and signs a CRL.

It doesn't prove:

- **The FIPS 140-3 recording.** The test fixture runs with `HardwareProtected = false`, so keys are recorded as
  software-protected even on a Luna. In the running app, `Pkcs11:HardwareProtected` is set to `true` for a FIPS
  140-3 HSM and then its keys are recorded as such; that switch is covered by the SoftHSM tests
  (`Pkcs11SigningProviderTests`).
- **High availability, or a partition shared by several Sigyll instances.** One client, one partition.
- **Key ceremonies or multi-person control.** That's a gap listed in `Sigyll/docs/AUDIT-READINESS.md`.

## Write down the result

Record the date, Luna client version, the partition's firmware version as `lunacm` reports it, and the test
output (the `Passed`/`Skipped` lines; no PINs, no service credentials). That record is what
`Sigyll/docs/AUDIT-READINESS.md` can then cite.

## When the trial ends

Ask the partition owner before deleting anything. The tests leave no keys behind, but an interrupted run can: keys
labelled `sigyll-<guid>` can be listed with `pkcs11-tool --module <library> --login --list-objects`. Delete the
extracted client package and its configuration file, since they hold the service's credentials.
