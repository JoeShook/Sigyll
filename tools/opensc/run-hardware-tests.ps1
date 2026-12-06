<#
.SYNOPSIS
    Runs Sigyll's PKCS #11 tests against a token that is already initialized: a Nitrokey HSM through OpenSC, or any
    other token through its vendor's library.

.DESCRIPTION
    SoftHSM tests initialize a throwaway token and must not be pointed at a hardware token. This script runs only
    Pkcs11HardwareTokenTests, which logs in with an existing user PIN and deletes every key it creates.

    The token's user PIN comes from SIGYLL_TEST_HSM_PIN. When that is not set, the script asks for it without
    showing it, and clears it again when the tests finish. It is never written into the repository.

    See README.md in this folder for the whole procedure.

.PARAMETER LibraryPath
    The token's PKCS #11 library. By default OpenSC's opensc-pkcs11.dll, from where its installer puts it.

.PARAMETER TokenLabel
    The token's label, exactly as the library reports it. The default suits a Nitrokey HSM.

.PARAMETER Replug
    Run only the test that needs the token removed and put back: once it starts, pull the token out, wait a few
    seconds and put it back. The test passes when signing fails while the token is away and works again, with the
    same key, afterwards. It gives up three minutes after it starts.

.EXAMPLE
    ./tools/opensc/run-hardware-tests.ps1

.EXAMPLE
    ./tools/opensc/run-hardware-tests.ps1 -Replug

.EXAMPLE
    ./tools/opensc/run-hardware-tests.ps1 -LibraryPath "C:\Program Files\SafeNet\LunaClient\cryptoki.dll" -TokenLabel my-partition
#>
param(
    [string]$LibraryPath = "",
    [string]$TokenLabel = "SmartCard-HSM",
    [switch]$Replug
)

$ErrorActionPreference = "Stop"

if (-not [string]::IsNullOrWhiteSpace($LibraryPath) -and -not (Test-Path $LibraryPath)) {
    throw "The PKCS #11 library was not found: $LibraryPath"
}
if ([string]::IsNullOrWhiteSpace($LibraryPath)) {
    $candidates = @(
        "$env:ProgramFiles\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
        "$env:LOCALAPPDATA\OpenSC\PFiles64\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"
    )
    $LibraryPath = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if ([string]::IsNullOrWhiteSpace($LibraryPath) -or -not (Test-Path $LibraryPath)) {
    throw "OpenSC's opensc-pkcs11.dll was not found. Install OpenSC, or pass -LibraryPath."
}

$askedForPin = $false
if ([string]::IsNullOrWhiteSpace($env:SIGYLL_TEST_HSM_PIN)) {
    $secure = Read-Host "User PIN for token '$TokenLabel'" -AsSecureString
    $env:SIGYLL_TEST_HSM_PIN = [System.Net.NetworkCredential]::new("", $secure).Password
    $askedForPin = $true
    if ([string]::IsNullOrWhiteSpace($env:SIGYLL_TEST_HSM_PIN)) {
        throw "No PIN was entered. This script does not initialize the token or set its PIN."
    }
}

$env:SIGYLL_TEST_HSM_LIB = (Resolve-Path $LibraryPath).Path
$env:SIGYLL_TEST_HSM_LABEL = $TokenLabel
$repo = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path

$filter = "FullyQualifiedName~Pkcs11HardwareTokenTests"
if ($Replug) {
    $env:SIGYLL_TEST_HSM_REPLUG = "1"
    $filter = "FullyQualifiedName~Signing_Continues_AfterTheTokenIsRemovedAndPutBack"
    Write-Host "When the test run starts: remove the token, wait a few seconds, and put it back." -ForegroundColor Yellow
}
else {
    $env:SIGYLL_TEST_HSM_REPLUG = $null
}

try {
    dotnet test (Join-Path $repo "_tests/Sigyll.Signing.Tests") --filter $filter --logger "console;verbosity=normal"
    $result = $LASTEXITCODE
}
finally {
    if ($askedForPin) { $env:SIGYLL_TEST_HSM_PIN = $null }
}
exit $result
