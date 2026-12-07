<#
.SYNOPSIS
    Shows the PKCS #11 terminal in a real browser: signs in, opens the terminal, and runs its commands against a
    throwaway SoftHSM token, slowly enough to follow, optionally recording a video.

.DESCRIPTION
    Runs the opt-in test Pkcs11TerminalWalkthrough (_tests/Sigyll.Integration.Tests). It starts its own Sigyll on a
    free local HTTPS port over its own PostgreSQL in Docker, its own Admin, and its own SoftHSM token behind the
    PKCS #11 relay (a container on 127.0.0.1:$Port, removed afterwards). It never touches a running Sigyll, its
    database, or a real token. With -Headless and default speeds it doubles as a regression test of the page.

    Needs Docker, and the Playwright browsers (once: pwsh _tests/Sigyll.Integration.Tests/bin/Debug/net10.0/playwright.ps1 install chromium).

.PARAMETER Speed
    Slow (default), Slower or Fast. Sets the pause after each command, the typing speed and the browser's slow-motion.
    -Pause, -Typing and -SlowMo override single values.

.PARAMETER Video
    Folder to save a .webm recording in.

.PARAMETER Headless
    Run without a visible browser.

.EXAMPLE
    ./tools/walkthroughs/run-pkcs11-terminal.ps1
.EXAMPLE
    ./tools/walkthroughs/run-pkcs11-terminal.ps1 -Speed Slower -Video "$env:USERPROFILE\Videos\sigyll"
.EXAMPLE
    ./tools/walkthroughs/run-pkcs11-terminal.ps1 -Speed Fast -Headless
#>
param(
    [ValidateSet("Fast", "Slow", "Slower")][string]$Speed = "Slow",
    [int]$Pause = -1,
    [int]$Typing = -1,
    [int]$SlowMo = -1,
    [string]$Video = "",
    [switch]$Headless,
    [int]$Port = 5698
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$relay = Join-Path $repo "tools/pkcs11-relay"

$presets = @{
    Fast   = @{ Pause = 300;  Typing = 10;  SlowMo = 0 }
    Slow   = @{ Pause = 2500; Typing = 90;  SlowMo = 250 }
    Slower = @{ Pause = 5000; Typing = 160; SlowMo = 600 }
}
$preset = $presets[$Speed]
if ($Pause -lt 0) { $Pause = $preset.Pause }
if ($Typing -lt 0) { $Typing = $preset.Typing }
if ($SlowMo -lt 0) { $SlowMo = $preset.SlowMo }

# The released relay client DLL (downloaded once and checked; see tools/pkcs11-relay/README.md).
$client = & (Join-Path $relay "get-client.ps1")
if (-not (Test-Path $client)) { throw "The relay client DLL was not found." }

$container = "sigyll-pkcs11-walkthrough"
docker build -q -t sigyll-pkcs11-relay $relay | Out-Null
docker rm -f $container 2>$null | Out-Null
docker run -d --name $container -p "127.0.0.1:${Port}:5696" sigyll-pkcs11-relay | Out-Null
try {
    for ($i = 0; $i -lt 100; $i++) {
        if ((docker logs $container 2>&1) -match "Relaying PKCS #11 calls") { break }
        Start-Sleep -Milliseconds 200
    }

    $env:SIGYLL_WALKTHROUGH = "1"
    $env:SIGYLL_TEST_PKCS11_LIB = $client
    $env:SIGYLL_PKCS11_RELAY = "127.0.0.1:$Port"
    $env:SIGYLL_WALKTHROUGH_PAUSE = "$Pause"
    $env:SIGYLL_WALKTHROUGH_TYPING = "$Typing"
    $env:SIGYLL_WALKTHROUGH_SLOWMO = "$SlowMo"
    $env:SIGYLL_WALKTHROUGH_HEADLESS = if ($Headless) { "1" } else { $null }
    if ($Video) {
        New-Item -ItemType Directory -Force $Video | Out-Null
        $env:SIGYLL_WALKTHROUGH_VIDEO = (Resolve-Path $Video).Path
    }
    else {
        $env:SIGYLL_WALKTHROUGH_VIDEO = $null
    }

    dotnet test (Join-Path $repo "_tests/Sigyll.Integration.Tests") --filter "FullyQualifiedName~Pkcs11TerminalWalkthrough" `
        --logger "console;verbosity=normal"
    $result = $LASTEXITCODE
}
finally {
    docker rm -f $container 2>$null | Out-Null
    foreach ($name in "SIGYLL_WALKTHROUGH", "SIGYLL_TEST_PKCS11_LIB", "SIGYLL_PKCS11_RELAY", "SIGYLL_WALKTHROUGH_PAUSE",
        "SIGYLL_WALKTHROUGH_TYPING", "SIGYLL_WALKTHROUGH_SLOWMO", "SIGYLL_WALKTHROUGH_HEADLESS", "SIGYLL_WALKTHROUGH_VIDEO") {
        Remove-Item "Env:$name" -ErrorAction SilentlyContinue
    }
}
exit $result
