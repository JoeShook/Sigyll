#!/usr/bin/env bash
# Runs Sigyll's PKCS #11 tests on macOS or Linux against a token that is already initialized: a Nitrokey HSM through
# OpenSC, or any other token through its vendor's library. On Windows, use run-hardware-tests.ps1.
#
# SoftHSM tests initialize a throwaway token and must not be pointed at a hardware token. This script runs only
# Pkcs11HardwareTokenTests, which logs in with an existing user PIN and deletes every key it creates.
#
# The token's user PIN comes from SIGYLL_TEST_HSM_PIN. When that is not set, the script asks for it without showing
# it. It is never written into the repository. See README.md in this folder for the whole procedure.
#
# Usage: ./tools/opensc/run-hardware-tests.sh [--library PATH] [--label LABEL] [--replug]
#   --library  the token's PKCS #11 library (default: OpenSC's opensc-pkcs11.so, from where it is usually installed)
#   --label    the token's label, exactly as the library reports it (default: SmartCard-HSM, a Nitrokey HSM)
#   --replug   run only the test that needs the token removed and put back while it runs
set -euo pipefail

library=""
label="SmartCard-HSM"
replug=0
while [ $# -gt 0 ]; do
    case "$1" in
        --library) library="${2:?--library needs a path}"; shift 2 ;;
        --label) label="${2:?--label needs a token label}"; shift 2 ;;
        --replug) replug=1; shift ;;
        -h | --help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown argument: $1 (see --help)" >&2; exit 2 ;;
    esac
done

if [ -n "$library" ] && [ ! -f "$library" ]; then
    echo "The PKCS #11 library was not found: $library" >&2
    exit 1
fi
if [ -z "$library" ]; then
    for candidate in \
        /Library/OpenSC/lib/opensc-pkcs11.so \
        /opt/homebrew/lib/opensc-pkcs11.so \
        /usr/local/lib/opensc-pkcs11.so \
        "/usr/lib/$(uname -m)-linux-gnu/opensc-pkcs11.so" \
        /usr/lib64/opensc-pkcs11.so \
        /usr/lib/opensc-pkcs11.so; do
        if [ -f "$candidate" ]; then library="$candidate"; break; fi
    done
fi
if [ -z "$library" ] || [ ! -f "$library" ]; then
    echo "OpenSC's opensc-pkcs11.so was not found. Install OpenSC, or pass --library." >&2
    exit 1
fi

if [ -z "${SIGYLL_TEST_HSM_PIN:-}" ]; then
    if [ ! -t 0 ]; then
        echo "Set SIGYLL_TEST_HSM_PIN, or run this in a terminal so it can ask for the PIN." >&2
        exit 1
    fi
    read -r -s -p "User PIN for token '$label': " SIGYLL_TEST_HSM_PIN
    echo
    if [ -z "$SIGYLL_TEST_HSM_PIN" ]; then
        echo "No PIN was entered. This script does not initialize the token or set its PIN." >&2
        exit 1
    fi
fi
export SIGYLL_TEST_HSM_PIN

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
export SIGYLL_TEST_HSM_LIB="$(cd "$(dirname "$library")" && pwd)/$(basename "$library")"
export SIGYLL_TEST_HSM_LABEL="$label"

filter="FullyQualifiedName~Pkcs11HardwareTokenTests"
if [ "$replug" = 1 ]; then
    export SIGYLL_TEST_HSM_REPLUG=1
    filter="FullyQualifiedName~Signing_Continues_AfterTheTokenIsRemovedAndPutBack"
    echo "When the test run starts: remove the token, wait a few seconds, and put it back."
else
    unset SIGYLL_TEST_HSM_REPLUG
fi

dotnet test "$repo/_tests/Sigyll.Signing.Tests" --filter "$filter" --logger "console;verbosity=normal"
