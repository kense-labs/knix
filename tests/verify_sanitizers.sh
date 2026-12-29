#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

K="${K:-$(sh scripts/toolchain.sh)}"
CC="${CC:-cc}"
out="build/san"
mkdir -p "$out"

SAN_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"
SAN_BIN_FLAGS="-O0 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"

# 1. Domain contracts under ASan + UBSan
"$K" -o "$out/contracts.c" --standalone --offline --debug check.k
"$CC" $SAN_BIN_FLAGS "$out/contracts.c" -lm -o "$out/contracts"
"$out/contracts"
echo "knix-san/contracts: ASan+UBSan PASS"

# 2. Portable file ABI + tests under ASan + UBSan
"$K" run scripts/portable_abi.k --offline > "$out/portable-abi.S"
"$K" -o "$out/portable-file-test.c" --standalone --offline --debug tests/portable_files.k
"$CC" $SAN_FLAGS -pthread "$out/portable-file-test.c" "$out/portable-abi.S" -lm -o "$out/portable-file-test"

# 3. Native controller (Darwin or Linux) under ASan + UBSan
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64|Darwin/x86_64)
        "$K" run scripts/darwin_abi.k --offline > "$out/knix-darwin-abi.S"
        "$K" -o "$out/knix.c" --standalone --offline knix_darwin.k
        "$CC" $SAN_BIN_FLAGS "$out/knix.c" "$out/knix-darwin-abi.S" -o "$out/knix"
        python3 tests/portable_files.py "$out/portable-file-test" "$out/knix"
        python3 tests/diagnostics.py "$out/knix"
        python3 tests/entry_proof/inspect_entry.py "$out/knix"
        "$out/knix" version --json >/dev/null
        "$out/knix" doctor --json >/dev/null
        python3 tests/security_escape_e2e.py --knix "$out/knix"
        echo "knix-san/darwin-controller: ASan+UBSan PASS"
        ;;
    Linux/x86_64|Linux/aarch64)
        "$K" run scripts/linux_abi.k --offline > "$out/knix-linux-abi.S"
        # The controller resolves its guest bootstrap beside its own executable.
        # Use the same standalone worker and stack reserve as the native build.
        "$K" -o "$out/knix-bootstrap.c" --standalone --stack-reserve 64K --offline knix_bootstrap.k
        "$CC" -O2 -fPIE -pie -pthread -DKNIX_BUILD_BOOTSTRAP "$out/knix-bootstrap.c" "$out/knix-linux-abi.S" -lm -o "$out/knix-bootstrap"
        "$K" -o "$out/knix.c" --standalone --offline knix_linux.k
        "$CC" $SAN_BIN_FLAGS -fPIE -pie -pthread -DKNIX_LINUX_NATIVE_BUILD "$out/knix.c" "$out/knix-linux-abi.S" -lm -o "$out/knix"
        python3 tests/portable_files.py "$out/portable-file-test" "$out/knix"
        python3 tests/diagnostics.py "$out/knix"
        python3 tests/entry_proof/inspect_entry.py "$out/knix"
        "$out/knix" version --json >/dev/null
        "$out/knix" doctor --json >/dev/null
        python3 tests/security_escape_e2e.py --knix "$out/knix"
        echo "knix-san/linux-controller: ASan+UBSan PASS"
        ;;
    *)
        echo "knix-san: unsupported host $(uname -s)/$(uname -m)" >&2
        exit 1
        ;;
esac

echo "ALL_KNIX_ASAN_UBSAN_PASSED"
