#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

K="${K:-$(sh scripts/toolchain.sh)}"
CC="${CC:-cc}"
out="build/fuzz"
mkdir -p "$out"

"$K" -o "$out/check.c" --standalone --offline --debug check.k
python3 tests/security_proof/extract.py "$out/check.c" > "$out/generated.h"

SAN_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"

# Use libFuzzer if compiler supports it and LIBFUZZER=1, else run standalone ASan+UBSan regression
if [ "${LIBFUZZER:-0}" = "1" ]; then
    clang $SAN_FLAGS -fsanitize=fuzzer -I "$out" \
        tests/fuzz/fuzz_security_parsers.c -o "$out/fuzz_security_parsers"
    "$out/fuzz_security_parsers" "${@:--max_total_time=30}"
else
    "$CC" $SAN_FLAGS -DSTANDALONE_FUZZER -I "$out" \
        tests/fuzz/fuzz_security_parsers.c -o "$out/fuzz_security_parsers"
    "$out/fuzz_security_parsers" "${1:-50000}"
fi
