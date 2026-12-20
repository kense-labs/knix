#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
out=build/formal
mkdir -p "$out"
K=${K:-$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)}
"$K" -o "$out/check.c" --standalone --offline --debug check.k
python3 tests/formal/extract.py "$out/check.c" > "$out/generated.h"
verify() {
    directory=$1
    name=$2
    shift 2
    harness=tests/formal/contracts.c
    if [ "$name" = decimal ]; then harness=tests/formal/decimal.c; fi
    log="$directory/$name.log"
    if ! "${CBMC:-cbmc}" "$harness" -I "$directory" "$@" --function "$name" \
            --sat-solver cadical --drop-unused-functions --slice-formula --unwind 33 --unwinding-assertions --unsigned-overflow-check > "$log" 2>&1; then
        tail -30 "$log"
        exit 1
    fi
    grep -q 'VERIFICATION SUCCESSFUL' "$log"
    echo "$directory/$name $(grep 'failed (' "$log" | tail -1)"
    log="$directory/$name.cover.log"
    if ! "${CBMC:-cbmc}" "$harness" -I "$directory" "$@" --function "$name" \
            --drop-unused-functions --sat-solver cadical --unwind 33 -DWITNESSES --cover cover > "$log" 2>&1 ||
            ! grep -q 'covered (100.0%)' "$log"; then
        tail -20 "$log"
        exit 1
    fi
    echo "$directory/$name $(grep 'covered (' "$log" | tail -1)"
}

for group in grants streams credentials limits bounds rounding segments snapshot; do
    verify "$out" "$group"
done
sh tests/formal/negative.sh

# Compare after macro expansion so module-specific source file IDs in
# K_UNREACHABLE do not cause two identical models to be checked twice.
for target in linux windows; do
    dir="$out/$target"
    mkdir -p "$dir"
    case "$target" in
        linux) main=knix_linux.k ;;
        windows) main=windows_user_mode.k ;;
    esac
    "$K" -o "$dir/controller.c" --standalone --offline "$main"
    python3 tests/formal/extract.py "$dir/controller.c" --controller > "$dir/generated.h"
    cc -E -P -x c "$dir/generated.h" > "$dir/effective.h"
    python3 tests/formal/decimal.py "$dir/controller.c" > "$dir/decimal.h"
    cc -E -P -x c "$dir/decimal.h" >> "$dir/effective.h"
    if [ "$target" = windows ] && cmp -s "$dir/effective.h" "$out/linux/effective.h"; then
        echo "Windows and Linux controller models are identical"
        continue
    fi
    for group in decimal credentials bounds rounding segments; do
        verify "$dir" "$group" -DCONTROLLER
    done
done
python3 tests/formal/report.py
