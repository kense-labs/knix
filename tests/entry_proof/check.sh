#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
K=${K:-$(KNIX_USE_PINNED_TOOLCHAIN=1 sh scripts/toolchain.sh)}
out=build/entry-proof
mkdir -p "$out"
rm -f "$out/report.json"
for target in windows linux; do
    case "$target" in
        linux) main=knix_linux.k ;;
        windows) main=windows_user_mode.k ;;
    esac
    dir="$out/$target"
    mkdir -p "$dir"
    "$K" -o "$dir/controller.c" --standalone --offline "$main"
    python3 tests/formal/extract.py "$dir/controller.c" --controller > "$dir/generated.h"
    python3 tests/entry_proof/extract.py "$dir/controller.c" "$target" > "$dir/decision.h"
    for phase in proof coverage; do
        log="$dir/$phase.log"
        case "$phase" in
            proof) set -- --slice-formula --unwinding-assertions --unsigned-overflow-check ;;
            coverage) set -- -DWITNESSES --cover cover ;;
        esac
        if ! "${CBMC:-cbmc}" tests/entry_proof/entry.c -I "$dir" --function entry \
             --drop-unused-functions --sat-solver cadical --unwind 33 "$@" > "$log" 2>&1; then
            tail -20 "$log"
            exit 1
        fi
        tail -4 "$log"
    done
    mkdir -p "$dir/negative"
    sed 's/if (entryless_object_g) goto/if (1) goto/' "$dir/decision.h" > "$dir/negative/decision.h"
    rc=0
    "${CBMC:-cbmc}" tests/entry_proof/entry.c -I "$dir/negative" -I "$dir" --function entry \
        --drop-unused-functions --unwind 33 --unwinding-assertions --sat-solver cadical \
        --property entry.assertion.1 > "$dir/negative.log" 2>&1 || rc=$?
    if [ "$rc" -ne 10 ] || ! grep -q 'exact entry admission: FAILURE' "$dir/negative.log"; then
        tail -20 "$dir/negative.log"
        exit 1
    fi
done
python3 tests/entry_proof/report.py
