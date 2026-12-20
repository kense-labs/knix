#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ -n "${TLA2TOOLS_JAR:-}" ] && [ -f "$TLA2TOOLS_JAR" ]; then
    jar="$(realpath "$TLA2TOOLS_JAR")"
elif [ -f "../kact/build/tla2tools.jar" ]; then
    jar="$(realpath "../kact/build/tla2tools.jar")"
elif [ -f "/tmp/tla2tools.jar" ]; then
    jar="/tmp/tla2tools.jar"
else
    echo "ERROR: tla2tools.jar not found (set TLA2TOOLS_JAR)" >&2
    exit 1
fi

JAVA_BIN="${JAVA_BIN:-$(command -v java || true)}"
if [ -x "/opt/homebrew/opt/openjdk@21/bin/java" ]; then
    JAVA_BIN="/opt/homebrew/opt/openjdk@21/bin/java"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp tests/formal/knix_sandbox_net.tla tests/formal/knix_sandbox_net.cfg "$tmp/"
cd "$tmp"

run_tlc() {
    "$JAVA_BIN" -Djava.io.tmpdir="$tmp" -cp "$jar" tlc2.TLC -workers 2 -cleanup -config knix_sandbox_net.cfg knix_sandbox_net.tla >"$1.log" 2>&1
}

run_tlc base || { cat base.log; exit 1; }
grep -q 'Model checking completed. No error has been found.' base.log
grep -q '0 states left on queue' base.log
grep 'distinct states found' base.log

cp knix_sandbox_net.tla original

for mutant in zero_hv sandbox_before_exec offline_net loopback_net block_private dns_leak ssh_opcode; do
    case "$mutant" in
        zero_hv)
            sed 's/hv_used = FALSE/hv_used = TRUE/' original ;;
        sandbox_before_exec)
            sed 's/\/\\ sfi_ok = TRUE/\/\\ TRUE/' original | sed 's/phase'\'' = "exited"/phase'\'' = "sfi_checked"/' ;;
        offline_net)
            sed 's/net_mode = "loopback" \/\\ dst = "loopback"/(net_mode = "loopback" \/\\ dst = "loopback") \\\/ (net_mode = "offline" \/\\ dst = "public")/' original ;;
        loopback_net)
            sed 's/net_mode = "loopback" \/\\ dst = "loopback"/net_mode = "loopback"/' original ;;
        block_private)
            sed 's/(dst # "private" \\\/ ~block_private)/TRUE/' original ;;
        dns_leak)
            sed 's/rewritten_refused == block_private \/\\ contains_private/rewritten_refused == FALSE/' original ;;
        ssh_opcode)
            sed 's/(op \\in {11, 13})/(op \\in {11, 13, 17})/' original ;;
    esac >knix_sandbox_net.tla
    if cmp -s original knix_sandbox_net.tla; then
        echo "ERROR: mutant $mutant did not modify knix_sandbox_net.tla" >&2
        exit 1
    fi
    if run_tlc "$mutant"; then
        echo "ERROR: mutant $mutant survived TLC!" >&2
        exit 1
    fi
    grep -q 'Invariant Safety is violated' "$mutant.log" || { cat "$mutant.log"; exit 1; }
    echo "knix-tla/mutant-$mutant: CAUGHT (Invariant Safety is violated)"
done

# 2. Verify knix_lifecycle.tla (serialized thread scheduler, CLONE_PARENT reaping, KNIXW1 seal) + 4 mutants
cp "$OLDPWD/tests/formal/knix_lifecycle.tla" "$OLDPWD/tests/formal/knix_lifecycle.cfg" "$tmp/"
run_tlc_life() {
    "$JAVA_BIN" -Djava.io.tmpdir="$tmp" -cp "$jar" tlc2.TLC -workers 2 -cleanup -config knix_lifecycle.cfg knix_lifecycle.tla >"$1.log" 2>&1
}
run_tlc_life life_base || { cat life_base.log; exit 1; }
grep -q 'Model checking completed. No error has been found.' life_base.log
grep -q '0 states left on queue' life_base.log
grep 'distinct states found' life_base.log

cp knix_lifecycle.tla life_original
for mutant in dual_running profile_mismatch leak_on_idle timeout_leaves_parked; do
    case "$mutant" in
        dual_running)
            sed 's/\\A other \\in Threads : thr_state\[other\] # "running"/TRUE/' life_original ;;
        profile_mismatch)
            sed 's/(sealed_profile = 0 \\\/ sealed_profile = p)/TRUE/' life_original ;;
        leak_on_idle)
            sed 's/thr_state'\'' = \[t \\in Threads |-> "none"\]/UNCHANGED thr_state/' life_original ;;
        timeout_leaves_parked)
            sed '/^TriggerTimeout ==/,/^BeginNaturalTeardown ==/ s/{"runnable", "running", "parked"}/{"runnable", "running"}/' life_original ;;
    esac >knix_lifecycle.tla
    if cmp -s life_original knix_lifecycle.tla; then
        echo "ERROR: mutant $mutant did not modify knix_lifecycle.tla" >&2
        exit 1
    fi
    if run_tlc_life "life_$mutant"; then
        echo "ERROR: mutant $mutant survived TLC!" >&2
        exit 1
    fi
    grep -q 'Invariant Safety is violated' "life_$mutant.log" || { cat "life_$mutant.log"; exit 1; }
    echo "knix-tla/lifecycle-mutant-$mutant: CAUGHT (Invariant Safety is violated)"
done

# 3. Verify knix_windows_sfi_cache.tla (persistent SFI/plan cache fail-closed invalidation) + 4 mutants
cp "$OLDPWD/tests/formal/knix_windows_sfi_cache.tla" "$OLDPWD/tests/formal/knix_windows_sfi_cache.cfg" "$tmp/"
run_tlc_sfi() {
    "$JAVA_BIN" -Djava.io.tmpdir="$tmp" -cp "$jar" tlc2.TLC -workers 2 -cleanup -config knix_windows_sfi_cache.cfg knix_windows_sfi_cache.tla >"$1.log" 2>&1
}
run_tlc_sfi sfi_base || { cat sfi_base.log; exit 1; }
grep -q 'Model checking completed. No error has been found.' sfi_base.log
grep -q '0 states left on queue' sfi_base.log
grep 'distinct states found' sfi_base.log

cp knix_windows_sfi_cache.tla sfi_original
for mutant in stale_image_reuse keep_after_mutate keep_after_error skip_fresh_stack; do
    case "$mutant" in
        stale_image_reuse)
            sed 's/planReady'\'' = IF changed THEN FALSE ELSE planReady/UNCHANGED planReady/' sfi_original ;;
        keep_after_mutate)
            sed 's/LET keep == (~reqError \/\\ ~codeMutated \/\\ ~timeSlicing)/LET keep == (~reqError \/\\ ~timeSlicing)/' sfi_original ;;
        keep_after_error)
            sed 's/LET keep == (~reqError \/\\ ~codeMutated \/\\ ~timeSlicing)/LET keep == (~codeMutated \/\\ ~timeSlicing)/' sfi_original ;;
        skip_fresh_stack)
            sed 's/stackFresh'\'' = TRUE/stackFresh'\'' = FALSE/' sfi_original ;;
    esac >knix_windows_sfi_cache.tla
    if cmp -s sfi_original knix_windows_sfi_cache.tla; then
        echo "ERROR: mutant $mutant did not modify knix_windows_sfi_cache.tla" >&2
        exit 1
    fi
    if run_tlc_sfi "sfi_$mutant"; then
        echo "ERROR: mutant $mutant survived TLC!" >&2
        exit 1
    fi
    grep -q 'Invariant Safety is violated' "sfi_$mutant.log" || { cat "sfi_$mutant.log"; exit 1; }
    echo "knix-tla/sfi-cache-mutant-$mutant: CAUGHT (Invariant Safety is violated)"
done

echo "ALL_3_KNIX_TLA_SPECS_AND_15_MUTANTS_PASSED"
