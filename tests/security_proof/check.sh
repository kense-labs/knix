#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
out=build/security-proof
mkdir -p "$out"
K=${K:-$(sh scripts/toolchain.sh)}
if [ -z "${CBMC:-}" ]; then
    if command -v cbmc >/dev/null 2>&1; then
        CBMC=cbmc
    else
        CBMC=$(ls -1 "$HOME"/.kani/*/bin/cbmc 2>/dev/null | tail -1 || true)
        CBMC=${CBMC:-cbmc}
    fi
fi
"$K" -o "$out/check.c" --standalone --offline --debug check.k
python3 tests/security_proof/extract.py "$out/check.c" > "$out/generated.h"

verify() {
    name=$1
    unwind=$2
    shift 2
    log="$out/$name.log"
    if ! "$CBMC" tests/security_proof/security.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind "$unwind" "$@" --unwinding-assertions --unsigned-overflow-check > "$log" 2>&1; then
        tail -30 "$log"
        exit 1
    fi
    grep -q 'VERIFICATION SUCCESSFUL' "$log"
    echo "security-proof/$name $(grep 'failed (' "$log" | tail -1)"
    clog="$out/$name.cover.log"
    if ! "$CBMC" tests/security_proof/security.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions \
            --unwind "$unwind" "$@" -DWITNESSES --cover cover > "$clog" 2>&1 ||
            ! grep -q 'covered (100.0%)' "$clog"; then
        tail -20 "$clog"
        exit 1
    fi
    echo "security-proof/$name $(grep 'covered (' "$clog" | tail -1)"
}

dns_fn=$(sed -n 's/^#define knix_net_policy_dns_reply_has_blocked_ip //p' "$out/generated.h")

verify proof_aarch64_sfi 5
verify proof_net_egress 5
verify proof_dns_refused 22
verify proof_dns_inspect 18 --unwindset "${dns_fn}.0:3,${dns_fn}.1:3"
verify proof_ssh_agent 20

# Planted mutant checks (each MUST fail with counterexample!)
python3 -c '
import pathlib, re
h = pathlib.Path("build/security-proof/generated.h").read_text()
# Mutant 1: make classify_insn return Safe (0) instead of Forbidden (4) on group 0xd4 fallback
m1 = re.sub(r"= (knix_arm64_user_InsnClass_g\d+)_Forbidden_g_k;", r"= \1_Safe_g_k;", h, count=1)
assert m1 != h, "mutant 1 did not match"
pathlib.Path("build/security-proof/m1/generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m1/generated.h").write_text(m1)
# Mutant 2: disable 10.0.0.0/8 check in is_blocked_egress_ipv4
m2 = re.sub(r"== \(k_u32\)\(10\)", "== (k_u32)(255)", h, count=1)
assert m2 != h, "mutant 2 did not match"
pathlib.Path("build/security-proof/m2/generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m2/generated.h").write_text(m2)
# Mutant 3: allow ADD_IDENTITY (17) in ssh_agent classify_client_message
m3 = h.replace("(uint8_t)(13)))) goto L4;", "(uint8_t)(13)) || ((uint8_t)(opcode_g) == (uint8_t)(17)))) goto L4;")
assert m3 != h, "mutant 3 did not match"
pathlib.Path("build/security-proof/m3/generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m3/generated.h").write_text(m3)
'
for pair in "m1:proof_aarch64_sfi:5" "m2:proof_net_egress:5" "m3:proof_ssh_agent:20"; do
    mdir=${pair%%:*}
    rest=${pair#*:}
    fn=${rest%%:*}
    uw=${rest#*:}
    if "$CBMC" tests/security_proof/security.c -I "$out/$mdir" --function "$fn" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions > "$out/$mdir.log" 2>&1; then
        echo "ERROR: mutant $mdir ($fn) was NOT caught!" >&2
        exit 1
    fi
    grep -q 'VERIFICATION FAILED' "$out/$mdir.log"
    echo "security-proof/mutant-$mdir ($fn): CAUGHT (VERIFICATION FAILED)"
done
echo "ALL_SECURITY_PROOFS_PASSED"
