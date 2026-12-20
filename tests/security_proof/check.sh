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
verify proof_aarch64_segment_patch 14
verify proof_net_egress 5
verify proof_dns_refused 22
verify proof_dns_inspect 18 --unwindset "${dns_fn}.0:3,${dns_fn}.1:3"
verify proof_ssh_agent 20
verify proof_program_budget_bounds 6
verify proof_windows_wsapoll_readiness_map 2

# Production Linux seccomp-bpf compiler CBMC verification (x86_64 + AArch64)
"$K" -o "$out/bootstrap.c" --standalone --offline --debug knix_bootstrap.k
python3 tests/security_proof/extract_seccomp.py "$out/bootstrap.c" > "$out/seccomp_generated.h"

verify_seccomp() {
    name=$1
    log="$out/$name.log"
    if ! "$CBMC" tests/security_proof/seccomp_bpf.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind 82 --unwinding-assertions --unsigned-overflow-check > "$log" 2>&1; then
        tail -30 "$log"
        exit 1
    fi
    grep -q 'VERIFICATION SUCCESSFUL' "$log"
    echo "security-proof/$name $(grep 'failed (' "$log" | tail -1)"
    clog="$out/$name.cover.log"
    if ! "$CBMC" tests/security_proof/seccomp_bpf.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions \
            --unwind 82 -DWITNESSES --cover cover > "$clog" 2>&1 ||
            ! grep -q 'covered (100.0%)' "$clog"; then
        tail -20 "$clog"
        exit 1
    fi
    echo "security-proof/$name $(grep 'covered (' "$clog" | tail -1)"
}

verify_seccomp proof_seccomp_bpf_x86_64
verify_seccomp proof_seccomp_bpf_arm64

# Production Windows x86-64 SFI decoder CBMC verification (extracted from windows_user_mode.k)
"$K" -o "$out/windows.c" --standalone --offline windows_user_mode.k
python3 tests/security_proof/extract_x64_sfi.py "$out/windows.c" > "$out/x64_sfi_generated.h"

verify_x64_sfi() {
    name=$1
    log="$out/$name.log"
    if ! "$CBMC" tests/security_proof/x64_sfi.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind 17 --unwinding-assertions --unsigned-overflow-check > "$log" 2>&1; then
        tail -30 "$log"
        exit 1
    fi
    grep -q 'VERIFICATION SUCCESSFUL' "$log"
    echo "security-proof/$name $(grep 'failed (' "$log" | tail -1)"
    clog="$out/$name.cover.log"
    if ! "$CBMC" tests/security_proof/x64_sfi.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions \
            --unwind 17 -DWITNESSES --cover cover > "$clog" 2>&1 ||
            ! grep -q 'covered (100.0%)' "$clog"; then
        tail -20 "$clog"
        exit 1
    fi
    echo "security-proof/$name $(grep 'covered (' "$clog" | tail -1)"
}

verify_x64_sfi proof_x64_sfi_decode_safety
verify_x64_sfi proof_x64_sfi_encoding_invariants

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
# Mutant 4: skip Forbidden rejection in validate_and_patch_segment
m4 = re.sub(r"(knix_arm64_user_validate_and_patch_segment_g\d+\(.*?if \()k_eq_knix_arm64_user_InsnClass_g\d+\(&cls_g, &t\d+\)(\))", r"\1 0 \2", h, count=1, flags=re.S)
assert m4 != h, "mutant 4 did not match"
pathlib.Path("build/security-proof/m4/generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m4/generated.h").write_text(m4)

sh = pathlib.Path("build/security-proof/seccomp_generated.h").read_text()
# Mutant 5: break seccomp-bpf architecture equality check (skip kill on arch mismatch)
m5 = sh.replace("knix_seccomp_branch_g12(21, (*abi_g).architecture_g, 1, 0)", "knix_seccomp_branch_g12(21, (*abi_g).architecture_g, 1, 1)", 1)
if m5 == sh:
    m5 = re.sub(r"knix_seccomp_branch_g\d+\(21, \(\*abi_g\)\.architecture_g, 1, 0\)", lambda m: m.group(0).replace(", 1, 0)", ", 1, 1)"), sh, count=1)
assert m5 != sh, "mutant 5 did not match"
pathlib.Path("build/security-proof/m5/seccomp_generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m5/seccomp_generated.h").write_text(m5)
# Mutant 6: weaken image-window mprotect PROT_READ (1) check to PROT_READ|PROT_WRITE|PROT_EXEC (7)
m6 = re.sub(r"knix_seccomp_branch_g\d+\(21, 1, 1, 0\)", lambda m: m.group(0).replace(", 1, 1, 0)", ", 7, 1, 0)"), sh, count=1)
assert m6 != sh, "mutant 6 did not match"
pathlib.Path("build/security-proof/m6/seccomp_generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m6/seccomp_generated.h").write_text(m6)

xh = pathlib.Path("build/security-proof/x64_sfi_generated.h").read_text()
# Mutant 7: clear intercept flag on x86-64 syscall (0x0f 0x05)
m7 = re.sub(r"(Flow_g\d+_Syscall_g_k;.*?)(\.intercept_g = )1;", r"\g<1>\g<2>0;", xh, count=1, flags=re.S)
assert m7 != xh, "mutant 7 did not match"
pathlib.Path("build/security-proof/m7/x64_sfi_generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m7/x64_sfi_generated.h").write_text(m7)
# Mutant 8: disable memory_or_stack SFI intercept check
m8 = re.sub(r"(static uint8_t knix_x64_user_memory_or_stack_g\d+\([^\n]*\) \{)", r"\1 return 0;", xh, count=1)
assert m8 != xh, "mutant 8 did not match"
pathlib.Path("build/security-proof/m8/x64_sfi_generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m8/x64_sfi_generated.h").write_text(m8)
# Mutant 9: corrupt REX high nibble in knix_x64_sfi_rex (0x40 -> 0x50)
m9 = re.sub(r"(knix_x64_sfi_rex_g\d+\(.*?)= 64;", r"\g<1>= 80;", xh, count=1, flags=re.S)
assert m9 != xh, "mutant 9 did not match"
pathlib.Path("build/security-proof/m9/x64_sfi_generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m9/x64_sfi_generated.h").write_text(m9)
# Mutant 10: regress MIN_PROGRAM_MIB in program_budget::parse from 64 to 256
m10 = re.sub(r"(knix_program_budget_parse_g\d+\(.*?\(k_i64\)\()64(\))", r"\g<1>256\g<2>", h, count=1, flags=re.S)
assert m10 != h, "mutant 10 did not match"
pathlib.Path("build/security-proof/m10/generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m10/generated.h").write_text(m10)
# Mutant 11: drop POLLRDHUP/POLLHUP on Winsock POLLHUP (0x0002 -> 0x0000) in wsapoll_revents_to_linux
m11 = re.sub(r"(knix_net_policy_wsapoll_revents_to_linux_g\d+\(.*?&) \(k_u64\)\(2\)", r"\g<1> (k_u64)(0)", h, count=1, flags=re.S)
assert m11 != h, "mutant 11 did not match"
pathlib.Path("build/security-proof/m11/generated.h").parent.mkdir(parents=True, exist_ok=True)
pathlib.Path("build/security-proof/m11/generated.h").write_text(m11)
'
for pair in "m1:proof_aarch64_sfi:5" "m2:proof_net_egress:5" "m3:proof_ssh_agent:20" "m4:proof_aarch64_segment_patch:14" "m10:proof_program_budget_bounds:6" "m11:proof_windows_wsapoll_readiness_map:2"; do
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
for pair in "m5:proof_seccomp_bpf_x86_64:82" "m6:proof_seccomp_bpf_x86_64:82"; do
    mdir=${pair%%:*}
    rest=${pair#*:}
    fn=${rest%%:*}
    uw=${rest#*:}
    if "$CBMC" tests/security_proof/seccomp_bpf.c -I "$out/$mdir" --function "$fn" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions > "$out/$mdir.log" 2>&1; then
        echo "ERROR: mutant $mdir ($fn) was NOT caught!" >&2
        exit 1
    fi
    grep -q 'VERIFICATION FAILED' "$out/$mdir.log"
    echo "security-proof/mutant-$mdir ($fn): CAUGHT (VERIFICATION FAILED)"
done
for pair in "m7:proof_x64_sfi_decode_safety:17" "m8:proof_x64_sfi_decode_safety:17" "m9:proof_x64_sfi_encoding_invariants:17"; do
    mdir=${pair%%:*}
    rest=${pair#*:}
    fn=${rest%%:*}
    uw=${rest#*:}
    if "$CBMC" tests/security_proof/x64_sfi.c -I "$out/$mdir" --function "$fn" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions > "$out/$mdir.log" 2>&1; then
        echo "ERROR: mutant $mdir ($fn) was NOT caught!" >&2
        exit 1
    fi
    grep -q 'VERIFICATION FAILED' "$out/$mdir.log"
    echo "security-proof/mutant-$mdir ($fn): CAUGHT (VERIFICATION FAILED)"
done
echo "ALL_12_SECURITY_PROOFS_AND_11_MUTANTS_PASSED"
