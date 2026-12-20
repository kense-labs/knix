#include <stdint.h>
#include <stdbool.h>
#include "seccomp_generated.h"

uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
bool nondet_bool(void);

#define ARCH_X86_64  0xc000003eu
#define ARCH_AARCH64 0xc00000b7u
#define ARCH_I386    0x40000003u

#define SECCOMP_ALLOW 0x7fff0000u
#define SECCOMP_KILL  0x80000000u

#define CLONE_THREAD_FLAGS 0x00050f00u
#define CLONE_SETTLS_BIT   0x00080000u
#define CLONE_PARENT_BIT   0x00008000u

/* Deterministic Linux cBPF VM matching kernel/seccomp.c semantics. */
static uint32_t run_cbpf(const knix_seccomp_FilterBuf *prog,
                         uint32_t arch, uint32_t nr,
                         uint64_t a0, uint64_t a1, uint64_t a2) {
    uint32_t data[16];
    for (int i = 0; i < 16; i++) data[i] = 0;
    data[0] = nr;                            /* offset 0:  nr */
    data[1] = arch;                          /* offset 4:  arch */
    data[4] = (uint32_t)(a0 & 0xffffffffu);  /* offset 16: args[0] lo */
    data[5] = (uint32_t)(a0 >> 32);          /* offset 20: args[0] hi */
    data[6] = (uint32_t)(a1 & 0xffffffffu);  /* offset 24: args[1] lo */
    data[7] = (uint32_t)(a1 >> 32);          /* offset 28: args[1] hi */
    data[8] = (uint32_t)(a2 & 0xffffffffu);  /* offset 32: args[2] lo */
    data[9] = (uint32_t)(a2 >> 32);          /* offset 36: args[2] hi */

    uint32_t A = 0, X = 0;
    uint32_t mem[16] = {0};
    uint32_t len = (uint32_t)prog->len;
    __CPROVER_assert(len > 0 && len <= 512, "seccomp filter non-empty and within capacity");

    /* Linux cBPF is a strict forward-only DAG (pc strictly increases each step).
     * Single linear sweep over i = 0..len-1 avoids symbolic 512-way array muxing
     * while preserving exact cBPF semantics and asserting every jump lands in-bounds. */
    uint32_t pc = 0;
    for (uint32_t i = 0; i < 80; i++) {
        if (i >= len) break;
        if (i != pc) continue;
        knix_seccomp_Instruction ins = prog->e[i];
        uint16_t code = ins.code_g;
        uint32_t k = ins.operand_g;
        if (code == 0x20u) { /* BPF_LD | BPF_W | BPF_ABS */
            __CPROVER_assert((k & 3u) == 0u && (k >> 2) < 16u, "aligned seccomp_data load");
            A = data[k >> 2];
            pc = i + 1u;
        } else if (code == 0x02u) { /* BPF_ST */
            __CPROVER_assert(k < 16u, "BPF scratch store in bounds");
            mem[k] = A;
            pc = i + 1u;
        } else if (code == 0x60u) { /* BPF_LD | BPF_MEM */
            __CPROVER_assert(k < 16u, "BPF scratch load A in bounds");
            A = mem[k];
            pc = i + 1u;
        } else if (code == 0x61u) { /* BPF_LDX | BPF_MEM */
            __CPROVER_assert(k < 16u, "BPF scratch load X in bounds");
            X = mem[k];
            pc = i + 1u;
        } else if (code == 0x07u) { /* BPF_MISC | BPF_TAX */
            X = A;
            pc = i + 1u;
        } else if (code == 0x0cu) { /* BPF_ALU | BPF_ADD | BPF_X */
            A = (uint32_t)(A + X);
            pc = i + 1u;
        } else if (code == 0x14u) { /* BPF_ALU | BPF_SUB | BPF_K */
            A = (uint32_t)(A - k);
            pc = i + 1u;
        } else if (code == 0x05u) { /* BPF_JMP | BPF_JA */
            __CPROVER_assert(k < len && i + 1u + k < len, "cBPF JA target strictly in bounds");
            pc = i + 1u + k;
        } else if (code == 0x15u) { /* BPF_JMP | BPF_JEQ | BPF_K */
            uint32_t off = (A == k) ? (uint32_t)ins.yes_g : (uint32_t)ins.no_g;
            __CPROVER_assert(i + 1u + off < len, "cBPF JEQ target strictly in bounds");
            pc = i + 1u + off;
        } else if (code == 0x25u) { /* BPF_JMP | BPF_JGT | BPF_K */
            uint32_t off = (A > k) ? (uint32_t)ins.yes_g : (uint32_t)ins.no_g;
            __CPROVER_assert(i + 1u + off < len, "cBPF JGT target strictly in bounds");
            pc = i + 1u + off;
        } else if (code == 0x35u) { /* BPF_JMP | BPF_JGE | BPF_K */
            uint32_t off = (A >= k) ? (uint32_t)ins.yes_g : (uint32_t)ins.no_g;
            __CPROVER_assert(i + 1u + off < len, "cBPF JGE target strictly in bounds");
            pc = i + 1u + off;
        } else if (code == 0x06u) { /* BPF_RET | BPF_K */
            __CPROVER_assert(k == SECCOMP_ALLOW || k == SECCOMP_KILL, "cBPF returns ALLOW or KILL");
            return k;
        } else {
            __CPROVER_assert(0, "unexpected cBPF opcode");
            return SECCOMP_KILL;
        }
    }
    __CPROVER_assert(0, "cBPF must terminate with RET within filter length");
    return SECCOMP_KILL;
}

/* Exhaustive formal proof of knix's production Linux seccomp-bpf compiler for x86_64 and AArch64. */
static void check_seccomp_arch(bool is_arm64) {
    uint32_t target_arch = is_arm64 ? ARCH_AARCH64 : ARCH_X86_64;
    knix_seccomp_LinuxAbi abi = knix_seccomp_linux_abi(target_arch);
    __CPROVER_assert(abi.architecture_g == target_arch, "ABI architecture matches target");

    /* Production arena: 0x0000_0001_0000_0000, size 256 MiB (0x1000_0000). */
    uint64_t arena = 0x100000000ull;
    uint32_t arena_size = 0x10000000u;

    /* One writable image window eligible only for mprotect(..., PROT_READ). */
    knix_seccomp_Window win;
    win.high_g = 0u;
    win.start_g = 0x00400000u;
    win.length_g = 0x00020000u; /* 128 KiB */

    knix_seccomp_FilterBuf filter;
    filter.len = 0;
    knix_seccomp_build(&abi, arena, arena_size, &win, 1, &filter);

    uint32_t arch = nondet_u32();
    uint32_t nr = nondet_u32();
    uint64_t a0 = nondet_u64();
    uint64_t a1 = nondet_u64();
    uint64_t a2 = nondet_u64();

    uint32_t verdict = run_cbpf(&filter, arch, nr, a0, a1, a2);

    /* 1. Any foreign architecture (including 32-bit x86 int 0x80) MUST be killed. */
    if (arch != target_arch) {
        __CPROVER_assert(verdict == SECCOMP_KILL, "foreign architecture must be killed");
    } else {
        /* 2. Reference specification for exact allowed syscalls & arguments. */
        bool spec_allow = false;
        if (is_arm64 && nr == 0xffffffffu) {
            spec_allow = true; /* AArch64 ptrace skipped-syscall marker */
        } else if (nr == abi.clone_g) {
            spec_allow = (a0 == (uint64_t)CLONE_THREAD_FLAGS) ||
                         (a0 == (uint64_t)(CLONE_THREAD_FLAGS | CLONE_SETTLS_BIT)) ||
                         (a0 == (uint64_t)CLONE_PARENT_BIT);
        } else if (nr == abi.sigaction_g || nr == abi.sigpending_g ||
                   nr == abi.sigaltstack_g || nr == abi.sigreturn_g ||
                   nr == abi.exit_call_g) {
            spec_allow = true;
        } else if (nr == abi.mmap_g || nr == abi.mprotect_g || nr == abi.munmap_g) {
            bool in_arena = (a0 >= arena) &&
                            ((a0 - arena) < (uint64_t)arena_size) &&
                            (a1 <= (uint64_t)arena_size) &&
                            ((a0 - arena) + a1 <= (uint64_t)arena_size);
            uint64_t win_base = ((uint64_t)win.high_g << 32) | (uint64_t)win.start_g;
            bool in_img_ro = (nr == abi.mprotect_g) &&
                             (a2 == 1ull) && /* PROT_READ only */
                             (a0 >= win_base) &&
                             ((a0 - win_base) < (uint64_t)win.length_g) &&
                             (a1 <= (uint64_t)arena_size) &&
                             ((a0 - win_base) + a1 <= (uint64_t)win.length_g);
            spec_allow = in_arena || in_img_ro;
        }

        __CPROVER_assert(verdict == (spec_allow ? SECCOMP_ALLOW : SECCOMP_KILL),
                         "seccomp-bpf verdict matches exact security specification");
    }

#ifdef WITNESSES
    __CPROVER_cover(arch == ARCH_I386 && verdict == SECCOMP_KILL);
    __CPROVER_cover(arch == target_arch && nr == abi.clone_g && verdict == SECCOMP_ALLOW);
    __CPROVER_cover(arch == target_arch && nr == abi.clone_g && verdict == SECCOMP_KILL);
    __CPROVER_cover(arch == target_arch && nr == abi.mmap_g && verdict == SECCOMP_ALLOW);
    __CPROVER_cover(arch == target_arch && nr == abi.mprotect_g && a0 == 0x00400000ull && a2 == 1ull && verdict == SECCOMP_ALLOW);
    __CPROVER_cover(arch == target_arch && nr == abi.mprotect_g && a0 == 0x00400000ull && a2 == 7ull && verdict == SECCOMP_KILL);
#endif
}

void proof_seccomp_bpf_x86_64(void) { check_seccomp_arch(false); }
void proof_seccomp_bpf_arm64(void)  { check_seccomp_arch(true);  }
