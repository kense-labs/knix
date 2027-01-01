# Third-Party Notices & Dependency Inventory (KNix)

This document inventories all locked runtime, build, and verification dependencies referenced by KNix (`src/k.kcl`, `src/k.lock`, `Makefile`, and `.github/workflows/ci.yml`) for Enterprise GA O38 supply-chain review.

## 1. Locked K Language Packages (`src/k.kcl` / `src/k.lock`)

| Package | Repository | Scope | License Status |
| :--- | :--- | :--- | :--- |
| `kcli` | `https://github.com/kense-labs/kcli` | CLI flag/subcommand parsing | First-party (`kense-labs`); subject to final repository license alignment |

## 2. Host System Libraries & Toolchains (Build / Runtime)

- **Linux**: Host C runtime (`libc`, `libm`, `libpthread`), Linux kernel UAPI (`ptrace`, `seccomp`, `memfd_create`).
- **macOS**: Apple XNU / libSystem, Seatbelt (`sandbox_init`).
- **Windows**: Win32 system DLLs (`kernel32.dll`, `ntdll.dll`, `advapi32.dll`, `userenv.dll`, `ws2_32.dll`, `bcrypt.dll`).
- **Offline Build & Verification Toolchains (Not Redistributed in Release Binaries)**: `klang` (`>=0.8.3`), `cc`/`gcc`/`clang`, `zig` (cross-compilation), `cbmc` 6.11.0, `tla2tools` 1.8.0, `z3`.

## 3. Distribution & Licensing Gate (O38 / O40)

- General redistribution rights require an approved root `LICENSE` file and production Ed25519 signing key ceremony prior to public GA distribution (see `docs/candidate.md` and `docs/enterprise-ga.zh-CN.md`).
