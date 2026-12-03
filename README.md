# Knix

[简体中文](README.zh-CN.md)

Knix is an independently implemented library OS written in K. It runs Linux
ELF programs on x86-64 and AArch64.

## Core architecture

[![Knix core architecture](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

The ELF and ABI shims build the load plan and initial stack and translate Linux
syscalls. The K controller coordinates three bounded contexts. Guest execution
owns threads, signals, futexes, and memory mappings. Virtual resources owns file
descriptors and shared file offsets. Isolation policy owns launch grants and
limits.

Platform adapters drive Linux tasks through ptrace and seccomp or an x86-64
partition through Windows Hypervisor Platform (WHP). Trusted environments have
their own entry points. OP-TEE runs ELF workloads on private secure-world pages.
The SEV-SNP verifier authenticates reports and applies a K policy for launch
measurements and the trusted computing base (TCB).
[Domain model](docs/design.md)

## Quick start

```sh
make check K="$(sh scripts/toolchain.sh)"
./build/knix inspect /path/to/program
./build/knix run -- /path/to/program
./build/knix run --ro /input /path/to/data -- /path/to/reader /input
```

Inspection runs on macOS and Linux. Verified guest execution runs on a
matching Linux host with 4 KiB pages and a sibling `knix-bootstrap` binary
from the build. Use a dedicated VM for guest validation. Both Linux profiles
cover a read-only virtual filesystem, static musl and explicit glibc
interpreter handoff, guest signals, and pthread synchronization.

The Windows x64 runner is a cross-built preview. QEMU exercises the partition
image and the OP-TEE execution profile. SEV-SNP report verification is tested
offline. Native WHP execution and end-to-end SEV-SNP hardware verification are
pending. [Compatibility and verification](docs/compatibility.md)
