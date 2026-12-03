# Knix

[简体中文](README.zh-CN.md)

Knix is an independently implemented library OS written in K. It runs Linux
ELF programs on x86-64 and AArch64 Linux hosts. The Windows x64 target runs
Linux ELF programs in restricted user-mode processes with hardware
virtualization disabled.

## Core architecture

[![Knix core architecture](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

The ELF and ABI shims build the load plan and initial stack and translate Linux
syscalls. The K controller coordinates three bounded contexts. Guest execution
owns threads, signals, futexes, and memory mappings. Virtual resources owns file
descriptors, snapshot directories, and shared cursors. Isolation policy owns
launch grants and limits.

Linux uses a ptrace and seccomp worker. The **Windows x64 target** prepares and
verifies the ELF program, its interpreter, and shared libraries before launch.
An AppContainer worker in a Job Object executes the admitted code and hosts the
K Linux ABI dispatcher. Prepared syscall sites hand control to that dispatcher.
A separate host broker supervises the worker, checks grants over local IPC,
and supplies approved read-only snapshots and streams.
[Windows execution design](docs/design.md#windows-user-mode-execution-target)

Optional profiles have independent entry points. OP-TEE runs ELF workloads on
private secure-world pages. The offline SEV-SNP verifier authenticates reports
and applies a K policy for launch measurements and the trusted computing base
(TCB). [Domain model](docs/design.md)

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

The Windows user-mode build provides `knix admit ELF`. A K broker starts a
restricted AppContainer worker and passes a read-only ELF snapshot for K layout
validation. Native guest execution through this worker remains planned. The
Windows partition preview supplies the migration baseline. QEMU TCG exercises
the partition and OP-TEE profiles. SEV-SNP report verification is tested
offline. [Compatibility and verification](docs/compatibility.md)
