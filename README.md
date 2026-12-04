# Knix

[简体中文](README.zh-CN.md)

Knix is an independently implemented library OS written in K. It runs Linux
ELF programs on x86-64 and AArch64 Linux hosts. The Windows x64 user-mode build
runs supported x86-64 Linux ELF programs in AppContainer processes using Win32
user-mode APIs. On Windows 11 and Windows Server 2025, a dynamically linked
fixture ran with an explicitly granted glibc interpreter and exercised
thread-local storage.

## Core architecture

[![Knix core architecture](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

The ELF and ABI shims build the load plan and initial stack and translate Linux
syscalls. The K controller coordinates three bounded contexts. Guest execution
owns threads, signals, futexes, and memory mappings. Virtual resources owns file
descriptors, snapshot directories, and shared cursors. Isolation policy owns
launch grants and limits.

The Windows x64 runner, native Linux controller and bootstrap, macOS ELF
inspector, and OP-TEE execution logic are written in K. Linux uses libc to
create worker processes and a K-generated syscall entry for the controller and
bootstrap. The macOS inspector uses K-generated adapters to call libSystem.
The offline SEV-SNP verifier uses the same K file readers on native Linux and
macOS builds. K also implements the POSIX file reader, optional partition test
transport, and OP-TEE boot probe. K generates the native entry stubs and OP-TEE
SDK declarations. The builds compile generated C and check ABI layouts against
the host and firmware SDK headers.

On Linux, the controller checks the host page size and reads ELF images and file
grants through the Linux kernel. K writes and seals the startup snapshot,
starts the isolated worker, and schedules guest threads. K
builds ptrace requests for guest registers and signal state and verifies syscall
stops for approved memory, signal, and thread operations. The separate K
bootstrap validates the sealed snapshot and configures the worker's mappings
and resource limits. At handoff, K releases its runtime, disables the alternate
signal stack and installs its seccomp filter. The controller checks the native
breakpoint before setting guest registers. K prepares
inherited descriptors, reads the host monotonic clock and relays guest output
through the shared Linux syscall binding. The guest runs on the host CPU in
the traced process.

On **Windows x64**, a K broker starts an AppContainer worker in a Job Object and
supplies read-only snapshots of the ELF and the files granted at launch.
The worker runs verified code from read-execute pages on a native thread.
Windows exceptions transfer unprepared code, syscalls, guest memory accesses
and checked branches to K. K validates reached instructions before publishing
them and keeps the original ELF bytes available for guest reads. The dispatcher
can handle a bounded batch of traps while the guest thread is paused. K keeps the
Linux stack and TLS state separate from the Windows thread's stack and segment
registers. The worker tears down the guest thread before sending its reply.
The broker validates and relays guest output over local IPC. The
same virtual file table supplies the interpreter, guest file opens and private
file mappings.
The Windows x64 runner uses Win32 APIs and requires no hypervisor or
hardware virtualization. The worker runs guest instructions on the host CPU.
Executable mappings require a verified ELF code segment from a granted file.
[Windows execution design](docs/design.md#windows-user-mode-execution-target)

Optional profiles have independent entry points. The OP-TEE admission app and
its runtime entry points are built from K. In the execution profile, K loads the
ELF from a bounded secure snapshot, manages the guest context, verifies private
page mappings, checks buffer ranges and dispatches guest syscalls. The SEV-SNP
collector builds Linux report requests in K and uses the same K-generated
syscall entry as the native Linux runner. The K offline verifier uses OpenSSL
to authenticate reports and applies admission policy for launch measurements
and the trusted computing base (TCB).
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
from the build. Both Linux profiles cover a read-only virtual filesystem,
static musl and explicit glibc interpreter handoff, guest signals, and pthread
synchronization.

The standard Linux integration suite runs directly under the host kernel.
Optional system tests use QEMU TCG to boot a test Linux kernel, an x86-64
partition image or OP-TEE firmware. The native runners and `make check` work
without QEMU.
[Test environments](docs/compatibility.md#run-verification)

Build the Windows user-mode executable with
`make windows-x64 K="$(sh scripts/toolchain.sh)"`. On Windows,
`knix.exe admit ELF` validates a static layout and `knix.exe run -- ELF [ARG ...]`
runs admitted code. Use `--ro GUEST_PATH HOST_FILE` before `--` to supply a file
snapshot, including the image named by `PT_INTERP`. The loader, ABI dispatcher,
broker, and Win32 bindings are written in K. The build compiles C emitted by the
K toolchain.
[Compatibility and verification](docs/compatibility.md#windows-user-mode-target)
