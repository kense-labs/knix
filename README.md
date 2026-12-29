# Knix

[简体中文](README.zh-CN.md)

Knix is an independently implemented library OS written in K. It runs Linux
ELF programs without hardware virtualization on **Linux (x86-64 / AArch64)**,
**macOS Apple Silicon (AArch64, Seatbelt + AArch64 SFI)**, and **Windows x64**
(AppContainer + Win32 user-mode APIs). On Windows 11 and Windows Server 2025,
a dynamically linked fixture ran with an explicitly granted glibc interpreter
and exercised thread-local storage. Knix builds, runs, and tests directly on
the host.

The experimental Intel Mac backend now supports writable directory grants, guest processes, cooperative threads and loopback services. Its latest x86-64 regression run used Rosetta on Apple Silicon. Native Intel Mac validation is still pending. See the [test matrix and reproduction instructions](docs/native-x64-validation.zh-CN.md) (Chinese).

## Test candidates

On Linux, use `--rw-exclusive HOST_DIRECTORY` for single-writer data. Ordinary `--rw` mounts do not coordinate SQLite locks across controllers. See the [workspace limitations](docs/candidate.md).

The [candidate guide](docs/candidate.md) covers installation, checksums,
examples and rollback. See the [qualification record](docs/qualification.md)
for release gates. CI tests Linux x86-64 and ARM64 execution, macOS ARM64 guest execution and
inspection (`tests/darwin_*.py`), Windows x64 AppContainer execution, CBMC
formal & security proofs (`tests/formal/check.sh`, `tests/entry_proof/check.sh`,
`tests/security_proof/check.sh`), TLA+/TLC (`tests/formal/verify_tla.sh`), and
ASan/UBSan (`tests/verify_sanitizers.sh`). Default execution is `--net offline`
with explicit opt-in `--net loopback`, `--net pod:<route>`, or `--net online`
with `--block-private`. Windows 11 bare-metal 32-way concurrency exit remains
HOLD pending host-module mitigation. Use trusted evaluation workloads pending
independent isolation review.
See the [enterprise GA plan](docs/enterprise-ga.zh-CN.md) and [formal verification scope](docs/formal-verification.zh-CN.md) (Chinese).

Development packages include JSON diagnostics through `knix version --json`,
`knix doctor --json` and `knix inspect --json ELF`. The optional
[operator tool](docs/operator-policy.zh-CN.md) validates policies, compares
changes and records redacted run reports.

## Core architecture

[![Knix core architecture](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

The ELF and ABI shims build the load plan and initial stack and translate Linux
syscalls. The K controller coordinates three bounded contexts. Guest execution
owns threads, signals, futexes, and memory mappings. Virtual resources owns file
descriptors, directory lookup, device nodes, and shared cursors. Isolation policy owns
launch grants and limits.

The Windows x64 runner, native Linux controller and bootstrap, macOS ELF
inspector, and OP-TEE execution logic are written in K. Linux uses libc to
create worker processes and a K-generated syscall entry for the controller and
bootstrap. The macOS inspector uses K-generated adapters to call libSystem.
The offline SEV-SNP verifier uses the same K file readers on native Linux and
macOS builds. K implements the POSIX file reader and generates the native entry
stubs and OP-TEE SDK declarations. The builds compile generated C and check
ABI layouts against the host and firmware SDK headers.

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
them and keeps the original ELF bytes available for guest reads. K schedules
up to eight guest processes and up to 32 threads per guest process on the
native thread. `fork` creates a separate address space and inherits references
to open files, pipes, and terminal endpoints. With `vfork`, the child shares
the parent's address space until it exits or replaces its image. `wait4` reports child
exits, stops and continuations. Guests can open process and thread descriptors
with `pidfd_open` or request them at creation with `CLONE_PIDFD`. These
descriptors support exit notification and signaling. `pidfd_getfd` can share an
open file description with another permitted process in the same launch.
`waitid` can observe a child's status without reaping it. Anonymous shared
mappings survive `fork`.
Futex waits and wakes can use different virtual addresses for the same
word in shared memory. `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE` move waiters
while retaining their deadlines. `FUTEX_WAKE_OP` updates a futex word atomically
and compares its previous value to decide which waiters to wake. `futex_waitv`
waits on up to 128 32-bit futex words with a single absolute deadline and returns
the index of a woken word. The standalone `futex_wait`, `futex_wake` and
`futex_requeue` calls share queues with the original futex operations. The
scheduler propagates priority through contended PI locks, including across
guest processes that share a futex. `FUTEX_WAIT_REQUEUE_PI` and
`FUTEX_CMP_REQUEUE_PI` move condition waiters to a PI mutex while retaining
their deadlines. Other guest processes and threads can
run while pipe or terminal I/O waits.
Windows and Linux guests can opt in to `SCHED_FIFO` and `SCHED_RR` with
`--rlimit-rtprio N` and query the time slice with `sched_rr_get_interval`.
`--rlimit-nice N` grants an upper bound for raising ordinary thread priority.
Guest programs activate these grants by setting the corresponding soft
limits. Windows guests launched with `--uid 0` can also select priorities
directly.
`--sched-deadline` allows guest threads to reserve runtime with `SCHED_DEADLINE`.
The K scheduler admits reservations against the virtual CPU and runs eligible
threads in earliest-deadline order. It pauses a thread that exhausts its budget
until that reservation's next period. Threads that set `SCHED_FLAG_RECLAIM`
can use idle deadline bandwidth. A deadline thread waiting on a PI futex lends
its priority to the lock owner, including through nested waits. Contending
deadline waiters acquire the lock in absolute deadline order.
Windows and Linux guests expose one virtual CPU through CPU affinity and
`getcpu`. Guest threads can use `SCHED_OTHER`, `SCHED_BATCH`, or `SCHED_IDLE`.
`getpriority` and `setpriority` expose nice values. `sched_getattr` and
`sched_setattr` also expose the requested time slice for `SCHED_OTHER` and
`SCHED_BATCH`. The guest scheduler uses these settings to allocate time on the
virtual CPU.
Guest programs can open a pseudoterminal through `/dev/ptmx` and its peer
under `/dev/pts`, attach a controlling terminal, and select its foreground
process group. Terminal input, output, and window size changes can wake
blocked calls or deliver signals to that group. Guest programs can use
`poll`, `select`, and `epoll` to wait on several descriptors. Ubuntu Bash
has run its default Readline editor through a guest pseudoterminal.
With `--tty`, the broker connects the host terminal to the guest PTY for
live input, output, and window resizing.
Signals can target guest processes, process groups and threads. A guest can
use `execve` to replace its image with a granted ELF. The worker tears down
the guest session before sending its reply.
The broker validates and relays guest output over local IPC. The
snapshot table supplies the interpreter and read-only guest files. Use
`--rw HOST_DIRECTORY` to mount a writable workspace at `/work`. The broker
holds the host handles and applies file and directory changes within that
grant. Each process has a working directory. Relative paths work across
snapshot directories, `/dev`, and `/work`. Children inherit the working directory,
and `execve` preserves it. The guest provides `/dev/null`, `/dev/zero`, `/dev/full`,
`/dev/random`, and `/dev/urandom`.
NTFS workspaces support persistent Linux symbolic links and hard links. The
guest resolves symbolic links inside its own namespace. Hard links share the
same file contents and metadata across names.
Linux programs can query file metadata with `statx` and check permissions with
`faccessat2`. `statfs` and `fstatfs` report capacity for `/work` and identify
the guest's read-only snapshot filesystem. Ubuntu `df` uses `/proc/self/mountinfo`
to report workspace capacity and usage. On NTFS, `chmod` and `chown` persist guest permissions and
ownership with each workspace file and directory. New entries use the process
umask and inherit their parent directory's group when setgid is enabled.
The broker applies guest permissions alongside Windows access controls.
Guest programs can update workspace access and modification times with
`utimensat`. On NTFS, explicit guest access times persist across launches and
advance with guest data access under Linux's relatime rules. Ubuntu
`touch -r` can copy both timestamps inside the guest.
NTFS workspaces persist Linux `user.*` extended attributes. Guest root also
has access to `trusted.*` attributes. Attribute updates are shared across hard
links and persist across launches.
Ubuntu Bash can use `ulimit` to query or lower the guest process's open-file,
stack, and file-size limits. Children inherit their process's limits. The
open-file limit controls descriptor allocation, the stack limit bounds the
next executable's initial stack, and the file-size limit governs writes and
truncation in the writable workspace. The core-dump limit is fixed at zero.
Ubuntu Bash `times` and `time` use guest CPU accounting. A process can query
its CPU time, the calling thread's CPU time, and the CPU time of children it has
waited for.
GNU `sleep` uses guest thread timers, so other guest tasks can run while
the calling thread waits. GNU `timeout` uses guest process timers and
signals to enforce deadlines, including fractional durations. Guest programs
can consume selected pending signals with `sigwaitinfo` and `sigtimedwait`.
`sigqueue` sends a value with a signal to another guest process.
With `signalfd` or `signalfd4`, guests can receive pending signals and their
payloads through blocking or nonblocking reads and monitor signal descriptors
with `poll`, `select`, and `epoll`.
Guests can use `eventfd` or `eventfd2` to notify other threads and processes
through a shared counter, which can also be monitored through the same wait calls.
Timer descriptors let guests wait for one-shot or periodic deadlines and read
the accumulated expiration count.
Guest threads can register an alternate stack for signal handlers with `sigaltstack`.
Guest handlers can inspect and resume from supported x86-64 instruction and memory faults.
Workspace files support private and shared data mappings. Shared
mappings use the same cached pages across aliases and forked guests. Writes
reach the host through `msync` or the broker's writeback. Executable mappings
require a verified ELF code segment
from a granted snapshot.
[Windows execution design](docs/design.md#windows-user-mode-execution-target)

Optional TrustZone integration builds the OP-TEE admission app and runtime
entry points from K. In the execution profile, K loads the
ELF from a bounded secure snapshot, manages the guest context, verifies private
page mappings, checks buffer ranges and dispatches guest syscalls on compatible
board firmware. Separately, the K offline verifier uses OpenSSL to authenticate
provided SEV-SNP reports and applies admission policy for launch measurements
and the trusted computing base (TCB).
[Domain model](docs/design.md)

## Quick start

Prepare the locked dependencies once with network access. Subsequent builds use the offline cache.

```sh
K="$(sh scripts/toolchain.sh)"
make deps K="$K"
make check K="$K"
./build/knix inspect /path/to/program
./build/knix run -- /path/to/program
./build/knix run --ro /input /path/to/data -- /path/to/reader /input
```

Inspection runs on macOS and Linux. Verified guest execution runs on a
matching Linux host with 4 KiB pages and a sibling `knix-bootstrap` binary
from the build. Both Linux profiles cover a read-only virtual filesystem,
static musl and explicit glibc interpreter handoff, guest signals, and pthread
synchronization. Set the virtual launch identity with `--uid UID` and `--gid GID`
before `--`. Guest threads can change their credentials at runtime.

Run the integration suite directly on a matching Linux host. Run the Windows
admission suite as an ordinary Windows process on x64.
[Test environments](docs/compatibility.md#run-verification)

Build the Windows user-mode executable with
`make windows-x64 K="$(sh scripts/toolchain.sh)"`. On Windows,
`knix.exe admit ELF` validates a static layout and `knix.exe run -- ELF [ARG ...]`
runs admitted code. Use `--ro GUEST_PATH HOST_FILE` before `--` to supply a file
snapshot, including the image named by `PT_INTERP`. Add
`--rw HOST_DIRECTORY` before `--` to let guest programs persist files under
`/work`. Set the launch's guest identity with `--uid UID` and `--gid GID`
before `--`. Each defaults to 1000. UID 0 has guest ownership privileges within
the granted workspace. The loader, ABI dispatcher, broker, and Windows
bindings are written in K. The build compiles C emitted by the K toolchain.
[Compatibility and verification](docs/compatibility.md#windows-user-mode-target)
