# Linux compatibility

Knix verifies each claim with an original fixture. The Linux runner suite
compares exit codes and output against native Linux where the capability
contract permits the same operation. It separately verifies denied host
filesystem and network operations.

## x86-64

| Surface | Profile covered by fixtures |
| --- | --- |
| ELF | Little-endian x86-64 fixed and position-independent images, bounded load segments, BSS, non-executable stack, `#!` shebangs (up to 4 hops) and argument limits |
| Process | Up to 64 guest processes (`--max-procs`, default 8) via `fork`/`vfork`/`clone`/`clone3` + controller-driven `execve`/`execveat` (`AT_EMPTY_PATH`, relative `dirfd`), up to 32 threads per process, virtual PID/TID/PGID/SID, `wait4`/`waitid` (`WUNTRACED`/`WCONTINUED`/`P_PIDFD`), `pidfd_open`/`pidfd_getfd`/`pidfd_send_signal`, `CLONE_PIDFD`, kernel TLS, CPU time slicing, `uname`/`sysinfo`, `rlimit`/`prlimit64` (`CPU`/`FSIZE`/`DATA`/`STACK`/`CORE`/`NPROC`/`NOFILE`/`MEMLOCK`/`AS`/`NICE`/`RTPRIO`), CLI `--cwd`/`--env`/`--timeout`/`--output-limit`, and group cleanup |
| Signals & Job Control | Guest-local delivery, action queries, masks, pending signals, alternate stacks, `signalfd`/`signalfd4`, `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT` job control, POSIX timers (`timer_*`/`setitimer`), `pause`, `rt_sigtimedwait`/`rt_sigsuspend`/`rt_sigqueueinfo`/`rt_tgsigqueueinfo`, and handler return restoration |
| Futex | Guest wait and wake with private and cross-process `MAP_SHARED` keys, bitsets, `FUTEX_REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`, `futex_waitv`, scalar futex2, PI mutexes (`FUTEX_LOCK_PI`/`PI2`/`UNLOCK_PI`/`REQUEUE_PI`), and timeout handling. Signals interrupt waits and `SA_RESTART` restarts untimed waits. Static musl and dynamic glibc fixtures exercise mutexes, condition variables, `pthread_join`, and robust owner recovery |
| File I/O & Devices | Read-only file snapshots (`--ro`), on-demand `--ro-dir` mounts, writable `noexec` `--rw /work` workspace (`O_NOFOLLOW` confined), `--stdin`, `/dev/{null,zero,full,random,urandom,ptmx,pts/*,tty}`, `/proc/self/{exe,fd}`, `creat`, `openat2` (`RESOLVE_BENEATH`/`RESOLVE_IN_ROOT`/`RESOLVE_NO_SYMLINKS`/`RESOLVE_NO_MAGICLINKS`), `preadv`/`pwritev`/`preadv2`/`pwritev2` (`RWF_APPEND`), `fallocate` (`FALLOC_FL_KEEP_SIZE`), `fadvise64`, `sync`/`syncfs`, `splice`, `sendfile`, `copy_file_range`, cross-description blocking/non-blocking `flock` and POSIX/OFD byte-range record locks (`F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_OFD_*` with `EDEADLK` cycle detection), `*chown*`, `*chmod*`, `utimensat`, `statx`, all 16 `*xattr*` syscalls (`user.*`/`trusted.*`, `O_PATH` aware), `memfd_create` + seals (1/8 of the Linux guest memory budget per fd, clamped to 1–128 MiB, 32 MiB by default, `noexec`), `close_range` |
| IPC & Readiness | Pipes (`pipe`/`pipe2`), `poll`/`ppoll`/`select`/`pselect6`/`epoll_*` (`EPOLLET`/`EPOLLONESHOT`/nesting), `eventfd*`, `timerfd_*` (incl. `TFD_IOC_SET_TICKS`), in-memory `AF_UNIX` sockets (`STREAM`/`DGRAM`/`SEQPACKET`, abstract + `/work` pathname, `SCM_RIGHTS`, `SO_PEERCRED`/`SO_PASSCRED`, `SO_RCVTIMEO`/`SO_SNDTIMEO`, `FIONREAD`), guest PTYs + `--tty` host console bridge; non-`AF_UNIX` domains denied with `-EAFNOSUPPORT` |
| Interpreter & Real Workloads | Granted `PT_INTERP` via `--ro` or `--ro-dir`; CI verifies unmodified host `/bin/sh`, `coreutils`, `sqlite3`, `python3` (`sqlite3`/`asyncio`/`subprocess`/`termios`), `git` (`fsck --full --strict`), and `gcc` (`cc -> cc1 -> as`) |
| Runtime pages & Fast Path | `brk`, anonymous and file-backed `MAP_PRIVATE` & `MAP_SHARED` `mmap`, `mremap` (shrink/grow-in-place/`MREMAP_MAYMOVE`/`MREMAP_FIXED`/`MREMAP_DONTUNMAP`), `madvise` (`MADV_DONTNEED` zeroing private pages), `msync`, `mprotect`, `munmap` within dynamic `--mem-limit` (default 64 MiB, up to 256 MiB) and `--max-fds` (default 64, up to 256); strict W^X and `noexec` on `/work` & `memfd`; single-process in-worker fast-path trampoline (`linux_fast.k`) for read-only metadata/IDs/cached reads |
| Limits | Worker address-space and CPU limits, combined output quota, deadline for writes to blocked pipes, `SECCOMP_RET_KILL_PROCESS`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_NOFILE=0`, and `PTRACE_O_EXITKILL` |

Guest execution requires 4 KiB-page Linux x86-64 with `PTRACE_SYSEMU`, `close_range`,
seccomp and procfs. Use a dedicated Linux host for guest validation. The worker
begins with an independent address space, an empty environment and only the
sealed backing files for explicit read grants. Kernel calls from the worker are
restricted to controller-approved changes within the page arena, image page
protection reductions, signal operations and confined thread creation and
exit. File and stream operations use a K controller with explicit grants.

The virtual root and every parent of a granted file are read-only directories.
`openat` and `newfstatat` accept guest directory descriptors, and relative paths
use the virtual root when passed `AT_FDCWD`. Parent components resolve within
the snapshot tree. `getdents64` returns the virtual children with stable inode
numbers and shares the directory cursor across `dup`. `statfs` and `fstatfs`
report the size of the read-only snapshot in guest pages. The musl and glibc
fixtures exercise `opendir`, `readdir`, rewinding, and descriptor-relative
lookup. The native cursor check compares records with an independent view of
the same directory to account for filesystem iteration order. The guest check
also verifies that `.` and `..` lead the snapshot. Conflicting grants such as
`/data` and `/data/input` fail at launch.

The K controller reads the versioned `clone3` argument block from guest memory,
validates the stack range, and supports both in-process threads (`CLONE_THREAD`) and
multi-process creation (`fork`/`vfork`/`clone`/`clone3` with `CLONE_PIDFD`). Process
creation enforces `--max-procs`, preserves strict seccomp/no-new-privs/zero-fd confinement
in child workers, and re-enforces `/work` `noexec` on controller-driven `execve`.

On Linux, `--uid` and `--gid` set the virtual launch identity and default to
1000. Each thread has real, effective, saved and filesystem IDs. It can use
`setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`,
`setfsuid` and `setfsgid` to change those IDs according to its current guest
credentials. Guest effective UID 0 can install up to 65,536 supplementary
groups with `setgroups`. New threads inherit their creator's credentials and
group list. The Linux controller applies these operations to its guest state.
The synthetic `/proc/self/status` reports the scheduled guest's PID, parent
and four UID and GID fields. `/proc/1/status` uses the initial guest's
credentials. The memory, process state, capability and filtering fields are
simulated values and do not measure the host.
[Linux credentials implementation](https://github.com/torvalds/linux/blob/v6.14/kernel/sys.c)

`set_robust_list` registers the calling thread's list and `get_robust_list`
queries a thread in the same guest. On thread exit, the controller marks
non-priority-inheritance locks whose virtual owner has died and wakes a waiter.
The fixtures cover mutex recovery and exits during a pending lock or unlock.
The scheduler runs one guest thread at a time. `futex_waitv` and the standalone
`futex_wait`, `futex_wake` and `futex_requeue` calls support private 32-bit
words. The new waits accept absolute monotonic or realtime deadlines and
restart when a signal handler requests `SA_RESTART`. A caught signal
interrupts a timed wait through the original `futex(2)` with `EINTR`.
Private priority-inheritance mutexes support `FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`,
`FUTEX_TRYLOCK_PI` and `FUTEX_UNLOCK_PI` with transfer on owner thread exit.
`FUTEX_WAIT_REQUEUE_PI` and `FUTEX_CMP_REQUEUE_PI` move private condition
waiters to a PI mutex with their original absolute deadlines. Job control
(`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT`, `wait4(WUNTRACED|WCONTINUED)`,
`waitid(P_PIDFD|WSTOPPED|WCONTINUED)` and guest PTY foreground process groups) is
verified on both x86-64 and AArch64.
Linux guests start under `SCHED_OTHER` and can select `SCHED_BATCH` or
`SCHED_IDLE`. The CPU placement and fair scheduling calls below apply to
the Linux backends.
Platform-level compatibility and independent isolation review are separate
release gates.

## AArch64

The 4 KiB-page AArch64 backend provides full feature parity with the Linux x86-64 runner:
`PTRACE_SYSEMU` trapping, Wave O5 fast-path trampoline, `--ro-dir`, `--rw /work`,
`--stdin`, `--tty` + guest PTYs, multi-process `fork`/`vfork`/`clone3`/`execve`,
`MAP_SHARED`/`msync`, cross-process shared & PI futexes, all 16 `*xattr*` syscalls,
`AF_UNIX` sockets (`SCM_RIGHTS`/`SO_PEERCRED`/`SO_RCVTIMEO`/`SO_SNDTIMEO`),
`memfd_create` + seals, cross-description `flock`, `pidfd_*`, `signalfd4`, `timerfd_*`,
job control, POSIX timers, and all dynamic quotas (`--mem-limit`/`--max-fds`/`--max-procs`).
CI verifies the full integration suite on `ubuntu-24.04-arm`, including unmodified host
`/bin/sh`, `coreutils`, `sqlite3`, `python3` (`asyncio`/`subprocess`/`termios`), `git`, and `gcc`.

The worker suppresses guest syscalls at the Linux entry stop and awaits the
matching exit stop. K validates page changes before the worker applies them.
The worker's seccomp filter confines those calls to the same address windows
as on x86-64. The AArch64 suite covers masked signals, alternate stacks and
handler return, pthread TLS, condition variables, CPU-only scheduling,
robust mutex recovery, and interrupted and restarted untimed futex waits.
The common thread creation profile, scheduler limits and unsupported futex
modes also apply.

### Darwin arm64 guest sleep scheduling

On the single Darwin signal gate, a guest nanosleep records a deadline on
the calling thread. Other runnable threads can run at syscall boundaries.
Relative sleeps use monotonic time. Absolute monotonic and realtime sleeps
compare against their corresponding clocks. A deadline beyond the signed
64-bit nanosecond range saturates. Thread reuse clears the previous deadline.

Run `make check-darwin-sleep` with Java 21, TLA2TOOLS_JAR and Z3. The model
abstracts one ready peer at the scheduling boundary and assumes fair steps.
The source-bound arithmetic check covers nonnegative timestamps and valid
timespec fractions. The tests do not establish general preemption, signal
interruption semantics or real-time latency guarantees. Run
`python3 tests/darwin_e2e.py build/knix` on Apple silicon for the guest test.

### Darwin arm64 guest metadata and file events

The Darwin worker derives the affinity mask, `/proc/cpuinfo` and read-only
CPU lists from the host logical CPU count. Separate processes can run in
parallel. Threads within one process still switch at syscall boundaries.
`sysinfo` and `/proc/meminfo` report physical memory and current free pages.
MemAvailable estimates reclaimable capacity using file-backed pages.
Without an explicit limit, brk reserves virtual address space based on
physical memory and returns complete pages when the heap shrinks.
`T-MAC-CPU` checks those views and explicit heap limits. `T-MAC-NOTIFY` exercises inotify through
guest filesystem calls, including epoll readiness, descriptor duplication,
short reads, rename cookies, writes across rename, one-shot watches and
burst delivery. There are 256 watches per worker. Queue saturation reports
`IN_Q_OVERFLOW`. Events are path-based within the worker. Changes from host
tools or independent workers and hard-link alias tracking are outside this
coverage.

## Run verification

With an empty K cache, run `make deps K="$(sh scripts/toolchain.sh)"` once
with network access. It installs the locked graph and verifies offline
resolution. The build remains offline. Run `make check-fixtures K="$(sh scripts/toolchain.sh)"`
to typecheck every fixture, including the inputs used by other hosts.
Builds vendor the locked dependencies offline in the project directory so
embedded diagnostic paths are independent of the location of the K cache.

The GA, delivery-state and output-proof archive tests require Git history
including the evidence import at `d6ae87eadc84b67cfa1d8728080d97c3f311626a`.
Use a full checkout for these tests. Replay reads historical inputs as data.
Candidate checks still compare the submitted evidence with the candidate source.

Run `make check K="$(sh scripts/toolchain.sh)"` on macOS or Linux for the
portable K and architecture contracts. On supported Linux hosts it also
runs the local guest suite, including the static musl fixtures when
`musl-gcc` is installed. Use an x86-64 Linux host for x86-64 and an AArch64
Linux host with 4 KiB pages for AArch64. The Linux suite discovers the host
glibc interpreter and C library for dynamic fixtures.
For cross-architecture release proofs on Linux AArch64, install
`binutils-x86-64-linux-gnu` and export `KNIX_X64_CLOCK=1` for the build and
rebuild. The x86-64 guest clock is then assembled from the same sources
as on Linux x64, so both controllers have identical generated C. An
ordinary AArch64 build does not need the cross assembler.

The pinned native AArch64 K bundle requires glibc 2.38 and a C++ runtime that
provides `GLIBCXX_3.4.31`.

### O23 Linux regression suite

On either supported Linux architecture, run as a non-root user with
`musl-gcc`, `python3`, `readelf`, and GNU `timeout` installed:

```sh
make check K="$(sh scripts/toolchain.sh)"
sh tests/linux_o23.sh
```

The Linux CI matrix runs the O19/O20 fixtures directly and under Knix. It
repeats the O19 file-lock cases ten times per execution mode without retrying
failures. The O20 cases compare memory, file contents and offsets, process exit
status, and syscall errors. AArch64 uses `clone(SIGCHLD)`, `openat`, and
`rt_sigsuspend` for the fork, create, and signal-wait scenarios; this does not
test x86-64-only syscall entries on AArch64. Global `sync` and Knix's `/work`
and memfd noexec policy are guest-only assertions. The x86-64 instruction
fixture remains in the x86-64 CI job.

The lifecycle fixture runs under Knix on both Linux architectures and Windows
x64, with a direct Linux comparison for `MAP_SHARED`. The host checks the
file before guest exit after `MS_SYNC`, then checks that dirty bytes within
EOF survive path- and fd-based truncation, discarded bytes stay zero after
regrowth, and the final dirty write survives normal exit. Separate cases keep
a child and its file descriptor live during normal exit, deadline expiry, and
exit after exhausting the combined stdout/stderr quota. The host verifies both
Linux workers have exited using pidfds; on Windows it verifies exclusive
reopening of the child's workspace file. The quota check counts output record
headers on Windows, but only payload bytes on Linux.

## Linux performance measurements

On a matching 4 KiB-page Linux host, use the pinned K compiler and `musl-gcc`
to build the runner and the static benchmark workloads. `BENCH_CC` can select
another compiler targeting the same architecture and musl.

```sh
make benchmark K="$(sh scripts/toolchain.sh)"
scratch=$(mktemp -d)
timeout 180s build/knix-benchmark build/knix build/benchmark-workload \
    "$scratch" bare-metal 31 > build/benchmark.json
```

The K driver alternates execution order between each direct Linux run and its
Knix counterpart. It verifies every exit status and checksum. After five
warm-up pairs per workload, it records wall-clock time from launching the
process to reaping it, including Knix initialization and file snapshot setup.
The workloads are a minimal startup, 4,194,304 dependent integer iterations,
a memory-backed compute loop, a syscall microbenchmark, and 256 positioned
4 KiB reads from the same 256 KiB input. Two extra scenarios run the memory
and read workloads 16 times in one launch, checking all 16 digests. The
difference between the 16x and single-run medians divided by 15 estimates
the incremental cost including digest output. Linux read-stream measures
16,384 positioned reads (64 MiB), sampling a rotating byte after each transfer
to reduce hashing overhead. The report contains
all nanosecond samples, the median and the nearest-rank 95th percentile.
Use `taskset -c` with an available CPU to hold CPU affinity constant when
comparing builds. Release performance qualification uses bare-metal Linux
for the architecture being qualified.

## Windows user-mode target

Large programs selected by the host or loaded from read-only mounts use a
bounded image budget. Above 64 MiB the combined file budget includes up to
16 MiB of headroom for alignment and the interpreter, capped at 512 MiB.
The load plan permits at most the larger of this budget and 256 MiB of
page-aligned segments. The interpreter itself still has a 64 MiB file cap.
Dynamic pages retain the separate `--mem-limit` budget.

A single ELF plan holds at most 32 segments. A running process can index
256 executable regions across the program and its libraries and track
512 dynamic mapping regions. The decoded instruction cache has 65,536
tagged slots. On a cache miss the worker decodes the original bytes.
The Windows SFI backend keeps two bits of state per text byte and emits
instructions into its execution cache. Address-space switches invalidate
the decode cache without rescanning the image.

The worker budgets 1 GiB for parked page snapshots. Within one session,
read-only spans of at least 64 MiB outside the dynamic arena may share
storage after a full byte comparison. The worker accounts for each unique
span once and releases it when its last snapshot is discarded. Writable
pages remain private. A parked code index can borrow the main text from
that snapshot after checking its full contents. The page budget excludes
code metadata, the live process, and host runtime overhead.

For executable mappings from read-only mounts, the worker uses the same
bytes for indexing and mapping. It reads ELF metadata separately only when
needed. The first executable PT_LOAD of a shared object may also reserve
the complete page-rounded object extent during [glibc loading](https://raw.githubusercontent.com/bminor/glibc/release/2.36/master/elf/dl-map-segments.h).
Only the validated segment receives guest execute permission.
`tests/windows_image_plan.k` exercises preparation, aligned reservations,
fixed segment replacement and RELRO with the worker's mapping planner on a
build host without starting a Windows process or executing guest code.

`make windows-x64 K="$(sh scripts/toolchain.sh)"` builds the K user-mode
executable at `build/windows-x64/knix.exe`. The `windows-user-mode` target builds
the same profile at `build/windows-user-mode/knix.exe`. On an x64 Windows host,
`knix admit ELF` validates a static x86-64 ELF layout inside an AppContainer
worker. `knix run [--tty | --stdin HOST_FILE] [--uid UID] [--gid GID] [--cwd GUEST_DIR] [--env KEY=VAL]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST_DIR HOST_DIR]... [--rw HOST_DIRECTORY | --rw-exclusive HOST_DIRECTORY] [--timeout MS] [--output-limit MB] [--mem-limit MB] [--max-fds N] [--max-procs N] -- ELF [ARG ...]`
admits the main image and any interpreter named by `PT_INTERP` in the launch grants. It
maps their segments, initializes the Linux argument stack, and starts the main
image or interpreter on a native worker thread. Reached instructions must use
the supported x86-64 subset. A segment with undecoded bytes is validated in
blocks as execution reaches them. Reaching an unsupported instruction in such a
segment reports its guest address and exits with status 132.

Read-only file calls include `open`, `openat`, `read`, `pread64`, `lseek`, `dup`,
`close`, `stat`, `lstat`, `fstat`, `newfstatat`, `statx`, and `getdents64`. The root
namespace combines launch snapshots, virtual devices, and the optional
workspace. Directory records use the same inode identities as `fstat`.
Duplicated descriptors share the directory cursor, and `lseek` can rewind it.
`chdir` and `fchdir` set the process working directory for relative file calls
and `execve`. Threads share that directory, `fork` and `vfork` inherit it, and
`execve` preserves it. `getcwd` reports the absolute guest path. The workspace
working directory follows renames by file ID and `getcwd` returns `ENOENT`
when it is removed. This behavior is verified on NTFS. Windows can still
reject an ancestor rename while a guest descriptor holds an open host handle
beneath it.
[Linux chdir(2)](https://man7.org/linux/man-pages/man2/chdir.2.html)
[Linux getcwd(2)](https://man7.org/linux/man-pages/man2/getcwd.2.html)
`--stdin HOST_FILE` snapshots a regular host file before starting the worker
and grants it as a forward-only descriptor 0. The input shares the 8 MiB byte
limit with named grants. An empty snapshot supplies immediate EOF.
`dup2`, `dup3`, `close_range` (including `CLOSE_RANGE_CLOEXEC`), and `fcntl`
commands `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`,
`F_ADD_SEALS`, and `F_GET_SEALS` support descriptor redirection, sealing, and
range cleanup. Duplicates share the underlying read cursor.

The Windows worker also provides parity for `uname`, `sysinfo`, `brk`, `mremap`
(in-place shrink/grow, `MREMAP_MAYMOVE`, `MREMAP_FIXED`, `MREMAP_DONTUNMAP`),
`madvise` (`MADV_DONTNEED` zeroing private mappings), `pause`, `creat`, `openat2`
(`RESOLVE_BENEATH`/`RESOLVE_IN_ROOT`/`RESOLVE_NO_SYMLINKS`/`RESOLVE_NO_MAGICLINKS`),
`execveat` (`AT_EMPTY_PATH` and relative `dirfd`, preserving `/work` & `memfd` `noexec`),
`preadv`/`pwritev`/`preadv2`/`pwritev2`, `fallocate`, `fadvise64`, `sync`/`syncfs`,
`splice`, `memfd_create` (16 MiB/fd cap, `noexec`, `MAP_PRIVATE`/`MAP_SHARED`,
seals with `EBUSY` on active writable mappings, `SCM_RIGHTS` transfer),
cross-description blocking/non-blocking advisory `flock`, POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW`
and Linux `F_OFD_*` byte-range record locks (including `EDEADLK` cycle detection
and POSIX close-any-fd release), `sendfile`, `copy_file_range`, `#!` shebang
execution (up to 4 hops, `ELOOP` on loops, `EACCES` on `/work`), and `AF_UNIX`
`SO_RCVTIMEO`/`SO_SNDTIMEO` blocking timeout enforcement. On Windows, dynamic
x86-64 guest execution uses the native SFI block compiler (`windows_sfi.k`) with
direct inter-block jump chaining, an inline read-only syscall fast path under
strict W^X, and emulation/passthrough for 1-operand memory `mul`/`imul`, `bswap`,
`popcnt`, `lock cmpxchg16b`, `movbe`, and `crc32`.

`pidfd_getfd` can duplicate an open descriptor from a guest task in the same
launch. The duplicate shares the underlying file status flags and read cursor
and has close-on-exec set. The target process can restrict access by other guest
processes through `prctl(PR_SET_DUMPABLE)`. `prctl(PR_GET_DUMPABLE)` reports
the current setting.
[Linux pidfd_getfd(2)](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)

Windows `knix run` accepts repeated `--rw-dir GUEST_PATH HOST_DIRECTORY`
and `--ro-dir GUEST_PATH HOST_DIRECTORY` grants. Up to 16 named directories
share the same mount table. Each writable directory has its own lock,
and guest paths, directory descriptors and socket names retain the mount
prefix. A writable grant cannot supply an ELF interpreter or executable
mapping. Cross-mount hard links and renames return `EXDEV`. The only
permitted mount under the virtual device tree is `/dev/shm`.

`--rw HOST_DIRECTORY` and `--rw-exclusive HOST_DIRECTORY` expose one existing
Windows NTFS directory at `/work`. Both modes coordinate via a non-blocking
`LockFileEx` lock on the directory's `:knix-workspace-lock` NTFS alternate data
stream opened relative to the root handle (`LOCKFILE_FAIL_IMMEDIATELY` for `--rw`,
`LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY` for `--rw-exclusive`),
returning exit 126 with `knix: workspace busy or locking unavailable` before worker
startup on conflict or when locking is unavailable. The broker resolves paths
relative to directory handles and applies file and directory changes on the host. `statx` reports inode, device, link count, size,
permissions and ownership. For workspace files, it also reports NTFS
allocation and timestamps when the host supplies them. `access`, `faccessat`,
and `faccessat2` check the resolved object. `--uid UID` and `--gid GID` select a
launch-wide guest identity and each defaults to 1000. The identity is reported
by the UID and GID syscalls and in the ELF auxiliary vector on launch and
`execve`. Virtual snapshots are read-only and have execute bits when their
x86-64 ELF layout has a valid entry point.
[Linux statx(2)](https://man7.org/linux/man-pages/man2/statx.2.html)
[Linux access(2)](https://man7.org/linux/man-pages/man2/access.2.html)

The workspace broker rejects reparse points and files with hard-link aliases
outside the workspace grant. The application resolves parent-directory
components within the guest namespace. The parent of `/work` is the virtual guest root. Files support
sequential, positioned and vectored I/O, append, seek, truncate, and sync.
Directories support enumeration, descriptor-relative lookup, creation, rename and
removal. Duplicates and inherited descriptors share offsets. Open handles keep
their file identity through rename and unlink. A rename between the workspace
and the snapshot namespace returns `EXDEV`.

The Windows guest supports `getrlimit`, `setrlimit`, and `prlimit64` for
`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_DATA`, `RLIMIT_STACK`, `RLIMIT_CORE`,
`RLIMIT_NPROC`, `RLIMIT_NOFILE`, `RLIMIT_MEMLOCK`, `RLIMIT_AS`, `RLIMIT_NICE`,
and `RLIMIT_RTPRIO`. The defaults are 64 descriptors (configurable via `--max-fds`),
a 1 MiB stack, unlimited file/data/address-space/CPU size, 64 KiB memlock, zero
core size, and process cap matching `--max-procs`. A process may lower its hard
limits and set soft limits up to the current hard limits. Existing descriptors
remain usable after lowering the descriptor ceiling, `RLIMIT_DATA` caps `brk`,
`RLIMIT_AS` caps `mmap`/`brk`/`mremap`, and `RLIMIT_NPROC` caps `fork`/`clone`.
A lower stack limit applies on the next `execve` to startup argument storage and
the page-rounded initial stack. File writes can complete partially at the limit.
Writes starting at or beyond the limit and truncate or `fallocate` requests that
grow the file above it queue `SIGXFSZ` and return `EFBIG` if the process handles
or ignores the signal. Shrinking a workspace file remains possible above the
current file-size limit.
[Linux getrlimit(2)](https://man7.org/linux/man-pages/man2/getrlimit.2.html)

`symlink` and `symlinkat` persist a guest link under `/work`. `readlink` and
`readlinkat` return the stored target bytes. `lstat`, `statx` with
`AT_SYMLINK_NOFOLLOW` and directory enumeration report the symbolic-link type.
The guest resolves relative targets from the link's parent and absolute
targets from the guest root. Path lookup follows up to 40 links. `O_NOFOLLOW`
and exclusive creation apply to the final component. `O_PATH | O_NOFOLLOW`
retains the link inode for `fstat` and empty-path `readlinkat`, including
after the link is renamed or unlinked. On native Windows 11, Ubuntu
`ln -s` and `ln -sf` create and replace links, and `stat` and `stat -L` report
the link and its target respectively. The native junction probe checks that
following a guest link cannot reach a junction's target outside the grant.
[Linux path resolution](https://man7.org/linux/man-pages/man7/path_resolution.7.html)

`link` and `linkat` create another name for an NTFS workspace inode. The new
name shares file data, mode, ownership and timestamps with existing names.
`linkat` accepts descriptor-relative paths and `AT_SYMLINK_FOLLOW`. Guest UID
0 can link a retained file descriptor using `AT_EMPTY_PATH` while the inode
has a name in the workspace. Links between the workspace and the snapshot
namespace return `EXDEV`. Source ownership and permissions also apply.
Native Windows 11 tests cover shared mappings through different names,
same-inode rename, link counts after unlink, and rejection of a host alias
whose other name is outside the grant. Ubuntu `ln` and `stat` verify that
the original name and a cross-directory alias share the same inode.
[Linux link(2)](https://man7.org/linux/man-pages/man2/link.2.html)

`chmod`, `fchmod`, `fchmodat` and `fchmodat2` update permission bits on NTFS
workspace objects. `chown`, `fchown`, `lchown` and `fchownat` update the
guest owner and group, including through a retained descriptor after unlink.
Mode, UID and GID follow the file through rename and later launches. Existing
host files and records from the earlier mode-only format start with UID and
GID 1000. An unprivileged owner can change a file's group to the launch's
primary group. Guest UID 0 can choose arbitrary valid IDs within the grant.
File and directory authorization uses the owner, group and other mode bits
alongside native Windows ACL and attribute checks. Sticky directories
restrict removal and replacement to the guest root, directory owner or target
owner. Open descriptors retain their access after a metadata change.

New entries use the creating guest identity and the process umask, initially
`0022`. Children inherit the mask and may change it independently. In a setgid
directory, new entries inherit the directory's group and new subdirectories
also inherit the setgid bit. `getresuid`, `getresgid`, and `getgroups` report the active thread's virtual
credentials and sorted supplementary group list. Runtime credential changes
(`setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`,
`setfsuid`, `setfsgid`) and `setgroups` update the calling thread's virtual
credentials and synchronize filesystem identity and supplementary group
membership with the Windows workspace broker.

The native Windows 11 suite runs the ownership fixture as guest root, file
owner, group member and unrelated user. Ubuntu Coreutils `chown -h` and
`stat` also verified an ownership change on a file written by the earlier
mode-only build. The file's permissions and its native Windows security
descriptor retained their original values.
[Linux chmod(2)](https://man7.org/linux/man-pages/man2/chmod.2.html)
[Linux chown(2)](https://man7.org/linux/man-pages/man2/chown.2.html)
[Linux umask(2)](https://man7.org/linux/man-pages/man2/umask.2.html)

The broker updates access and modification times for `utimensat`, including
`futimens` on an open file and the older `utime`, `utimes`, and `futimesat`
calls. `UTIME_NOW` uses the host clock, and `UTIME_OMIT` preserves the
corresponding timestamp. On NTFS, explicit values round down to 100 ns and
must fit the positive Windows file time range. Both pre-1970 timestamps and
timestamps set through a descriptor to an unlinked file are covered by the
Windows suite.

On NTFS, each explicit guest access time is persisted with the file and
reported through all hard-link aliases and later launches. Guest reads on a
tracked file update this time when it is at least 24 hours old or when
the modification or change time is as recent. The broker also applies
explicit timestamps using the host API. Windows can refresh its native
access timestamp independently. The native suite checks that Ubuntu
`touch -r` and `stat` agree on both guest timestamps across launches.
[Linux utimensat(2)](https://man7.org/linux/man-pages/man2/utimensat.2.html)
[Linux relatime](https://man7.org/linux/man-pages/man8/mount.8.html)
[Windows SetFileTime](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfiletime)

NTFS workspaces support `getxattr`, `setxattr`, `listxattr`, and `removexattr`,
including the `l*`, `f*`, and `*xattrat` variants. Guest `user.*` names are
case-sensitive and support empty or binary values. Guest UID 0 can read,
list, and change `trusted.*` attributes. The underlying NTFS per-file
extended-attribute budget limits the combined names and values. Security
labels, file capabilities, and POSIX ACL writes return `EOPNOTSUPP`.
[Linux extended attributes](https://man7.org/linux/man-pages/man7/xattr.7.html)
[Windows extended-attribute capacity](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/be0bb27a-4954-4786-80a6-947df0e82a11)

`statfs` follows guest symbolic links and `fstatfs` accepts open descriptors,
including `O_PATH` descriptors and files that have since been unlinked.
Under `/work` both calls report allocation units, capacity and available
space for the granted volume. The snapshot tree reports its own read-only
filesystem. Device directories, pipes and polling descriptors report their
guest filesystem types. The native suite checks the workspace capacity with
Ubuntu `stat -f` and compares it with Windows volume information.
[Linux statfs(2)](https://man7.org/linux/man-pages/man2/statfs.2.html)
[Windows volume capacity](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_fs_full_size_information)

The Windows guest publishes its mount tree through `/proc/self/mountinfo`,
with mount IDs and device numbers that agree with its file metadata.
`/proc/self/mounts` and `/proc/mounts` expose the same mounts in the older
format. `/work` appears when a writable workspace is granted. The Windows
execution profile covers scalar SSE moves, conversions, arithmetic and
comparisons, with guest rounding modes and checked memory operands.
Ubuntu `df` reports the workspace's filesystem type, capacity and use percentage.
[Linux mount information](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)

`pipe` and `pipe2` create anonymous byte streams in the Windows worker. Each
has 64 KiB of capacity and supports atomic writes of up to 4 KiB, including
`writev`. Both endpoints support `F_GETPIPE_SZ`, and `F_SETFL` can toggle
nonblocking mode. Duplicating an endpoint keeps it open until the last alias
and any in-flight operation release it. Reads drain queued bytes before
reaching EOF. Closing the last reader wakes a waiting writer and generates
`SIGPIPE`. If the write returns, it reports `EPIPE` or the bytes already written.
Blocking pipe I/O parks the calling thread and resumes when data, space,
or endpoint closure makes progress possible. A parked `writev` retains its
original vector metadata and counts bytes across successive writes.
`SA_RESTART` restarts a signal-interrupted pipe operation that transferred no
bytes. The execution deadline bounds waits with no runnable peer.
[Linux pipe(7)](https://man7.org/linux/man-pages/man7/pipe.7.html)
[Linux close(2)](https://man7.org/linux/man-pages/man2/close.2.html)
[Linux signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html)

The worker enumerates `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`,
and `/dev/urandom` as character devices. Null reads return EOF. Zero and full
reads return zeros. Full writes return `ENOSPC`. The other four devices accept
and discard writes. Both random devices read from the host CSPRNG. Polling
`/dev/random` reports it ready to read. The zero
device supports private and shared data mappings. Device I/O stays within the
worker.
[Linux null(4)](https://man7.org/linux/man-pages/man4/null.4.html)
[Linux full(4)](https://man7.org/linux/man-pages/man4/full.4.html)
[Linux random(4)](https://man7.org/linux/man-pages/man4/random.4.html)

Opening `/dev/ptmx` creates a guest pseudoterminal. The guest can unlock and
open the peer under `/dev/pts/N` or through `TIOCGPTPEER`. Sessions can
attach a controlling terminal and reopen it through `/dev/tty`. Terminal
descriptions support shared status flags, nonblocking I/O, `termios` and
`termios2`, and window size queries and updates. The line discipline
handles canonical editing, echo, newline translation, and noncanonical
`VMIN`/`VTIME` reads. Background reads can stop a process group with
`SIGTTIN`. Input control characters, window changes and master hangup
deliver signals through the guest's process registry. `--tty` connects the
host to the initial guest process's controlling PTY and binds descriptors
0, 1, and 2 to its slave. Input and output are relayed while the guest is
running, with output and error sharing the terminal stream. Windows
console sessions forward keyboard input, including Ctrl+C, and report the
visible window size and subsequent changes. Redirected input streams
deliver EOF after their last bytes. `--stdin HOST_FILE` supplies the
standard input snapshot for a launch without a live terminal.
[Linux pty(7)](https://man7.org/linux/man-pages/man7/pty.7.html)
[Linux termios(3)](https://man7.org/linux/man-pages/man3/termios.3.html)

The Windows profile supports `poll`, `ppoll`, `select`, and `pselect6` with
readiness, timeout, hangup, and signal interruption. A wait can cover up to
64 poll records. `epoll_create`, `epoll_create1`, and `epoll_ctl` manage
event sets for pipes, terminals, streams, and nested sets. `epoll_wait`,
`epoll_pwait`, and `epoll_pwait2` deliver level-triggered, edge-triggered,
or one-shot notifications. The profile bounds epoll to 512 registrations
per launch and up to five event sets along a nested path. The worker rejects
`EPOLLEXCLUSIVE` with `EINVAL`.
[Linux poll(2)](https://man7.org/linux/man-pages/man2/poll.2.html) ·
[Linux select(2)](https://man7.org/linux/man-pages/man2/select.2.html) ·
[Linux epoll(7)](https://man7.org/linux/man-pages/man7/epoll.7.html)

Signal calls include `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `rt_sigsuspend`,
`rt_sigtimedwait`, `sigaltstack`, and `rt_sigreturn`. `kill` targets virtual processes and process groups. `tkill`
and `tgkill` target threads within the current launch. The dispatcher applies
signal masks and dispositions at syscall boundaries and when it switches tasks.
Caught signals use a Linux x86-64
`siginfo_t` and `ucontext_t` on the guest stack, with legacy floating-point
and SSE state. The handler can modify the saved context before returning.
Child exits, stops, and continuations can notify the parent with `SIGCHLD`.
The signal record carries the child PID, event code, and status. `SA_NOCLDSTOP`
suppresses stop and continuation notices. `SA_NOCLDWAIT` or explicit `SIG_IGN`
allows the worker to reap a child automatically. If the last connection
to another group in the same session disappears on exit, a newly orphaned
group with stopped jobs receives `SIGHUP` and `SIGCONT`.
[Linux signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html)

Each thread can configure its own alternate signal stack. `SA_ONSTACK`
directs the handler to that stack, and nested handlers use space below the
active frame. `SS_AUTODISARM` disables the registration during handler
execution and `rt_sigreturn` restores it from the saved context. `fork`
inherits the calling thread's registration. New threads and images installed
by `execve` start with the alternate stack disabled.
[Linux sigaltstack(2)](https://man7.org/linux/man-pages/man2/sigaltstack.2.html)

Recognized guest arithmetic exceptions, page faults, file-backed faults, and
explicit x86-64 traps invoke the current thread's handler. `siginfo_t` carries
the signal code and fault address where Linux defines one. The saved context
contains the instruction pointer, exception vector, and applicable page-fault
details. A handler can resume execution at a valid guest instruction using
`rt_sigreturn`. A default, blocked, or ignored synchronous signal terminates
the guest process. Instruction validation rejects code outside the guest profile.
[Linux sigaction(2)](https://man7.org/linux/man-pages/man2/sigaction.2.html)

`rt_sigtimedwait` consumes a matching signal from the calling thread's queue
before checking the process queue. It preserves the caller's signal mask and
can return a `siginfo_t` record with the notification details. A zero duration
polls both queues, a finite duration parks the thread against a monotonic
deadline, and a null timeout waits indefinitely. Deadline expiry returns
`EAGAIN`. A caught signal outside the requested set interrupts the wait with
`EINTR`.
[Linux sigwaitinfo(2)](https://man7.org/linux/man-pages/man2/sigtimedwait.2.html)

`rt_sigqueueinfo` sends a signal and its data to a process in the launch.
`rt_tgsigqueueinfo` checks that the target thread belongs to the requested
process. Realtime instances of the same signal are received in arrival order.
Repeated standard signals retain the first pending record in each queue.
Handlers and synchronous waits receive the queued value and signal information.
[Linux rt_sigqueueinfo(2)](https://man7.org/linux/man-pages/man2/rt_sigqueueinfo.2.html)

`clone` and `clone3` create up to 32 threads in one guest process. Threads
share the address space, file descriptors, and signal dispositions. Each
thread has its own virtual TID, Linux stack pointer, FS base, and signal mask.
The dispatcher schedules threads at syscalls and uses a 10 ms quantum at
instruction stops. The first child enables checked backward branches so
register-only loops can yield the CPU. Thread exit clears the address from
`CLONE_CHILD_CLEARTID` or `set_tid_address` and wakes a waiter.
[Linux clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html)
[Linux set_tid_address(2)](https://man7.org/linux/man-pages/man2/set_tid_address.2.html)

`fork` and the process forms of `clone` and `clone3` with `SIGCHLD` can create a
child with its own memory, PID and descriptor bindings. Inherited open file
descriptions share file offsets, status flags and pipe buffers. Each launch
supports up to 16 process slots (`--max-procs`, default 8). `setpgid`, `getpgid`, `getpgrp`, `setsid`, and `getsid` manage and query
virtual process groups and sessions. `wait4` can select one child, any child,
or children in a process group. Its options include `WNOHANG`, `WUNTRACED`,
and `WCONTINUED`. `wait4` can return CPU usage for the reported child. When
the parent reaps a child, the child's own CPU time and the time of descendants
it already reaped are added to the parent's child total.
[Linux fork(2)](https://man7.org/linux/man-pages/man2/fork.2.html) · [Linux setpgid(2)](https://man7.org/linux/man-pages/man2/setpgid.2.html)

`times` reports user and system CPU time for the guest process and its
reaped children in 100 Hz ticks. `getrusage` reports the CPU time of the
process, the calling thread, or its reaped children. The `rusage` user
and system time fields reflect native guest-thread CPU time. Other
fields are zero in this profile. `gettimeofday` returns realtime with
microsecond precision in its Linux ABI. Ubuntu Bash `times` and `time` use
these measurements.
[Linux times(2)](https://man7.org/linux/man-pages/man2/times.2.html) · [Linux getrusage(2)](https://man7.org/linux/man-pages/man2/getrusage.2.html)

With `vfork` or the `CLONE_VM | CLONE_VFORK` form of `clone` or `clone3`,
the child uses the parent's live mappings. Only the calling thread waits for
exit or a successful `execve`. The child may use the supplied stack, and
`clone3` accepts `CLONE_CLEAR_SIGHAND` in this process profile. The Windows
fixture checks failed and successful `posix_spawn` calls through musl. The
same fixture linked dynamically against Ubuntu glibc 2.39 also passed on
Windows 11.
[Linux vfork(2)](https://man7.org/linux/man-pages/man2/vfork.2.html) · [Linux clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html)

Futexes support `FUTEX_WAIT`, `FUTEX_WAKE`, their bitset forms, and private
keys. The dispatcher handles deadlines, signals that interrupt a wait, and
`SA_RESTART` for untimed waits. Shared waits and wakes use the backing
object and byte offset across guest address spaces, including distinct
aliases of the same workspace page. `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE`
can wake waiters and move remaining waiters to a shared or address-space-local
key. Requeued waiters retain their bitsets and deadlines. Robust owner-death
cleanup can wake a guest using another alias.
[Linux futex(2)](https://man7.org/linux/man-pages/man2/futex.2.html)
[Linux FUTEX_CMP_REQUEUE(2const)](https://man7.org/linux/man-pages/man2/FUTEX_CMP_REQUEUE.2const.html)

`FUTEX_WAKE_OP` atomically updates a 32-bit futex word using the Linux
set, add, OR, AND-NOT, or XOR operation. It wakes waiters on the first key and
uses a signed comparison against the previous word to decide whether to wake
waiters on the second. Both keys can refer to the same shared backing.
[Linux FUTEX_WAKE_OP(2const)](https://man7.org/linux/man-pages/man2/FUTEX_WAKE_OP.2const.html)

`futex_waitv` waits on up to 128 32-bit words with private or shared keys
and an optional absolute `CLOCK_MONOTONIC` or `CLOCK_REALTIME` deadline.
Wake operations return the original index to the waiter, including after
requeue. An interrupted wait returns `EINTR` or restarts at the same absolute
deadline when the handler requests `SA_RESTART`.
[Linux futex_waitv(2)](https://man7.org/linux/man-pages/man2/futex_waitv.2.html)

`futex_wait`, `futex_wake` and `futex_requeue` operate on the same 32-bit
wait queues as `futex(2)` and `futex_waitv`. The single-word wait supports
bitmasks, absolute deadlines and `SA_RESTART`. A zero count in the standalone
`futex_wake` leaves the queue unchanged. `FUTEX_WAKE` and `FUTEX_WAKE_BITSET`
wake one matching waiter when their signed count is zero or negative.
Requeue compares the source word and requires matching private flags in the
two records. A migrated wait retains its original mask and deadline.
[Linux futex syscall implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/66d64899eae85dc9b96c5433933787cdcd9b21e4/kernel/futex/syscalls.c)

`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI` and
`FUTEX_UNLOCK_PI` support private and shared PI mutexes. A waiter lends its
priority along the lock dependency chain. Unlock transfers the word to the
highest-priority waiter and preserves queue order among equal priorities.
An exiting owner hands a contended lock to the next waiter with the owner-death
bit set.
[Linux priority-inheritance futexes](https://man7.org/linux/man-pages/man2/futex.2.html#DESCRIPTION)

`FUTEX_WAIT_REQUEUE_PI` and `FUTEX_CMP_REQUEUE_PI` support private and shared
condition queues. Requeue compares the source word, then acquires an idle
mutex for the first waiter or queues the waiter behind the current owner.
Once queued for the mutex, a waiter can lend its priority to the owner and
retains its absolute monotonic or realtime deadline. A caught signal
restarts a wait on the condition word.
After migration, a caught signal returns `EAGAIN` while the waiter is still
queued for the mutex.
[Linux FUTEX_WAIT_REQUEUE_PI(2const)](https://man7.org/linux/man-pages/man2/FUTEX_WAIT_REQUEUE_PI.2const.html)
[Linux FUTEX_CMP_REQUEUE_PI(2const)](https://man7.org/linux/man-pages/man2/FUTEX_CMP_REQUEUE_PI.2const.html)

Windows and Linux guests can select `SCHED_FIFO` and `SCHED_RR` with priorities
from 1 to 99. Windows guests launched with `--uid 0` have access to the full
priority range. Other guests use the target process's soft `RLIMIT_RTPRIO`.
The scheduler checks priority at system calls and execution checkpoints. FIFO threads keep
their position among equal priorities until they block, yield or change
priority. Round-robin threads rotate at a 100 ms guest execution interval
and retain the unused part of their slice when preempted.
`sched_rr_get_interval` reports this interval for round-robin threads, zero
for FIFO and the configured slice for ordinary scheduling, which defaults
to 10 ms. Fork and thread creation inherit scheduling parameters.
`SCHED_RESET_ON_FORK` returns real-time children to `SCHED_OTHER` with nice
zero. It also resets negative nice values and custom time slices in children
using ordinary scheduling. `execve` preserves the calling thread's parameters.
[Linux sched(7)](https://man7.org/linux/man-pages/man7/sched.7.html)
[Linux sched_rr_get_interval(2)](https://man7.org/linux/man-pages/man2/sched_rr_get_interval.2.html)

Both runners expose `RLIMIT_NICE` and `RLIMIT_RTPRIO` through `getrlimit`,
`setrlimit`, and `prlimit64`. `--rlimit-nice N` and `--rlimit-rtprio N` give
the guest initial hard limits of at most 40 and 99 respectively. The soft
limits start at zero, and a guest may raise them up to the current hard
limits. A nice soft limit of `N` permits a nice value down to `20 - N`, and
a real-time soft limit bounds promotions. A Windows guest child inherits
the limits on fork. Threads in a guest process share the limits.
[Linux getrlimit(2)](https://man7.org/linux/man-pages/man2/getrlimit.2.html)

Futex wakes and requeues select real-time waiters by their priority at
enqueue time and keep queue order among waiters of equal priority.
[Linux futex queue implementation](https://codebrowser.dev/linux/linux/kernel/futex/core.c.html#891)

`sched_getaffinity` reports one virtual CPU and `sched_setaffinity` accepts
masks that include it. The raw getter returns the number of bytes written.
`getcpu` reports CPU 0 and NUMA node 0.
[Linux sched_setaffinity(2)](https://man7.org/linux/man-pages/man2/sched_setaffinity.2.html)
[Linux getcpu(2)](https://man7.org/linux/man-pages/man2/getcpu.2.html)

`sched_getattr` and `sched_setattr` share policy, priority and reset-on-fork
state with the traditional scheduler calls. Both support versioned buffers.
The getter reports the copied structure size and zeros trailing bytes in
larger buffers. The setter supports `SCHED_FLAG_KEEP_POLICY`,
`SCHED_FLAG_KEEP_PARAMS` and utilization clamp hints in the 0 to 1024 range.
Each hint can be reset to its policy default with `-1`. The hints have
guest-thread scope and follow scheduling attribute inheritance. For
`SCHED_OTHER` and `SCHED_BATCH`, the setting includes a nice value and a
requested time slice between 100 µs and 100 ms. A zero runtime requests the
default interval. `SCHED_IDLE` uses a lower weight independently of nice.
`getpriority` and `setpriority` work on threads, process groups, and users
across all active guest processes within the session, with guest UID 0
authorized to raise priority beyond the soft `RLIMIT_NICE` ceiling. The raw
getter returns `20 - nice` for the highest priority in scope.
[Linux sched_setattr(2)](https://man7.org/linux/man-pages/man2/sched_setattr.2.html)
[Linux getpriority(2)](https://man7.org/linux/man-pages/man2/getpriority.2.html)

`--sched-deadline` authorizes `SCHED_DEADLINE` on Windows and Linux. Windows
guest UID 0 can also use the policy. `sched_setattr` accepts a runtime, a
relative deadline, and a period. A zero period uses the relative deadline.
Reservations share a 95% admission ceiling across the session's single
virtual CPU. Runnable deadline threads with available budget take priority
over FIFO and round-robin threads and run in absolute deadline order. A
thread that exhausts its budget or calls `sched_yield` waits for the next
period. `SCHED_FLAG_DL_OVERRUN` queues `SIGXCPU` on budget exhaustion.
`SCHED_GETATTR_FLAG_DL_DYNAMIC` requests remaining budget and the absolute
deadline. Creating a process or thread under deadline scheduling requires
`SCHED_RESET_ON_FORK`, which gives the child an ordinary scheduling policy.
`SCHED_FLAG_RECLAIM` uses GRUB bandwidth accounting. A blocked deadline
thread's reservation remains active until its zero-lag time and becomes
active again on wakeup. Reclaiming threads spend their budget at a rate
based on the virtual CPU's active reservations. Other deadline threads
spend one unit of budget per unit of execution. The budget is enforced at
execution checkpoints. PI futexes propagate deadline priority through chains
of blocked lock owners. The scheduler uses the earliest donated deadline that
precedes the owner's own deadline. On handoff, deadline waiters precede FIFO
and round-robin waiters and are ordered by absolute deadline. An owner running
on an inherited reservation keeps a separate budget and can replenish it
immediately to finish the critical section. A runnable owner also keeps the
donor's bandwidth active for GRUB. Unlock, timeout, and owner exit recompute
the donation from the remaining waits.
[Linux deadline scheduling](https://docs.kernel.org/scheduler/sched-deadline.html)
[Linux rt-mutex ordering](https://github.com/torvalds/linux/blob/v6.14/kernel/locking/rtmutex.c)

`execve` replaces the guest image with an ELF from a launch file grant.
`PT_INTERP` also resolves through the launch snapshots. The new stack
carries the supplied arguments and environment and an `AT_EXECFN` entry
for the requested path. Each vector can contain up to 256 entries, with
a shared 32 KiB string budget that includes the path. An empty argument
vector supplies an empty `argv[0]`.

Successful replacement retires sibling threads and resets the address
space and caught signal dispositions. It preserves the virtual PID,
ignored dispositions, the calling thread's signal mask and pending signals,
and descriptors without `FD_CLOEXEC`. Open-description offsets and pipe
buffers survive through those descriptors. A rejected target or invalid
argument returns an error to the original image. `#!` shebang scripts resolve
up to 4 hops across read-only grants (`ELOOP` on loops, `EACCES` on `/work`).
`execveat` is outside this profile. [Linux execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html)

The dynamic guest page arena (default 64 MiB, up to 256 MiB via `--mem-limit`)
supports private and shared anonymous and
file-backed `mmap`, fixed replacement, `mprotect`, and `munmap`. Anonymous
shared mappings start zeroed and retain the same pages across `fork`. The arena tracks pages
beyond the end of file and reports a guest `SIGBUS` on an otherwise permitted
memory access. A runtime executable mapping must cover the pages of a complete,
verified executable segment from a granted position-independent ELF image. The
runtime mapping also accepts shared objects with a zero entry point.
`PT_INTERP` is resolved during program launch. The worker checks
branch targets against the instruction index and updates the index when the
segment is mapped or removed. Execute permission is established at mapping
time. Removing it or unmapping code requires covering the complete segment.

Readable workspace descriptors can back private data mappings at page-aligned
file offsets. The broker reads bounded chunks at explicit positions without
advancing the descriptor cursor. An open descriptor can be closed after the
mapping is established. The worker zero-fills the rest of a partial final page
and reports `SIGBUS` for access to whole pages past EOF. Writes to a private
mapping stay private across aliases and `fork`. Workspace mappings support
data protections. Executable file mappings require a granted ELF snapshot.

`MAP_SHARED` on a readable workspace file binds each mapped page to the
broker's data cache for that file. Mappings survive descriptor closure and
rename. Aliases and forked guests see each other's writes, and ordinary
descriptor I/O uses the same bytes. Adding write permission requires a
read-write open description at mapping time. `msync(MS_SYNC)` flushes
the selected pages to the host file and synchronizes the file. The broker
also writes dirty pages before releasing their backing and when the worker
exits. Truncate and create with `O_TRUNC` update active and parked
mappings. Pages past EOF fault with `SIGBUS`, and bytes past EOF in a
partial page are excluded from writeback. Shared pages belong to the
workspace of one Knix run.
[Linux mapping synchronization](https://man7.org/linux/man-pages/man2/msync.2.html)

Other supported calls cover `write` and `writev` to stdout or stderr, `getpid`,
`getppid`, `gettid`, `sched_yield`, `exit`, `exit_group`, and `arch_prctl` for
`ARCH_SET_FS` and `ARCH_GET_FS`. `clock_gettime` exposes the realtime,
monotonic, and boottime clocks through the Linux x86-64 `timespec` layout.
`nanosleep` parks the calling thread against a monotonic deadline.
`clock_nanosleep` accepts relative and absolute waits on realtime,
monotonic, and boottime. Relative realtime waits use elapsed monotonic time.
A caught signal interrupts either wait with `EINTR`, including under
`SA_RESTART`. Relative waits can return the remaining interval. Absolute
waits ignore the remainder pointer.
[Linux nanosleep(2)](https://man7.org/linux/man-pages/man2/nanosleep.2.html) · [Linux clock_nanosleep(2)](https://man7.org/linux/man-pages/man2/clock_nanosleep.2.html)

Each process can create up to 32 POSIX timers using realtime, monotonic, or
boottime. Timers support absolute and relative deadlines, periodic expiration,
and notification to the process or to a named thread in the same process.
Periodic notifications carry the number of additional expirations since
the signal was queued. `alarm`, `getitimer`, and `setitimer` share the
`ITIMER_REAL` timer. `fork` creates a child with an empty timer table, and
`execve` clears POSIX timers while keeping `ITIMER_REAL`. GNU `timeout`
uses POSIX timers and waits with a temporary signal mask.
[Linux timer_create(2)](https://man7.org/linux/man-pages/man2/timer_create.2.html) · [Linux timer_settime(2)](https://man7.org/linux/man-pages/man2/timer_settime.2.html)

Unimplemented syscalls return `ENOSYS`.
Output is buffered and capped at 4 MiB by default (configurable up to 64 MiB via
`--output-limit MB`) including record headers. The execution deadline defaults
to 4 seconds on Windows (5 seconds on Linux) and is configurable up to 259,290,000 ms (72 hours plus 90 seconds for teardown)
via `--timeout MS`. Initial working directory (`--cwd`) and environment variables
(`--env KEY=VAL`), `prctl` (`PR_SET/GET_NAME`, `PR_SET/GET_PDEATHSIG`,
`PR_SET/GET_DUMPABLE`, `PR_SET/GET_NO_NEW_PRIVS`, `PR_CAPBSET_READ`), and
`/proc/self/{exe,fd}` + `/proc/<pid>/{exe,fd}` are supported on both Linux and
Windows.
[Execution design](design.md#windows-user-mode-execution-target)

Native Windows x64 tests cover the argument stack, zero-initialized data,
syscall errors, exact stdout bytes, and exit status. The static musl fixture
initializes, reads and modifies TLS. The interpreter fixture checks `AT_BASE`
and transfers control to `AT_ENTRY`. The file tests cover positioned reads,
shared cursors, metadata, private writes and fixed replacement. A runtime fixture
maps and calls code from a granted shared object and checks target revocation
after unmapping. A deferred-code fixture covers skipping an unsupported
instruction, reading its original ELF bytes, and rejecting transfers to an
unsupported instruction or a known instruction interior. Native fixtures also
exercise checked indirect transfers with the `NOTRACK` prefix, SSE2 memory
operations, `FXSAVE` and `FXRSTOR` in the 32-bit pointer format, and
`CMPXCHG`, `XCHG` and `XADD` on writable guest memory. Thread fixtures check
`clone3` argument sizes and TLS, musl condition variables and joins, robust
mutex recovery, futex interruption and restart, and scheduling through a
register-only loop. Pipe fixtures also check wakeups after descriptor reuse,
EOF, completion of an 80 KiB vectored write, and partial writes when a reader
closes. The pseudoterminal fixture covers canonical editing, a timed raw
read, controlling-terminal acquisition, a background read stopped by
`SIGTTIN`, a foreground-group transition, resize and interrupt signals,
and hangup after the last master reference closes. It also checks that a
child can release its own controlling terminal and that a blocked read
respects a change to the foreground process group. The live terminal
fixture exercises redirected input, queued output, and ConPTY keyboard
and window events. The readiness fixture
covers waits across processes, temporary signal masks, nested event sets,
edge and one-shot notifications, and descriptor reuse. The process
fixture covers private memory, inherited file offsets,
blocking pipes across processes, child image replacement, child status and
reaping. The replacement fixtures check arguments, environment, descriptor
inheritance, failed calls, successive replacements from a sibling thread,
and an execution deadline shared across replacements. Negative cases also
cover an absent or invalid interpreter, access beyond EOF, writes to protected
pages, and an execution deadline. A Windows Server 2025 run completed a Linux
ELF linked against Ubuntu glibc 2.39 (`2.39-0ubuntu8.12`). The fixture exercised
initialized and zero-filled TLS, `getpid`, `write`, and exit status 42.

On the hosted Windows Server 2025 runner, the AppContainer and glibc fixture
suites passed with VM monitor mode extensions and second-level address
translation unavailable to the runner. Windows reported a host hypervisor
and firmware virtualization enabled. [Runtime verification](https://github.com/kense-labs/knix/actions/runs/47203234696/job/144601305682)

On a physical Windows 11 Pro x64 host (build 22631), the AppContainer suite
passed and the same Ubuntu glibc fixture printed its TLS success message and
returned 42. The host reported `HypervisorPresent=True` and
`HypervisorPlatform.InstallState=1`. The tested executable's static PE imports
were Kernel32 and the Universal CRT. Its K platform bindings name Kernel32,
Advapi32, Userenv, BCrypt and MSVCRT.
[Tested revision](https://github.com/kense-labs/knix/commit/bcafb6c4c8e1100c4f7a6f4281059e09c70bf16b)

Follow-up musl and glibc fixtures on Windows 11 checked realtime, monotonic
ordering, invalid clock IDs and invalid result pointers.
The shared musl directory fixture also runs on Windows and checks
descriptor-relative lookup, partial `getdents64` results at a page boundary,
shared cursor position, and `opendir` and `readdir`.

Ubuntu 24.04's x86-64 Bash 5.2.21 completed `echo`, `pwd`, and arithmetic
expansion on Windows 11 with glibc 2.39 and libtinfo 6.4 supplied as file snapshots. From
PowerShell, run the following with the unmodified Bash ELF saved as `bash.elf`
and the three library files from the same distribution image in the current
directory.

```powershell
.\knix.exe run `
    --ro /lib64/ld-linux-x86-64.so.2 .\ld-linux-x86-64.so.2 `
    --ro /lib/x86_64-linux-gnu/libc.so.6 .\libc.so.6 `
    --ro /usr/lib/x86_64-linux-gnu/libc.so.6 .\libc.so.6 `
    --ro /lib/x86_64-linux-gnu/libtinfo.so.6 .\libtinfo.so.6 `
    --ro /usr/lib/x86_64-linux-gnu/libtinfo.so.6 .\libtinfo.so.6 `
    -- bash.elf --noprofile --norc -c 'echo KNIX_BASH_PASS'
```

The same Bash executable expands `/tree/*` and `/tree/sub/*` when launch grants
include `/tree/top`, `/tree/sub/one`, and `/tree/sub/two`.
With the same loader and library grants, add `--stdin .\input.txt` and use
`-c 'read -r line; echo $line'` to read a line from the standard input snapshot.
To use Bash input redirection, grant `--ro /input .\input.txt` and use
`-c 'read -r line < /input; echo $line'`.
The same Bash executable uses an anonymous pipe for a short here-string such
as `-c 'read -r line <<< KNIX_PIPE_PASS; echo $line'`.
It also handles a self-directed signal with
`-c 'trap ''echo KNIX_TRAP_PASS'' USR1; kill -USR1 $$'` in PowerShell.
With a granted executable at `/target`, Bash's `-c 'exec /target bash'`
replaces the shell with that executable.
On native Windows, the same Bash build launches subshells, collects their
exit codes, and streams a `printf` builtin through a pipe into a `read`
builtin in a second guest process.
With `set -m`, the shell also creates a background process group, observes
its stop, continues the group, and collects the eventual exit code.
The terminal fixture's `bash` mode launches the same ELF on a guest PTY.
Bash accepts input from the master, stops a background job, and resumes it
in the foreground with `fg`. To test default Readline, use the same loader
and library grants, add `--ro /bash .\bash.elf`, and invoke
`-- .\terminal-x86-64.elf bash readline`. The fixture types a command
through the master, erases a character, and checks that Bash runs the
corrected command and exits with status 42. For a live Bash session,
reuse the same loader and library grants, add `--tty` before `--`, and run
`-- bash.elf --noprofile --norc -i`.

The O24 Windows CI step runs these guest PTY checks (including Readline and
job control) and a separate dynamic Bash command. It downloads Bash, glibc
and libtinfo from the same pinned Ubuntu 24.04 amd64 image layer and verifies
the layer and each file's SHA-256 before granting the snapshots. To repeat it
on Windows x64 from a checkout, use Python 3 and pass the artifact directory
containing `knix.exe` and `terminal-x86-64.elf`:

```powershell
python tests/o24_windows_bash.py suite
```

Each case must report its expected output line and exit with status 42. This
checks Bash on a guest PTY, not a live host console, the hardware-off profile,
or native-hardware performance. O29 additionally pins cat and tr from the
same layer and checks pipe output, exit status 37, redirection, and a second
launch reading the same workspace on both x86-64 hosts. For the host console
procedure and the psutil dependency of the lifecycle suite, see
[qualification](qualification.md).

The Windows user-mode target also supports:
- Pure-K native SFI CodeCache translation (`src/shim/x86_64/sfi_emit.k`) preserving W^X and AppContainer boundaries.
- On-demand read-only directory mounts (`--ro-dir GUEST_DIR HOST_DIR`) backed by shared page sections, plus dynamic quotas (`--mem-limit`, `--max-fds`, `--max-procs`).
- In-memory `AF_UNIX` sockets (`STREAM`/`DGRAM`/`SEQPACKET`, abstract namespace + `/work` bound pathnames, `SCM_RIGHTS`, `SO_PEERCRED`/`SO_PASSCRED`, `FIONREAD`, `POLLRDHUP`, `epoll`/`EPOLLET`) reusing `src/domain/resources/unix_sockets.k`, with non-`AF_UNIX` domains denied (`-EAFNOSUPPORT`), and `clock_getres` + monotonic/coarse clocks.

`make windows-admission-test K="$(sh scripts/toolchain.sh)"` builds the K test
runner and the ELF fixtures. On Windows, run these commands from the directory
containing the built artifacts.

```powershell
.\windows-admission-test.exe .\knix.exe .\hello-x86-64.elf .\hello-aarch64.elf .\dynamic-x86-64.elf .\static-musl-x86-64.elf .\interpreter.so .\files-x86-64.elf
.\knix.exe run -- .\hello-x86-64.elf x
.\knix.exe run -- .\static-musl-x86-64.elf
.\knix.exe run --ro /interpreter .\interpreter.so -- .\dynamic-x86-64.elf
```

Record the host virtualization state alongside the suite output when checking
the hardware-off profile.

```powershell
Get-CimInstance Win32_ComputerSystem | Select-Object HypervisorPresent
Get-CimInstance Win32_Processor | Select-Object VirtualizationFirmwareEnabled, VMMonitorModeExtensions
Get-CimInstance Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" | Select-Object InstallState
```

The first query reports whether a hypervisor is present. For the optional
feature, `InstallState=1` means enabled, `2` means disabled, and `3` means
absent. [Hypervisor presence](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem#hypervisorpresent) · [Optional feature states](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-optionalfeature#properties)

## OP-TEE secure-world admission and execution

The K trusted application validates OP-TEE command parameters and snapshots
an AArch64 ELF image of up to 1 MiB into TA-owned memory. The shared K ELF
validator reads bounded ranges from the snapshot. K returns the entry address
and releases the snapshot. The build generates the TA initialization,
finalization, and fault entry points from K.

Generate the TA materials and use the AArch64 TA SDK exported by the board's
OP-TEE build. The board's firmware and client provide deployment and
invocation.

```sh
make optee-ta-source K="$(sh scripts/toolchain.sh)"
make -C build/optee/ta TA_DEV_KIT_DIR=/path/to/export-ta_arm64 CROSS_COMPILE=aarch64-linux-gnu-
```

The execution profile adds an opt-in service to OP-TEE core. It runs
single-threaded AArch64 ELFs without an interpreter in private S-EL0 contexts.
One K entry point validates the invocation and reads the ELF from a bounded
secure snapshot. It installs the loadable segments and their final permissions,
then builds the Linux entry stack and deadline continuation. K requests native
page objects, verifies the addresses returned by the OP-TEE mapper and releases
temporary page references.
It rejects guest buffer ranges that wrap before calling OP-TEE's private-memory
copy routines. K initializes the native VM context, pushes the guest session
after initialization succeeds, and pops the session before finalizing that
context. K arms the timer before preparation returns, and the platform binding
enters S-EL0 between the preparation and completion calls. On SVC, the binding
passes the syscall number and argument registers to K. K writes the result to
`x0` and translates `getpid`, `gettid`, `exit` and `exit_group`. Unsupported
calls return `ENOSYS`,
including the number assigned to the TA return call in OP-TEE's ABI.
K checks that each embedded image selected by a fixture command lies entirely
inside the firmware's fixture payload.

Generate the OP-TEE core integration and embedded fixtures with K and Zig.

```sh
make optee-runner-source K="$(sh scripts/toolchain.sh)"
```

Integrate `build/optee/runner` as a core subdirectory in the physical board's
OP-TEE build. The board profile requires AArch64 with 4 KiB pages, GICv3,
and a secure physical timer reserved for Knix. Define
`KNIX_OPTEE_SECURE_TIMER_IRQ` in the board's platform configuration
with the secure timer's per-CPU interrupt number. Disable pager, callout,
asynchronous notification, normal-world virtualization, TA pointer
authentication and TA profiling for this profile. The SDK checks the required
structures and constants at compile time. Validate mapping isolation, guest
faults and timer recovery on the board before qualifying the firmware.

Normal-world clients can invoke command `0x100` on pseudo TA
`61ad73a8-a0e7-44be-8481-ab3ec2295265`, with an input memory reference in
parameter 0 and an output value in parameter 1. Knix copies up to 64 KiB into
secure memory before checking the ELF. K limits the mapped image to 1 MiB.
On success, parameter 1 field `a` contains the guest exit status. Guest faults
return `TEE_ERROR_TARGET_DEAD` and timeouts return `TEE_ERROR_CANCEL`.

Command `0x101` on the same pseudo TA adds explicit I/O grants.
K validates the command, caller, parameter types and grants. It owns the
private snapshots, the output buffer and their cleanup. OP-TEE bindings
provide secure allocation and the transition to the guest's user context.

| Parameter | Type | Use |
| --- | --- | --- |
| 0 | Input memory reference | ELF image with the same execution limits as command `0x100` |
| 1 | Input memory reference or none | Up to 16 KiB, snapshotted as descriptor 0 and the read-only file `/input` |
| 2 | Output memory reference or none | Up to 16 KiB of captured standard output on descriptor 1 |
| 3 | Output value | Guest exit status in field `a` |

An empty input reference grants an empty file. A zero-capacity output
reference grants descriptor 1 with no remaining write quota. The I/O profile
supports `openat`, `read`, `pread64`, `write`, `lseek`, `fstat`, `dup` and
`close`. `openat` resolves the granted virtual file within the guest root.
`dup` shares the open-file cursor, and writing past the output quota returns
a short write or `EFBIG`. Guest copies require private mappings with the
requested permissions. The service publishes the captured bytes and their
length after a normal guest exit. Guest faults and timeouts leave the caller's
output bytes untouched.

## Offline SEV-SNP report verification

Build `knix-snp-verify` with `make snp-verify` and OpenSSL 3 development
headers and libraries. `CPPFLAGS` and `LDFLAGS` can select the OpenSSL
installation. On x86-64 and AArch64 Linux and macOS, this target uses the
same K file reader as the native ELF inspector, with limits for each evidence
file. The verifier links with `libcrypto` and consumes evidence from files
obtained independently of Knix.

```sh
build/knix-snp-verify PRODUCT REPORT CHALLENGE MEASUREMENT CHAIN_PEM VCEK_DER CRL_DER VMPL MIN_BL MIN_TEE MIN_SNP MIN_UCODE
```

The Milan and Genoa VCEK profiles use product-specific AMD root fingerprints.
Supply the product's AMD KDS CA bundle in ASK then ARK order, its current
DER-format revocation list, and the report's DER-format VCEK. The verifier
checks certificate validity, the AMD-signed CA revocation list, the P-384
signature, and the certificate's chip ID and reported TCB. K then enforces the
expected challenge, measurement and VMPL, rejects debug and migration-agent
policy, and applies the four minimum security versions to the reported,
current, committed and launch TCB. Obtain the 64-byte challenge and 48-byte
expected launch measurement from the verifier's deployment policy. See the
[AMD firmware ABI](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf)
and the [AMD VCEK specification](https://docs.amd.com/v/u/en-US/57230).

`tests/snp/verify.py` replays the public GCP Milan VCEK evidence archive with
current AMD KDS collateral. It tests a genuine signed report plus altered
signatures, challenge, measurement, root, TCB requirements and revocation
data. It can also replay the public version 2 debug-enabled report from
the `zig-sev-guest` fixture at commit `e45ae879e12836e1729242d1ca76acfa134fe0af`.
`tests/snp/revocation.py` generates a local fixture hierarchy to exercise
fresh, expired and revoking signed CRLs.
[Public GCP evidence](https://untrustsecurity.com/evidence/)

## Explicit scope boundaries

The following capabilities are intentionally outside Knix's confinement model:
- **macOS guest execution**: `knix_darwin.k` provides ELF `inspect`, portable domain/file contracts, and offline `snp-verify`; there is no macOS Linux-VM guest runner.
- **Host networking**: non-`AF_UNIX` socket domains (`AF_INET`, `AF_INET6`, `AF_NETLINK`, etc.) remain denied with `-EAFNOSUPPORT` by design.
- **Zero-fd Linux workers**: Linux workers retain `RLIMIT_NOFILE=0` and zero open host descriptors, so Linux `vfork` uses copy-on-write with a blocked parent until `execve`/`exit` and file-backed `MAP_SHARED` synchronizes across syscall boundaries rather than passing host file descriptors into workers.
- **Blocking `splice` & moving shared mappings**: `splice` transfers immediately available pipe/file bytes (returning `EAGAIN` if a pipe is empty/full), and `mremap` rejects moving shared file/anonymous mappings while supporting full in-place/move/`MREMAP_FIXED`/`MREMAP_DONTUNMAP` on anonymous private mappings.
