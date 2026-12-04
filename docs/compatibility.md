# Linux compatibility

Knix verifies each claim with an original fixture. The Linux runner suite
compares exit codes and output against native Linux where the capability
contract permits the same operation. It separately verifies denied host
filesystem and network operations.

## x86-64

| Surface | Profile covered by fixtures |
| --- | --- |
| ELF | Little-endian x86-64 fixed and position-independent images, bounded load segments, BSS, non-executable stack and argument limits |
| Process | Up to 32 threads in one guest process through `clone` or `clone3`, virtual PID and TIDs, kernel TLS, CPU time slicing, thread exit and group cleanup |
| Signals | Guest-local delivery, action queries, masks, pending signals and alternate stacks. Linux restores the interrupted context when a handler returns |
| Futex | Guest wait and wake with private keys, bitsets and timeout handling. Signals interrupt waits and `SA_RESTART` restarts untimed waits. Static musl and dynamic glibc fixtures exercise mutexes, condition variables, `pthread_join` and non-PI robust owner recovery |
| File I/O | Read-only file snapshots, descriptor-relative `openat` and `newfstatat`, `getdents64`, `read`, `pread64`, `write`, `close`, `dup`, `lseek` and `fstat` |
| Interpreter | A granted `PT_INTERP` image receives control with `AT_ENTRY` and `AT_BASE`. An x86-64 glibc fixture loads an explicitly granted libc, applies relocations and sets RELRO and TLS |
| Runtime pages | Anonymous and sealed file-backed private `mmap`, `mprotect` and `munmap` within a 64 MiB guest arena. Write-and-execute permissions are rejected and page protections are enforced by Linux |
| Limits | Worker address-space and CPU limits, combined output quota, deadline for writes to blocked pipes, and worker termination after controller death |

Guest execution requires 4 KiB-page Linux x86-64 with `PTRACE_SYSEMU`, `close_range`,
seccomp and procfs. Use a dedicated Linux VM for guest validation. The worker
begins with an independent address space, an empty environment and only the
sealed backing files for explicit read grants. Kernel calls from the worker are
restricted to controller-approved changes within the page arena, image page
protection reductions, signal operations and confined thread creation and
exit. File and stream operations use a K controller with explicit grants.

The virtual root and every parent of a granted file are read-only directories.
`openat` and `newfstatat` accept guest directory descriptors, and relative paths
use the virtual root when passed `AT_FDCWD`. Parent components resolve within
the snapshot tree. `getdents64` returns the virtual children with stable inode
numbers and shares the directory cursor across `dup`. The musl and glibc
fixtures exercise `opendir`, `readdir`, rewinding, and descriptor-relative
lookup. The native cursor check compares records with an independent view of
the same directory to account for filesystem iteration order. The guest check
also verifies that `.` and `..` lead the snapshot. Conflicting grants such as
`/data` and `/data/input` fail at launch.

The K controller reads the versioned `clone3` argument block from guest memory,
validates the stack range and creates a thread in the same guest address space.
The profile covers TLS setup, virtual TID writes and clear-on-exit wakeups.
Arguments for process creation, PID selection, pidfds and cgroups are outside
the thread profile. The Linux worker receives the same restricted host `clone`
call for either guest entry point.

`set_robust_list` registers the calling thread's list and `get_robust_list`
queries a thread in the same guest. On thread exit, the controller marks
non-priority-inheritance locks whose virtual owner has died and wakes a waiter.
The fixtures cover mutex recovery and exits during a pending lock or unlock.
The scheduler runs one guest thread at a time. Job control, priority
inheritance futexes and signal restart of timed futex waits are planned.
Platform-level compatibility and independent isolation review are separate
release gates.

## AArch64

The 4 KiB-page AArch64 backend starts little-endian ELF programs. The
verified profile covers initial arguments and BSS, read-only file grants,
directory enumeration and metadata, private mappings and protection faults,
denied network access, deadlines and controller crash cleanup. Static musl and
dynamic glibc fixtures exercise ELF TLS. The glibc fixture uses explicit read grants for its
interpreter and libc.

The worker suppresses guest syscalls at the Linux entry stop and awaits the
matching exit stop. K validates page changes before the worker applies them.
The worker's seccomp filter confines those calls to the same address windows
as on x86-64. The AArch64 suite covers masked signals, alternate stacks and
handler return, pthread TLS, condition variables, CPU-only scheduling,
robust mutex recovery, and interrupted and restarted untimed futex waits.
The common thread creation profile, scheduler limits and unsupported futex
modes also apply.

## Run verification

Run `make check K="$(sh scripts/toolchain.sh)"` on macOS or Linux for the
portable K and architecture contracts. On supported Linux hosts it also
runs the local guest suite, including the static C fixtures when `musl-gcc`
is installed. These checks and the native Windows and Linux runners use host
APIs directly and require no QEMU installation.
The pinned native AArch64 K bundle requires glibc 2.38 and a C++ runtime that
provides `GLIBCXX_3.4.31`.

Optional system suites use QEMU TCG to boot a controlled test machine without
hardware virtualization, including on hosts with a different CPU architecture.
On macOS arm64 or Linux, Zig and QEMU can exercise the x86-64 kernel interfaces
with a disposable VM. Supply a Linux x86-64 bzImage with initramfs and procfs
support. This harness requires neither a disk image nor networking.

```sh
python3 tests/vm/run.py /path/to/linux-x86-64-bzImage
```

Use `--glibc-root /path/to/x86-64-root` to include the dynamic glibc fixtures.
The root must contain `lib64/ld-linux-x86-64.so.2` and
`lib/x86_64-linux-gnu/libc.so.6`. Only those two files enter the VM.

The VM log lands in `build/vm/console.log`.

For AArch64, supply a 4 KiB-page Linux `Image` with initramfs and procfs
support. The log lands in `build/vm-aarch64/console.log`. The harness defaults
to QEMU TCG software execution.

```sh
python3 tests/vm/run.py /path/to/linux-arm64-Image --arch aarch64
```

For AArch64 dynamic glibc verification, supply `--glibc-root` with
`lib/ld-linux-aarch64.so.1` and `lib/aarch64-linux-gnu/libc.so.6`.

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
and 256 positioned 4 KiB reads from the same 256 KiB input. The report contains
all nanosecond samples, the median and the nearest-rank 95th percentile.
Use `taskset -c` with an available CPU to hold CPU affinity constant when
comparing builds. Label a virtualized Linux run `virtual-machine`. Release
performance qualification requires measurements on bare-metal Linux for the
architecture being qualified.

## Windows user-mode target

`make windows-x64 K="$(sh scripts/toolchain.sh)"` builds the K user-mode
executable at `build/windows-x64/knix.exe`. The `windows-user-mode` target builds
the same profile at `build/windows-user-mode/knix.exe`. On an x64 Windows host,
`knix admit ELF` validates a static x86-64 ELF layout inside an AppContainer
worker. `knix run [--ro GUEST_PATH HOST_FILE]... -- ELF [ARG ...]` admits the
main image and any interpreter named by `PT_INTERP` in the launch grants. It
maps their segments, initializes the Linux argument stack, and starts the main
image or interpreter on a native worker thread. Reached instructions must use
the supported x86-64 subset. A segment with undecoded bytes is validated in
blocks as execution reaches them. Reaching an unsupported instruction in such a
segment reports its guest address and exits with status 132.

Read-only file calls include `open`, `openat`, `read`, `pread64`, `lseek`, `dup`,
`close`, `fstat`, and `newfstatat`. Files are served from launch snapshots.
The 64 MiB guest page arena supports private anonymous and snapshot-backed
`mmap`, fixed replacement, `mprotect`, and `munmap`. The arena tracks pages
beyond the end of file and reports a guest `SIGBUS` on an otherwise permitted
memory access. A runtime executable mapping must cover the pages of a complete,
verified executable segment from a granted position-independent ELF image. The
runtime mapping uses only the selected segment. `PT_INTERP` is resolved during
program launch. The worker checks
branch targets against the instruction index and updates the index when the
segment is mapped or removed. Execute permission is established at mapping
time. Removing it or unmapping code requires covering the complete segment.

Other supported calls cover `write` and `writev` to stdout or stderr, `getpid`,
`gettid`, `exit`, `exit_group`, the single-thread `set_tid_address` return value,
and `arch_prctl` for `ARCH_SET_FS` and `ARCH_GET_FS`. `clock_gettime` exposes the
host realtime and monotonic clocks through the Linux x86-64 `timespec` layout.
Unimplemented syscalls return `ENOSYS`.
Output is buffered and capped at 4 MiB including record headers. The execution
deadline is four seconds.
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
operations, `FXSAVE` and `FXRSTOR` in the 32-bit pointer format, and single-thread
`CMPXCHG` and `XCHG` on writable guest memory. Negative cases also
cover an absent or invalid interpreter, access beyond EOF, writes to protected
pages, and an execution deadline. A Windows Server 2025 run completed a Linux
ELF linked against Ubuntu glibc 2.39 (`2.39-0ubuntu8.12`). The fixture exercised
initialized and zero-filled TLS, `getpid`, `write`, and exit status 42. Broader
glibc workloads, thread groups, and native Windows qualification with hardware
virtualization disabled remain milestones.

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

## QEMU TCG partition validation

The QEMU TCG test transport exercises the K x86-64 partition controller with
software CPU emulation. Test workloads cover guest exit status, read-only
files, snapshot directories and standard streams. A
`PT_INTERP` loader supplied through an explicit read-only grant can transfer
control to the application.
The runtime address arena supports anonymous and private snapshot-backed
pages, fixed replacement, permission changes and unmapping. K denies
simultaneous write and execute permissions and supports sealing writable ELF
pages as read-only. Guests can send signals to their process or to a guest
thread. The profile includes signal actions, masks, pending signals,
alternate stacks and `rt_sigreturn`. Guest sends are delivered at syscall
boundaries. Registered handlers can also catch divide errors, invalid
opcodes, general protection faults and architectural page faults. Debug and
floating-point trap handlers, job control and `SS_AUTODISARM` remain pending.

The controller supports up to 32 threads in a shared address space. The
thread profile includes `clone` and `clone3`, TLS, `futex` wait and wake, signal
interruption, exit-time clearing of the child TID, and non-PI robust mutex
recovery within the guest. The test transport multiplexes the threads on one
virtual CPU. `rseq` and priority inheritance futexes remain unsupported.

QEMU TCG verifies the K-generated partition image, including user arguments, BSS, the syscall
entry, and interpreter handoff to the application's first system call. It
also verifies rejection of user port I/O, supervisor reads, text writes and
stack execution. A runtime permission test warms a writable translation,
revokes write access and verifies a user-mode fault after the supervisor
reloads CR3. Its control case skips the reload and records whether the
emulator retained the writable translation.

The end-to-end QEMU workload test boots the K-generated partition and runs
the K CLI and syscall dispatcher. It exercises
anonymous and private file pages. It captures CPU exception vectors and error
codes for divide-by-zero, debug traps, invalid instructions, denied access
and file pages beyond EOF, then checks the exit statuses returned by K. With
`--glibc-root` it also exercises a real glibc shared library, verifies TLS,
output and exit status, and checks the loader and libc grant requirements.
Signal fixtures verify pending signal coalescing, nested alternate-stack
delivery, restoration of GPR and legacy x87/SSE context, default termination,
and rejection of signal frames with an invalid instruction pointer or MXCSR.
Synchronous signal fixtures compare `siginfo` and `ucontext` against Linux
x86-64. They also retry a faulting load after the handler grants access with
`mprotect`, recover on an alternate stack when the original stack is
unmapped, and verify termination when the fault signal is blocked or ignored.
Thread fixtures verify preemption of CPU-only loops, TLS and x87/SSE state
isolation, futex interruption and restart, leader exit, and permission
revocation across a thread switch. The musl and dynamically linked glibc
pthread fixtures exercise mutexes, condition variables, joins and robust
mutex recovery.

```sh
python3 tests/partition/run.py "$(sh scripts/toolchain.sh)"
python3 tests/partition/workloads.py "$(sh scripts/toolchain.sh)" --glibc-root /path/to/x86-64-linux-root
```

## OP-TEE secure-world admission and execution

The K trusted application validates OP-TEE command parameters and snapshots
an AArch64 ELF image of up to 1 MiB into TA-owned memory. The shared K ELF
validator reads bounded ranges from the snapshot. K returns the entry address
and releases the snapshot. The build generates the TA initialization,
finalization, and fault entry points from K. The OP-TEE 4.6 and TF-A 2.12
QEMU test exercises truncated and wrong-architecture images, invalid parameter
types, unsupported commands, and repeated admission at the size limit in one
session.

Generate the TA materials and compile the K normal-world probe with K and Zig.
Assemble the firmware on Linux with the AArch64 GNU toolchain, `dtc`, OpenSSL development
headers, and Python 3 with `cryptography` and `pyelftools`.

```sh
make optee-ta-source K="$(sh scripts/toolchain.sh)"
python3 tests/optee/boot.py --admission
sh tests/optee/firmware.sh /path/to/optee_os-4.6.0 /path/to/trusted-firmware-a-2.12 build/optee
python3 tests/optee/boot.py --admission build/optee/tfa/qemu/release
```

QEMU writes normal and secure console logs under `build/optee`.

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
The probe checks normal exit, guard faults for unmapped memory,
normal-world shared memory, writes to code and execution from the stack. It
runs the positive fixture after each fault and repeats the independent ELF
admission request after closing the execution session.

The execution firmware reserves the secure physical timer for guest deadlines
and disables OP-TEE's asynchronous notification callout service in that build.
K converts the 50 ms guest budget to secure counter ticks during guest
preparation, manages timer ownership and restores the caller's interrupt
state. The timer entry generated from K uses a per-CPU slot to redirect a guest
after the deadline. K checks the deadline at syscall entry and classifies the
result on exit. The completion call disarms the timer, clears saved user VFP
state and releases the guest context. The probe checks that both a CPU-only
loop and a syscall loop terminate with `TEE_ERROR_CANCEL` within a 40 ms to 2 s
observation window and that a fresh guest can run after cancellation.

```sh
make optee-runner-source K="$(sh scripts/toolchain.sh)"
python3 tests/optee/boot.py --execution
sh tests/optee/firmware.sh /path/to/optee_os-4.6.0 /path/to/trusted-firmware-a-2.12 build/optee --execution
python3 tests/optee/boot.py --execution build/optee/tfa/qemu/release
```

Normal-world clients can invoke command `0x100` on pseudo TA
`61ad73a8-a0e7-44be-8481-ab3ec2295265`, with an input memory reference in
parameter 0 and an output value in parameter 1. Knix copies up to 64 KiB into
secure memory before checking the ELF. K limits the mapped image to 1 MiB.
On success, parameter 1 field `a` contains the guest exit status. Guest faults
return `TEE_ERROR_TARGET_DEAD` and timeouts return `TEE_ERROR_CANCEL`.
The probe checks malformed images, truncated program headers, the input size
boundary, successful execution, and recovery after a caller-supplied CPU-only
loop times out.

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

The QEMU probe checks grants, file and cursor behavior, invalid guest
addresses including ranges that wrap, quota handling, and output isolation
across runs and failures. It also retries rejected I/O requests at the image
size limit before a valid run.
Broader Linux ABI coverage and hardware qualification remain pending.

## SEV-SNP report collection

`make snp-report K="$(sh scripts/toolchain.sh)"` builds `knix-snp-report`. On
Linux x86-64 inside an SNP guest, it takes a 64-byte challenge file and a
report destination. It passes the challenge to `/dev/sev-guest`, requests
VMPL 0, validates the report framing and challenge, and writes the raw
firmware report. K builds the Linux ioctl record and owns the request and
response buffers. The native Linux collector uses the K file reader and the
K-generated syscall entry used by the host runner. The direct-boot fixture
shares the report collection logic and syscall entry.

Portable contracts exercise response parsing and rejection. The x86-64
QEMU suite checks that an ordinary VM returns an error and leaves the report
path absent. Hardware collection from a Knix SNP guest remains pending.

### SEV-SNP report verification

Build `knix-snp-verify` with `make snp-verify` and OpenSSL 3 development
headers and libraries. `CPPFLAGS` and `LDFLAGS` can select the OpenSSL
installation. On x86-64 and AArch64 Linux and macOS, this target uses the
same K file reader as the native ELF inspector, with limits for each evidence
file. The verifier runs offline and links with `libcrypto`.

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

### Direct-boot workload qualification

Build an x86-64 initramfs containing Knix and the original static TLS
workload. The kernel needs initramfs, procfs, devtmpfs and serial console
support. Smoke testing uses QEMU TCG and verifies that Knix runs the workload
and the missing SNP device yields no report.

```sh
python3 tests/vm/snp_launch.py build --k "$(sh scripts/toolchain.sh)"
python3 tests/vm/snp_launch.py smoke --kernel "$kernel"
```

For hardware qualification, use a guest kernel with built-in
`CONFIG_AMD_MEM_ENCRYPT` and `CONFIG_SEV_GUEST`, OVMF built with the AmdSevX64
profile and `SNP_KERNEL_HASHES` metadata, and a QEMU/KVM host with SNP enabled.
Use the same kernel, OVMF, initramfs and CPU model for the independent
calculation and the launch. The example uses Milan. `EPYC-Genoa-v1` selects
Genoa. Set `--cbitpos` and `--reduced-phys-bits` from the host's AMD CPU
parameters when they differ from 51 and 1. The fixture uses one vCPU, 512 MiB
of memory and no network or disk.
[AMD direct-boot procedure](https://github.com/amd/sev-utils/blob/main/docs/snp.md)

```sh
python3 tests/vm/snp_launch.py measure --kernel "$kernel" --ovmf "$ovmf" \
    --cpu EPYC-Milan-v1 --out measurement.bin

# Create the challenge on the verifier and make it available to the launch host.
openssl rand -out challenge.bin 64
python3 tests/vm/snp_launch.py launch --kernel "$kernel" --ovmf "$ovmf" \
    --cpu EPYC-Milan-v1 --challenge challenge.bin --report report.bin
```

The `measure` command uses `sev-snp-measure` with the QEMU VMSA profile.
The offline checks were exercised with `sev-snp-measure` 0.0.12 and Ubuntu
`ovmf-amdsev` 2025.11-3ubuntu7.3.
The resulting binary digest goes to the verifier as `MEASUREMENT`. Use the
verifier's original `CHALLENGE` file and the report's matching AMD collateral.
Console output and collected report bytes are untrusted until verification.
Run `python3 tests/vm/snp_checks.py --kernel "$kernel" --ovmf "$ovmf"` to
exercise malformed challenges and failed guest workloads in QEMU. With OVMF
supplied, the check also compares rebuilt images and verifies that changing
the measured workload changes the reference digest.
Comparing the reference digest with a live report and exercising SNP-specific
I/O still require an SNP-capable host.
[Reference measurement tool](https://github.com/virtee/sev-snp-measure)
