# Knix domain and execution model

Knix is a K library OS for explicitly authorized guest programs. Its Linux
profiles share ELF parsing, initial stack construction, guest resources and
policy across x86-64 and AArch64.
Linux ABI behavior and Knix policy are separate contracts.
The ELF ABI and Linux manual pages define observable behavior for the
original test programs in this project.

## Contexts

- **Guest execution** owns process state, the runnable thread group, futex
  queues, exit statuses and address mappings. The controller translates
  native task IDs to guest IDs before returning them.
- **Virtual resources** owns guest descriptor entries and shared open-file
  descriptions. Multiple descriptors can refer to one open file description,
  and share its file offset or directory cursor. The guest directory tree
  consists of the root and the parent paths of the read-only snapshots.
  The resource context resolves directory-relative paths within this tree.
- **Isolation policy** owns the launch-time grant set. Standard streams and
  future virtual resources are authorized separately.

The ELF and syscall shims translate input bytes and guest ABI values. The
application owns use case sequencing and cleanup. Platform adapters own native
resource acquisition and process or virtual processor mechanics. Domain
modules use K values and functions.
Each context exposes operations that preserve its own invariants.

On macOS, the inspection entry point supplies the Darwin file reader. It opens
the path with libSystem, checks the type and size on that descriptor, and
fills a bounded snapshot with positional reads before inspecting the ELF.

The Linux entry point checks the system page size and supplies the Linux file
reader to the shared ELF inspection and execution use cases. The reader checks
the type and length of each opened file before making its snapshot. The
application translates the load plan and granted file snapshots into a
fixed-layout K startup header. The K adapter resolves the sibling worker
path, supplies the parent PID and byte lengths, then creates, writes, and seals
the startup memfd using the shared Linux syscall binding. The native entry
calls libc `fork` and returns its error to the controller. In the child, K
prepares the process group, inherited descriptors, signal state, and privilege
settings. It builds the `execve`
argument and environment vectors with fixed-size values and invokes the separate
K bootstrap through the shared Linux syscall binding. [Linux fork(2)](https://man7.org/linux/man-pages/man2/fork.2.html)

The K bootstrap validates the sealed snapshot length, derives its file offsets,
and reads the image and stack bytes into their final mappings before setting
page permissions. It copies granted file ranges into separate sealed backings
and compiles the seccomp filter for the host syscall ABI. K sets the address
space, CPU and descriptor limits, sets no-new-privileges and requests tracing.
It places the filter descriptor, filter instructions, and alternate stack
configuration in program storage. At handoff, K releases its data stacks and
fault handlers, then uses Linux syscalls to disable the alternate signal stack
and install seccomp. The controller and bootstrap link a K-generated syscall
entry that places arguments in Linux syscall registers. The bootstrap also
links the generated breakpoint instruction.
The K controller verifies the kernel's breakpoint code before setting guest
registers and reaps failed launches.

The scheduler resumes one traced kernel task per quantum. Guest threads
share their address space and can be preempted during CPU-only code.
Serializing execution gives futex compare-and-park and guest memory
validation a single ordering with respect to guest writes.
On Linux, K interprets the selected task's `wait4` status, requests a stop
when the time slice expires, and decodes ptrace syscall records after checking
their byte counts and architecture. K selects syscall emulation on x86-64 and
sequences syscall entry and exit stops on AArch64. For an approved memory,
signal, or thread operation, K verifies the
syscall instruction, prepares native arguments, and checks the kernel's entry
and exit stops before updating or restoring the guest registers. K also
initializes registers at startup, writes ordinary syscall results and constructs
the ptrace requests for registers, events and signal state. K also builds the
local and remote vectors for memory transfers. The bootstrap and tracer issue
these calls through a shared Linux syscall binding with ABI checks at build
time. K enforces each wait's monotonic deadline, rechecks status after SIGCHLD
notifications or a short pause, and drains the traced process group during
teardown. K checks the host's SIGCHLD disposition before waiting and only
unblocks SIGCHLD when the waiter blocked it.

K distinguishes scheduler stops from deliverable Linux signals, projects sender
credentials into the guest's identity, and clears external queued-signal payloads.
It constructs bounded ptrace requests for pending signals, checks each returned
count and applies the guest thread's mask before waking a parked futex wait.

On Linux, K opens image files with nonblocking flags, reads their type and size
from the kernel's descriptor metadata, and copies regular files with positioned
reads. The relay and SNP collector use the same descriptor metadata. The portable
reader selects the host's open flags, checks the file type and size, and scopes
the open handle in K. On Windows it uses a Win32 handle and queries the size only
after verifying that the handle refers to a disk file. Thin native bindings
invoke the macOS and Windows file APIs. K constructs the relay's `pipe2`,
`ppoll`, `splice`, and `sendto`
requests through the shared Linux syscall binding. The relay enforces the output
deadline, stages pipe output without changing inherited descriptor flags, and
restores the caller's SIGPIPE disposition when it returns.

## Validation sequence

1. **Toolchain and transport.** Reproduce the build on Linux x86-64. Verify
   C ABI exchange, child process control, guest memory copies and cleanup.
2. **Original static ELF fixture.** Verify Knix mapping, stack construction,
   output, exit status, malformed images and unsupported operations.
3. **Virtual resources.** Compare read, seek, duplicate and close behavior with
   native Linux. Verify policy-denied operations independently.
4. **Isolation.** Qualify host files, network, descriptors, resource limits
   and crash or timeout cleanup before enabling untrusted workloads outside
   a dedicated validation VM.
5. **Compatibility.** Extend the profile through reproducible workloads,
   recording implemented flags, errors and intentional restrictions.

## Windows user-mode execution target

The Windows x64 target runs admitted Linux ELF code directly on the host CPU
in a restricted user-mode process. The host broker snapshots the ELF and each
explicitly granted file into a read-only section. In the worker, admission
validates the ELF program and resolves `PT_INTERP` through the same virtual
file table that handles guest file operations. The shared ELF planner supplies
`AT_BASE` and `AT_ENTRY` and selects the interpreter's entry point for launch.
K owns the load plan, virtual address permissions and Linux syscall semantics.

The host resource broker starts the worker suspended, checks its AppContainer
identity and Job Object membership, and resumes it with a private local IPC
channel. The worker serves granted files from the snapshot table with virtual
descriptors. Host file paths stay with the broker. Startup failures and deadlines
terminate the job and close the IPC channel.

The execution adapter delivers syscall stops, faults, time slices and exit
statuses to the K dispatcher and provides checked guest memory access. Host
adapters share the K models for guest execution, virtual resources and
isolation policy. Image preparation supplies the Linux ABI handoff. Windows
process isolation and independent grant checks in the broker establish the
host resource boundary.

The K decoder indexes supported instruction boundaries in each executable ELF
segment. When it can decode the whole segment, it checks direct targets before
execution and replaces syscalls, memory accesses, stack operations, and indirect
transfers with recorded traps. A segment with undecoded bytes or ambiguous
linker padding starts as a breakpoint-filled mapping. On first entry into an
unprepared block, K validates a bounded sequence and checks it for overlaps with known
instructions. K parks the guest while publishing the block, restores execute
permissions, and flushes the instruction cache before resuming. A direct branch
with an already validated target in the same segment can run on the native
thread. Other branches go through the dispatcher. An unprepared target enters
the same validation path at its breakpoint.

A Windows vectored exception handler transfers contexts to the K dispatcher
within the worker. Register-only instructions and prevalidated direct branches
run on the native thread. K checks memory accesses against the guest load plan,
stack, and page arena, and rejects transfers into a known instruction interior.
While the guest is parked, K can handle a bounded sequence of already prepared
traps before returning to native execution. Read-modify-write instructions on
private guest pages execute while the sole guest thread is parked.
Legacy floating-point state transfers use guest-owned x87 state and copy vector
registers and validated MXCSR through the stopped thread's Windows context.
Guest data reads from code segments use the original bytes. After the dispatcher
sets an exit status, the exception handler resumes at the native thread's return
path. That path restores Windows nonvolatile registers before returning to the
thread launcher.

The Windows and Linux adapters use the same page policy to plan a change before
applying it. On Windows, private mappings copy from the granted snapshot into
the reserved guest arena. The adapter leaves pages beyond EOF uncommitted and K
models their fault behavior. For executable mappings, K verifies a complete ELF
code segment and applies the same instruction validation as the launch path.
The guest stays stopped while the adapter changes pages and updates the
instruction index. A native failure during a page change terminates the worker
before it can resume.

The dispatcher maintains a separate Linux stack pointer and models the FS base
for the single guest thread. The native Windows thread retains its own stack for
exception delivery. The host broker checks the output record descriptor and
length before relaying bytes to stdout or stderr. The worker sends its reply
through the inherited pipe after tearing down the guest thread. It then stops
the disposable process with Win32. The AppContainer token, Job Object, and
restricted inherited handles establish the process isolation boundary.

Native Windows x64 tests cover static musl TLS, authorized interpreter
handoff, private snapshot-backed mappings and runtime execution from an authorized
shared object. Release qualification also requires verifying program and library
digests, executing glibc workloads, threads, signals, futexes and a native
Windows run with hardware virtualization disabled. The negative cases cover
rejected images, writes to executable pages, ungranted host files and network
access, and worker cleanup after a broker crash.

## Platform qualification

The transport controls guest entry, syscall stops, checked memory access,
execution limits and teardown. A new transport must establish those controls
before it shares Knix's Linux compatibility profile. Each new host exercises
the original positive fixtures and the denied-resource and crash cases.

The QEMU TCG test transport receives the memory image and register layout
generated by K for one emulated x86-64 processor. Guest ELF segments and the initial
stack are user pages with their Linux permissions. Page tables and the
syscall entry use supervisor pages. The adapter accepts a system call only
at the supervisor entry and sends the Linux register arguments to the common
K dispatcher. Replies restore user privilege. K walks the same page tables
when copying from or to a stopped guest, checking user access and write
permissions for each page. The test adapter only copies bounded physical
RAM ranges on request, so the controller retains the virtual mapping rules.
Host file snapshots stay in the controller and
enter guest memory through the existing resource grants. The shared page
arena decides allocation and permission changes. K applies the result to
the stopped partition's page tables, using a bounded backing region with a
fixed physical slot per arena page. When permissions change, the supervisor
reloads CR3 before returning to user mode with the syscall result.
When the partition stops on a CPU exception, the transport forwards the x86
vector, fault address and error code validity. K applies Linux exit status
semantics. A page fault beyond the end of a private file snapshot becomes
`SIGBUS` when the mapped access was permitted. Invalid accesses become
`SIGSEGV`.

The partition controller keeps guest signal actions, thread masks, pending
signals and alternate stack state in K. A supervisor trampoline
saves the legacy x87 and SSE state in a supervisor-only page. K builds the
Linux signal frame in writable guest memory and validates the return frame
before the adapter installs the user context. A supervisor IRET frame fixes
the user selectors and restores RIP, RSP and flags without overwriting the
guest's RCX or R11.

On a caught CPU fault, the transport reads the stopped user registers and
runs the same supervisor FXSAVE code, within the guest deadline, to obtain
the interrupted x87 and SSE state. K fills the fault-specific `siginfo` and
`ucontext`. Page fault classification uses the address space model to
distinguish a mapping with denied access from an absent mapping even when
both have a non-present hardware entry.

The thread group owns runnable selection, futex waits, robust-list registrations
and clear-on-exit TIDs. At thread exit, the K controller walks at most 2,048
nodes in guest memory, checks each futex owner's virtual TID, and handles the
pending lock operation. It marks owned non-PI locks as owner-dead and wakes
waiters before another guest thread runs.
When several threads are active, the test transport stops the virtual CPU
at a syscall or a time slice boundary. K retains each thread's user
registers, FS and GS bases, and legacy floating-point state. The restore
trampoline reloads CR3 before it enters user mode, so a switched thread
observes the current mappings of the shared address space. A lone active
thread can return directly from an ordinary syscall without a context
switch.

The OP-TEE admission service treats normal-world memory references as input.
It bounds the input size, copies the image into trusted-application memory,
and applies the same K ELF invariants there. Only the resulting entry address
leaves the service. The separate execution service snapshots caller-supplied
ELFs into private secure memory and also runs firmware test fixtures. K selects
embedded images using offsets in a link-time table and checks their bounds
against the firmware's fixture payload. K builds the segment plan and initial
stack from the bounded image and uses OP-TEE's VM interfaces to create a fresh
context, populate private pages and set their final permissions. The platform
binding enters S-EL0 and passes the syscall registers
used by the K dispatcher. The I/O entry snapshots a separately granted input
and captures output in per-run secure memory. K owns descriptors, shared
open-file cursors and the write quota. It allocates the I/O path buffer in
secure memory and releases it on completion. OP-TEE validates each guest copy
against its private mappings.
The service commits captured output to the caller after normal guest exit.
K converts the deadline budget to counter ticks during guest preparation. On
the QEMU execution profile, K masks interrupts, claims the executing CPU's
secure timer and programs the deadline. The native interrupt handler uses the
continuation address published to its CPU's slot. An interrupt from S-EL0
redirects execution to that fixed read-execute page. Its SVC returns through
the Knix handler, which checks the hardware counter and unwinds the expired
guest. Interrupts during S-EL1 leave the kernel stack intact. K disarms the
timer, releases the slot and restores the caller's interrupt state as the first
steps of completion. It then clears the saved guest VFP state and tears down
the guest mappings.

The K SEV-SNP collector encodes the caller's challenge in the kernel request,
checks the device descriptor, and validates the challenge in the returned
report. It issues the report ioctl through the shared Linux syscall binding.
The K verifier calls OpenSSL 3 through its native ABI for certificate and CRL
parsing, chain verification, and signature verification. K checks the pinned
root and revocation policy and returns typed VCEK claims to the admission
context. DER inputs must be consumed completely by the parser.
[OpenSSL DER decoder](https://docs.openssl.org/3.0/man3/d2i_X509/)

The K admission policy checks the hardware identity,
guest policy, reported TCB and expected launch measurement. A deployment needs
measured boot artifacts that bind the Knix runner and workload configuration
to the accepted launch. The direct-boot fixture puts the K runner, its
bootstrap, a fixed workload and a K init program in one measured initramfs.
K init mounts the guest filesystems, configures the serial console, runs Knix
under an unprivileged UID and requests the fresh verifier
challenge only after the workload succeeds. The serial channel carries the
challenge and raw report. The verifier authenticates the report against its
own reference measurement.

| Planned environment | First platform-specific qualification |
| --- | --- |
| Windows user mode | On an x64 Windows host with hardware virtualization disabled, launch an admitted ELF and verify syscall dispatch, denied host resources, and job teardown after host controller exit. |
| OP-TEE | Bind the request boundary to trusted code and verify the guest can access only its private mappings and explicitly shared buffers. Validate on a secure-world test platform. |
| SEV-SNP | Verify the launch measurement and attestation policy on SNP-capable hardware before making a confidentiality claim. Validate the shared-page and host I/O boundaries separately. |

The release decision also requires a review independent of implementation
and performance measurements on native hardware. VM compatibility results
report behavior for their tested kernel and architecture.
