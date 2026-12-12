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
- **Virtual resources** owns guest descriptor entries, shared open-file
  descriptions, and advisory lock tables (`file_locks.k`: POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW`,
  Linux `F_OFD_*` byte-range locks with `EDEADLK` wait-graph cycle detection,
  and unified blocking/non-blocking `flock`). Multiple descriptors can refer to
  one open file description, and share its file offset or directory cursor. The
  guest directory tree consists of the root and the parent paths of the
  read-only snapshots. The resource context resolves directory-relative paths
  within this tree.
- **Isolation policy** owns the launch-time grant set. Standard streams and
  future virtual resources are authorized separately.

The ELF and syscall shims translate input bytes and guest ABI values. The
application owns use case sequencing and cleanup. Platform adapters own native
resource acquisition and process mechanics. Domain modules use K values
and functions.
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
unblocks SIGCHLD when the waiter blocked it. A forked Linux worker uses
`CLONE_PARENT` so that the controller is both tracer and reaping parent.
The virtual process registry tracks guest parentage and guest wait status
independently. This prevents a second host-side zombie from remaining attached
to a long-lived guest worker.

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
   a dedicated test host.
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
the same validation path at its breakpoint. When a trapped direct branch's
successors have been validated in the same segment, the dispatcher can restore
its native instruction bytes while the guest is parked.

A Windows vectored exception handler transfers contexts to the K dispatcher
within the worker. Register-only instructions and prevalidated direct branches
run on the native thread. K checks memory accesses against the guest load plan,
stack, and page arena, and rejects transfers into a known instruction interior.
While the native thread is parked, K can handle a bounded sequence of already
prepared traps before returning to native execution. One guest thread runs at a
time. Read-modify-write operations and futex compare-and-park run in the
dispatcher while the native thread is stopped.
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
This mapping also supports shared objects without a process entry point.
The guest stays stopped while the adapter changes pages and updates the
instruction index. A native failure during a page change terminates the worker
before it can resume.

The dispatcher uses the shared thread group and parks futex waiters until a
wake, signal, or deadline. Each thread has its own guest registers, Linux
stack pointer, FS base, floating-point state, and signal mask. K switches
these values in the stopped native context. Creating the first child adds
traps to backward direct branches in existing executable regions and in code
prepared after that point. A register-only loop can then return to the
dispatcher when its quantum expires.

The dispatcher parks a blocked pipe or terminal operation with a reference
to its open file description. The virtual resource context supplies queued
data, free space, and live endpoints when the scheduler checks readiness.
The dispatcher retains the original write vector and current byte position
while an operation waits for space. Timed noncanonical terminal reads
participate in the scheduler's monotonic deadline.

Readiness waits use the same virtual resources and scheduler. The Linux ABI
shim reads descriptor sets, poll records, and epoll events from checked guest
memory. A parked `poll` or `select` request uses the bindings of its own
process, including when another address space is active. The scheduler
rechecks readiness before replying. Timeouts use the monotonic clock, and
temporary wait masks are restored directly or through the Linux signal frame.

The resource domain associates each epoll registration with its event set,
descriptor number, and open-description identity. Reusing a closed
descriptor number or table slot preserves only registrations whose open
description is still live. The event set queues ready registrations in
arrival order. It observes new data and available space on pipes and
terminals to deliver edge notifications. Nested event sets propagate
readiness through a bounded acyclic graph.
[Linux epoll(7)](https://man7.org/linux/man-pages/man7/epoll.7.html)

A process descriptor binds to a guest task ID for the lifetime of its open
file description. Its readiness follows guest exit and reaping, including
automatic reaping by the parent. Signals sent through the descriptor use the
guest signal and job-control paths. The child wait adapter shares event
selection and resource accounting between `wait4` and `waitid`.
[Linux pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

With `CLONE_PIDFD`, the Windows worker allocates the close-on-exec descriptor
before publishing the new task. A process child inherits the earlier descriptor
bindings. If capturing its address space fails, the worker releases the new
descriptor and leaves the caller's output untouched.
[Linux clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html)

`pidfd_getfd` copies a binding from the target task's descriptor table. The
new binding has close-on-exec set and retains the same open file description,
including its offset and status flags. The guest process registry supplies the
target and its dumpability under the fixed identity of the current launch.
Threads and `vfork` peers share dumpability. `fork` copies it and `execve`
starts a new state for the admitted image.
[Linux pidfd_getfd(2)](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)

An event descriptor owns a 64-bit counter shared by all references to its open
file description. A successful read takes the counter value or one unit in
semaphore mode. A write waits when its value exceeds the remaining capacity.
The scheduler retains the validated value while the write sleeps. Each
successful write notifies read watchers and each successful read notifies
write watchers. The readiness adapter samples the counter when reporting
the event. [Linux eventfd(2)](https://man7.org/linux/man-pages/man2/eventfd.2.html)

The shared signal domain stores dispositions and pending signals. The
dispatcher writes Linux signal frames on guest stacks and validates the
instruction target, stack pointer, and MXCSR before restoring the frame.
Windows exception delivery uses the native stack throughout.

The Windows worker schedules guest processes and their threads on the same
native thread. Each process owns its descriptor bindings and thread contexts.
Address spaces track committed pages, page protections and the instruction
index. K saves and restores those at the original guest addresses when the
native thread switches address spaces. `fork` copies the address space and
transfers the calling thread into the child. Inherited descriptors refer to
the same open descriptions, so file offsets and pipe or terminal endpoints are shared.
Child exit releases those references and records a status for the parent to
collect with `wait4`. [Linux fork(2)](https://man7.org/linux/man-pages/man2/fork.2.html)

The process registry owns the resource limits shared by a process's threads
(`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_DATA`, `RLIMIT_STACK`, `RLIMIT_CORE`,
`RLIMIT_NPROC`, `RLIMIT_NOFILE`, `RLIMIT_MEMLOCK`, `RLIMIT_AS`, `RLIMIT_NICE`,
and `RLIMIT_RTPRIO`). Each child receives a copy of its parent's limits and
keeps it across `execve`/`execveat`. The dispatcher applies the selected
process's descriptor ceiling when it restores descriptor bindings, enforces
`RLIMIT_DATA` on `brk`, `RLIMIT_AS` on `mmap`/`brk`/`mremap`, and
`RLIMIT_NPROC` on `fork`/`clone`. Image preparation uses that process's stack
limit when placing startup data and committing the initial stack.

The worker samples native guest-thread CPU counters at task switches, exits,
and CPU usage queries. It charges each interval to the guest thread and process
that ran on the native thread. The process registry tallies child usage when
an exit is collected by a wait. The Linux ABI shim converts the measurements to
clock ticks for `times` and time values for `getrusage` and `wait4`.
[Windows thread CPU counters](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadtimes)

A timed wait belongs to the calling guest thread. It carries a clock, an
absolute deadline, and the optional address for a relative interval's
remainder. The scheduler considers the deadline alongside blocked I/O and futex
waits. It keeps the request across task switches and completes it when the
deadline expires or a signal interrupts it. Guest monotonic timestamps and
absolute futex deadlines use the same host clock.
[Windows interrupt time](https://learn.microsoft.com/en-us/windows/win32/sysinfo/interrupt-time)

The process owns its POSIX timers and real interval timer. The scheduler
checks the nearest expiration at native dispatch stops and while all guest
tasks are parked. Each POSIX timer can have one pending notification. Further
expirations update its overrun count. Both the signal frame and a synchronous
wait result carry the timer ID, overrun count, and notification value.
`rt_sigsuspend` applies a temporary mask while parked and restores the previous
mask through the signal frame. `rt_sigtimedwait` keeps the caller's mask and
parks a per-thread request for a selected set of signals. The scheduler checks
the thread and process queues before completing the wait and considers its
monotonic deadline when choosing how long to park the native thread.
[Linux timer notifications](https://man7.org/linux/man-pages/man2/timer_create.2.html)

A timer descriptor shares its deadline and unread expiration count across
`dup` and `fork`. The execution domain advances the schedule. The dispatcher
publishes readiness on the shared open file description. A periodic timer
advances to its next deadline and accounts for missed periods when a guest
reads or queries it. For absolute realtime timers with cancellation enabled,
the dispatcher samples changes to the host's boot-time reference and the time
spent suspended during scheduler checks.
[Linux timerfd(2)](https://man7.org/linux/man-pages/man2/timerfd_create.2.html)

A signal descriptor stores its selection mask in the open file description.
Copies made with `dup` or inherited across `fork` share that mask. A read
consumes records from the caller's private signal queue and then from its
process queue. A parked read retains the open file description. The Linux
x86-64 ABI shim writes fixed 128-byte records into the caller's buffers.
Poll and select sample the caller's queues. An epoll registration receives
notifications from the process that added it and checks the waiting task's
queues when reporting an event.

The Linux x86-64 ABI shim decodes queued signal records and encodes the same
record for signal handlers and synchronous waits. The dispatcher resolves the
recipient within the launch and checks which event codes a caller can send to
another task. The execution domain records the origin of each timer notification
so it can track overruns and remove notifications for a deleted timer.

The execution domain keeps an alternate signal stack descriptor with each
thread's signal state. The dispatcher chooses the guest stack for a caught
signal and checks the frame against the registered bounds and writable guest
memory. The x86-64 ABI shim saves the descriptor in `ucontext_t`. Signal
return reads it back through the same configuration rules used by `sigaltstack`.

The instruction dispatcher distinguishes synchronous guest faults from code
validation failures. It records the exception vector and fault details before
entering a handler with the faulting thread's registers. An x86-64 breakpoint
saves the next instruction pointer. Memory faults identify the first byte
that failed the guest permission check. The signal frame uses the same
stack and register validation for synchronous and queued signals.

`vfork` gives the child another reference to the parent's address space and
parks the calling thread. Other threads remain eligible to run. The child
can make changes to the shared pages and mappings until it exits or succeeds
at `execve`. Image replacement preserves the old address space for its
remaining users and installs a separate one for the new image. If the load
fails, the caller remains parked and the child can handle the error in the
shared address space. [Linux vfork(2)](https://man7.org/linux/man-pages/man2/vfork.2.html)

The process registry owns virtual PID, process-group and session membership.
Signal targets resolve within the registry of a single launch. A stopped
process keeps its blocked calls and mappings and stays out of the runnable
queue. Continuing a process restores its eligibility and records a child
event. The parent can wait for a specific PID or process group and request
stop and continuation events as well as exit status. [Linux wait(2)](https://man7.org/linux/man-pages/man2/waitpid.2.html)

The virtual resource context owns both PTY queues, the line discipline and
the terminal's owning session. A process inherits its controlling terminal
reference from its parent and can release that reference independently. The
Linux ABI shim encodes terminal attributes for ioctl. The dispatcher resolves terminal events against the
launch's session and foreground process group and uses the existing signal
queue. Closing, replacing, or releasing the last master description clears
the terminal attachment and wakes users of the slave. The virtual device
paths resolve inside the worker.
[Linux pty(7)](https://man7.org/linux/man-pages/man7/pty.7.html)

With `--tty`, the broker owns the host console modes and uses a bounded
bidirectional transport with the AppContainer worker. The explicit handle
list includes the mapping, its mutex and a wake event. The worker installs
the PTY slave as standard input, output, and error. Its dispatcher feeds
input through the existing line discipline and wakes guest reads when host
bytes or events arrive. Window changes are applied to the live PTY and
notify its foreground process group. When redirected input reaches EOF,
the worker drains committed input and then returns EOF to slave reads.
Output remains available until guest teardown.

The broker drains the PTY output while the worker is running. The transport
and guest output queue apply backpressure when full. A host terminal
disconnect closes the virtual master and uses the regular terminal
hangup path. The broker restores Windows console modes as the session ends.
[Windows console modes and virtual terminal sequences](https://learn.microsoft.com/en-us/windows/console/console-virtual-terminal-sequences)

For `execve`, the dispatcher copies the pathname and vectors from readable
guest ranges, resolves the executable in the snapshot table, and prepares
the candidate load plan, instruction index, and initial stack while the
current thread is stopped. It saves the committed pages and their protections
from the current guest reservations before loading the candidate. If the
candidate cannot be mapped, the dispatcher restores the previous mappings and
returns `ENOMEM` once the previous address space is usable. After a successful
load, the worker releases sibling thread waits and closes descriptors marked
`FD_CLOEXEC`. The same native thread enters the new image with reset guest
registers, TLS and floating-point state. The execution deadline and output
budget span all images in the guest process. [Linux execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html)

The host broker checks the output record descriptor and
length before relaying bytes to stdout or stderr. The worker sends its reply
through the inherited pipe after tearing down the guest thread. It then stops
the disposable process with Win32. The AppContainer token, Job Object, and
restricted inherited handles establish the process isolation boundary.

Native Windows x64 tests cover static musl TLS and thread synchronization,
authorized interpreter handoff, private snapshot-backed mappings, and runtime
execution from an authorized shared object. Release qualification also
requires verifying program and library digests, broader glibc workloads, and a native
Windows run with hardware virtualization disabled. The negative cases cover
rejected images, writes to executable pages, ungranted host files and network
access, and worker cleanup after a broker crash.

The Windows application resolves absolute, current-directory-relative, and
descriptor-relative paths in one guest namespace. The virtual resource context
models snapshot paths, device identity, and directory descriptors. The worker
implements character-device I/O and enumerates its PTYs under `/dev/pts`.
Each process retains a working-directory reference across execution and shares
it with its threads. Forked processes initially retain the same directory
reference and may change it independently.

With `--rw HOST_DIRECTORY`, the launch grant adds `/work` to the guest root.
The resource context owns guest descriptor numbers, offsets and reference counts.
The platform broker owns the directory handle and the file handles it opens
below that directory. The worker sees opaque tokens in place of those handles.
Open descriptions keep tokens alive across descriptor duplication and process
inheritance. The worker closes a broker token when the last reference disappears.
A workspace working-directory token retains the directory's volume and file ID.
The broker resolves that ID on demand, checks that its current path lies within
the grant, and reopens it from the granted root with the same identity. It
closes the temporary handles after each operation, allowing the working
directory and its ancestors to be renamed on the host. When the worker queries
a path, the broker returns only the name relative to the grant.
[Windows file ID lookup](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-openfilebyid)
[Windows directory handle paths](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew)
A bounded request area and two inherited events carry one request at a time.
The broker copies request bytes into its own memory, checks the operation and
paths, and opens each component against a checked directory handle before
performing host I/O. Executable images and executable file mappings come from launch snapshots.
Workspace write and truncate requests carry the caller's file-size limit.
The broker resolves append offsets against the file's current size, holds a
native file lock across capped append writes, and reports a limit violation to
the dispatcher for guest signal delivery.

The broker stores a guest symbolic link's target bytes in the same NTFS
extended attribute as its mode and ownership. Native creation installs the
record with the entry. A broker lookup reads the target through a checked
handle. The worker expands the target inside the guest namespace and uses
the same component resolver for subsequent lookups. It restarts at the guest
root for absolute targets, keeps the parent reference for relative targets,
and limits expansion to 40 links per lookup. The broker's native reparse
checks apply at every host lookup.

Hard-link creation uses the checked source file handle and the checked
destination directory handle. The broker asks NTFS for every alias of a
multiply linked file and verifies each parent directory by file ID against
the workspace root. NTFS can retain a deleted alias while a handle still
references the file. In that case the broker reopens the live names inside the
grant and compares their count with NTFS's count of non-deleted links. The
source and destination must belong to the same workspace. Linked names share
the underlying NTFS file identity, so existing
metadata and shared-page cache keys work across aliases.
[Windows link information](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/46021e52-29b1-475c-b6d3-fe5497d23277)
[Windows link counts](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/a459c580-db65-4e49-bbb5-562268ae271a)

The resource context carries file identity, mode, ownership and timestamps in
a common metadata record. The ABI shim encodes that record for `stat` and
`statx`. The launcher gives the workspace broker and worker the same guest
UID and GID through launch configuration and the read-only worker snapshot.
The broker reads mode, UID and GID from one versioned NTFS extended attribute
on the verified file or directory. Creation supplies the masked mode and
guest ownership together with the native open request. A broker serializes
metadata updates with a mutex named by the native device and file identity.
File authorization applies guest owner, group and other mode bits alongside
native access controls. Open aliases and later launches read the same
metadata from the file. Timestamp changes use the same handle lookup as
metadata queries. The worker validates both Linux
times before sending the request, and the broker applies the pair in one
native call. Guest file descriptors retain metadata rights when the host
grants them so they can update times after unlink. On NTFS, the broker
records explicit guest access times in an extended attribute on the file.
Timestamp updates and access-time reads share the per-inode metadata mutex.
Relatime decisions for tracked files use actual guest reads, mappings,
directory enumeration and symbolic link access. Windows also maintains
its native access timestamp under its own file-system policy.
[Windows file extended attributes](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_full_ea_information)
[Windows file timestamps](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_basic_info)

The worker decodes extended-attribute calls, resolves guest paths or
descriptors, and copies bounded names and values across the workspace
transport. The broker verifies the native handle, applies the guest mode
and namespace checks, and saves guest names and binary values in a versioned
NTFS extended attribute. The broker holds the per-inode mutex across each
read-modify-write. This gives hard links and open descriptors the same view
of the attributes and preserves updates across concurrent launches. Listing
uses the guest namespace rules and exposes only the stored guest names.
[Linux extended attributes](https://man7.org/linux/man-pages/man7/xattr.7.html)
[Windows extended-attribute updates](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/be0bb27a-4954-4786-80a6-947df0e82a11)

For filesystem statistics, the worker resolves the guest path or descriptor
and uses the corresponding mount. The workspace broker validates the target
handle and queries capacity and filesystem attributes through the retained
workspace root handle. The worker encodes the result in the Linux ABI. The
snapshot tree and virtual devices derive their statistics from guest state.
[Windows volume queries](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvolumeinformationfile)

The Windows worker builds the guest mount table from the snapshot root,
virtual devices and any configured workspace. It derives `/work` device and
volume information from the broker's root handle. The mount table and file
metadata share mount IDs and device numbers. The table occupies reserved
read-only files in the guest namespace and uses its own storage allowance.
[Linux mount information](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)

A private data mapping of a workspace file uses positioned reads
through the broker and independently owned pages in the worker. The worker
prepares the bytes before replacing a guest address range.

Windows reserves the runtime arena as address-space placeholders. Each
committed page can be unmapped independently, returning its slot to the arena
for fixed-address replacement. The worker still enforces each logical mapping's
permissions and its holes past EOF. When it captures a parked address space,
adjacent copies with matching permissions share a snapshot span.
[Windows placeholder allocation](https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc2)

For workspace shared mappings, the broker owns a data-only section and
retains the file handle for the mapping's lifetime. It assigns slots by file
identity and offset. The worker holds an opaque lease and maps the section's
pages into its arena with the guest mapping's permissions. Parked spaces
retain leases and restore the same page slots when scheduled. The broker
keeps the last synchronized bytes so it can write changed spans while
preserving untouched file data. Its file-size table controls the worker's
EOF faults and retries after file growth. Anonymous shared mappings use an
unnamed data section owned by the worker. Forked address spaces retain that
section and restore views with their own mapping protections.
[Windows mapped views](https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile3)

The dispatcher identifies a shared futex by the backing object and its byte
offset. It orders matching waiters across guest address spaces and keeps the
backing alive while a thread waits, including after its mapping is removed.
Address-space-local futexes use the identity of the address space that
supplied the guest address. The dispatcher validates both keys and completes
any requested comparison before waking or moving waiters. A moved waiter
retains its deadline, bitset, and wait order, and holds the destination
backing if the key refers to shared memory.
[Linux futex(2)](https://man7.org/linux/man-pages/man2/futex.2.html)

For `FUTEX_WAKE_OP`, the adapter validates both addresses and resolves their
keys before changing memory. The Windows worker uses a native 32-bit atomic
compare-exchange on the backing word. The K dispatcher evaluates the comparison
against the observed value and selects waiters on each key before it resumes
any guest execution.
[Linux FUTEX_WAKE_OP(2const)](https://man7.org/linux/man-pages/man2/FUTEX_WAKE_OP.2const.html)

For `futex_waitv`, the adapter validates every record and compares each guest
word before parking the thread. The execution session owns the registrations.
They keep their original indices when a process is parked or a key is moved.
A wake marks matching registrations until the syscall finishes, so one
operation can count several matches. Completing the wait releases every
registration, including those with a shared backing lease.
[Linux futex_waitv(2)](https://man7.org/linux/man-pages/man2/futex_waitv.2.html)

The standalone futex calls use the same queue operations. The adapter checks
the flags and 32-bit input fields, then resolves the backing keys before
changing a queue. Both wait formats share the absolute clock decoder. A
parked thread records which syscall to replay after a restartable signal.

PI locks record the owner thread ID on each blocked waiter. The guest scheduler
computes effective priorities from the live wait dependencies before selecting
a runnable thread. Linux uses its single guest thread group and Windows
includes the parked guest processes. Removing a waiter or transferring the
lock removes or redirects its contribution at the next selection. The futex
adapter changes the guest word before waking the successor.

A PI condition wait retains the backing identity of both the condition word
and its intended mutex. The compare-and-requeue operation checks the
condition word and the waiter's target before updating ownership. If the
mutex has an owner, the domain registers a lock dependency with a new queue
position and the original deadline. If the mutex is idle, the adapter writes
the new owner before completing the condition wait.

Thread scheduling stores the policy and static priority independently of the
ready queue position. On Windows, a session-wide sequence orders ready
threads of equal effective priority across guest address spaces. A block
removes the ready position, a wake or yield appends the thread at its
priority, and higher-priority preemption preserves its position. The
dispatcher tracks the remaining round-robin interval across guest resumes
and checkpoints. Slice expiration and earlier wait deadlines both trigger
selection.

Both dispatchers expose CPU 0 in NUMA node 0 because they schedule one
guest thread at a time. The CPU placement adapter intersects guest affinity
requests with that topology. The scheduling adapter translates legacy and
versioned Linux records into the same thread parameters.

The launch policy supplies hard ceilings for increasing ordinary and real-time
priorities. Each guest process holds the mutable soft and hard limits. All
its threads share these values, and a new guest process inherits a copy.
Permission checks use the target process's soft limits before changing thread
attributes. The controller applies those changes to guest scheduling state.

Deadline reservations belong to individual guest threads. The dispatcher sums
live reservations across guest address spaces before applying an update.
The deadline scheduler uses absolute deadlines to order runnable threads,
charges each thread's execution against its reservation, and replenishes
eligible budgets at period boundaries. A depleted thread is omitted from
the ready set until replenishment. Windows uses instruction checkpoints and
Linux uses trace stops to hand control back to the scheduler.

Deadline bandwidth reclaiming uses the active reservation total for the
virtual CPU. The zero-lag time records when a blocked thread's bandwidth may
be reclaimed. The dispatchers recompute the debit rate when a reservation
becomes inactive or runnable again. Fractional charges carry across execution
checkpoints.

For fair scheduling requests, the domain tracks virtual service and a virtual
deadline per runnable thread. Nice values scale the rate at which virtual
service accrues, and the requested slice sets the deadline. A runnable thread
eligible by its virtual service competes by deadline. A batch or idle thread
waking from a wait leaves an ordinary thread's active slice in place. A normal
or batch thread can preempt an idle thread. On Linux the controller samples the
tracee's CPU runtime when the host exposes it. On Windows the dispatcher
accounts elapsed time between resumes and instruction checkpoints.

## Platform qualification

The transport controls guest entry, syscall stops, checked memory access,
execution limits and teardown. A new transport must establish those controls
before it shares Knix's Linux compatibility profile. Each new host exercises
the original positive fixtures and the denied-resource and crash cases.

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
K converts the deadline budget to counter ticks during guest preparation.
K masks interrupts, claims the executing CPU's
secure timer and programs the deadline. The native interrupt handler uses the
continuation address published to its CPU's slot. An interrupt from S-EL0
redirects execution to that fixed read-execute page. Its SVC returns through
the Knix handler, which checks the hardware counter and unwinds the expired
guest. Interrupts during S-EL1 leave the kernel stack intact. K disarms the
timer, releases the slot and restores the caller's interrupt state as the first
steps of completion. It then clears the saved guest VFP state and tears down
the guest mappings.

The K verifier calls OpenSSL 3 through its native ABI for certificate and CRL
parsing, chain verification, and signature verification. K checks the pinned
root and revocation policy and returns typed VCEK claims to the admission
context. DER inputs must be consumed completely by the parser.
[OpenSSL DER decoder](https://docs.openssl.org/3.0/man3/d2i_X509/)

The K admission policy checks the hardware identity,
guest policy, reported TCB and expected launch measurement. A deployment needs
measured boot artifacts that bind the Knix runner and workload configuration
to the accepted launch. The verifier accepts reports and reference measurements
provided by the deployment.

| Planned environment | First platform-specific qualification |
| --- | --- |
| Windows user mode | On an x64 Windows host with hardware virtualization disabled, launch an admitted ELF and verify syscall dispatch, denied host resources, and job teardown after host controller exit. |
| OP-TEE | Verify the guest can access only its private mappings and explicitly shared buffers on a physical TrustZone board. |
| Offline SEV-SNP verifier | Replay independently supplied signed evidence and verify signature, challenge, measurement and policy checks. |

The release decision also requires a review independent of implementation
and performance measurements on native hardware. GitHub Actions CI continuously
verifies the portable domain/ELF/architecture contracts (100% `src/domain/`
module coverage), Linux x86-64 and AArch64 integration & musl parity suites
under `knix`, offline SEV-SNP report + signed CRL revocation checks, OP-TEE
TA + AArch64 runner cross-compilation, and native Windows 2025 AppContainer
admission, runtime parity, and benchmark suites.
