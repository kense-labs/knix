import slice_pool;
import domain.resources.virtual_files;
import application.credential_store;
import application.file_calls;
import application.thread_calls;
import application.windows_address_spaces;
import application.windows_child_waits;
import application.windows_code;
import application.windows_cpu_time;
import application.windows_event_fds;
import application.windows_event_polls;
import application.windows_instructions;
import application.windows_io;
import application.windows_net;
import application.windows_parity;
import application.windows_readiness;
import application.windows_ready_sources;
import shim.linux_x86_64.readiness;
import application.windows_signals;
import application.windows_signal_fds;
import application.windows_shared_memory;
import application.windows_sockets;
import application.windows_terminal_bridge;
import application.windows_terminals;
import application.windows_space;
import application.windows_threads;
import application.windows_time;
import application.windows_timer_fds;
import application.windows_timers;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.cpu_time;
import domain.execution.deadline_scheduling;
import domain.execution.fair_scheduling;
import domain.execution.futex_priority;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.scheduling;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.timers;
import domain.policy.credentials;
import domain.policy.identity;
import domain.resources.descriptor_table;
import domain.resources.event_polls;
import domain.resources.file_locks;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_clock;
import shim.linux_x86_64.process;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_processes;
namespace shared = knix_windows_shared_memory;
namespace process_abi = knix_process_abi;

let FUTEX_THREAD_SLOTS: i64 = knix_execution::PROCESS_LIMIT * knix_execution::THREAD_LIMIT;

root struct Session {
    workspace: knix_workspace_files::Mount = knix_workspace_files::Mount {},
    backings: shared::Backings = shared::Backings {},
    next_futex_order: u64 = 1,
    async_sockets: bool = false,
    realtime_scheduling: bool = false,
    realtime_queue: knix_execution::RunQueue = knix_execution::RunQueue {},
    realtime_check_at: i64 = 0,
    deadline_enabled: bool = false,
    deadline_granted: bool = false,
    deadline_active_bandwidth: u64 = 0,
    deadline_check_ns: i64 = knix_execution::DEADLINE_CLOCK_LIMIT,
    fair_enabled: bool = false,
    fair_floor: i64 = 0,
    priority_locks: bool = false,
    table: knix_resources::DescriptorTable = knix_resources::DescriptorTable {},
    deadline: i64 = 0,
    timeout_ms: i64 = 4000,
    output_limit: u64 = 4 * 1024 * 1024,
    used: u64 = 0,
    initial_cwd: knix_resources::PathEntry = knix_resources::PathEntry { .Directory, 0 },
    initial_exe: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH],
    initial_exe_len: i64 = 0,
    processes: knix_execution::ProcessRegistry = knix_execution::ProcessRegistry {},
    active: i64 = 0,
    spaces: knix_windows_address_spaces::Spaces = knix_windows_address_spaces::Spaces {},
    switch_at: i64 = 0,
    event_polls: knix_event_polls::EventPolls = knix_event_polls::EventPolls {},
    terminal: knix_windows_terminal_bridge::Terminal = knix_windows_terminal_bridge::Terminal {},
    cpu_meter: knix_windows_cpu::Meter = knix_windows_cpu::Meter {},
    timer_wake: i64 = knix_timers::MAX_INTERVAL,
    timer_descriptors: knix_windows_timer_fds::Timers = knix_windows_timer_fds::Timers {},
    groups: knix_credential_store::GroupStore = knix_credential_store::GroupStore {},
    memfds: knix_windows_parity::MemFds = knix_windows_parity::MemFds {},
    locks: knix_file_locks::FileLockTable = knix_file_locks::FileLockTable {},
    worker_net: knix_windows_net::WorkerNet = knix_windows_net::WorkerNet {},
    futex_vectors: knix_execution::FutexVectorStorage = knix_execution::FutexVectorStorage {},
}

struct Process {
    cwd: knix_resources::PathEntry = knix_resources::PathEntry { .Directory, 0 },
    mask: u32 = knix_policy::INITIAL_UMASK,
    state: knix_windows_instructions::State = knix_windows_instructions::State {},
    threads: knix_windows_threads::Threads = knix_windows_threads::Threads {},
    credentials: knix_policy::Credentials[knix_execution::THREAD_LIMIT] =
        [knix_policy::Credentials {}; knix_execution::THREAD_LIMIT],
    slot: i64 = 0,
    quantum_end: i64 = 0,
    signals: knix_execution::SignalState = knix_execution::SignalState {},
    shared_signals: knix_execution::SignalState = knix_execution::SignalState {},
    actions: knix_execution::SignalActions = knix_execution::SignalActions {},
    signal_arrivals: u64 = 0,
    waits: knix_windows_child_waits::Request[knix_execution::THREAD_LIMIT] =
        [knix_windows_child_waits::Request {}; knix_execution::THREAD_LIMIT],
    readiness: knix_windows_readiness::Request[knix_execution::THREAD_LIMIT] =
        [knix_windows_readiness::Request {}; knix_execution::THREAD_LIMIT],
    socket_waits: i64[knix_execution::THREAD_LIMIT] = [-1; knix_execution::THREAD_LIMIT],
    lock_waits: knix_file_locks::LockWait[knix_execution::THREAD_LIMIT] =
        [knix_file_locks::LockWait {}; knix_execution::THREAD_LIMIT],
    timers: knix_timers::Timers = knix_timers::Timers {},
    comm: u8[16] = [0; 16],
    exe: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH],
    exe_len: i64 = 0,
}

fn set_exe(process: Process&, path: const u8[:]) {
    process.exe_len = min(path.len, process.exe.len);
    for i in process.exe_len { process.exe[i] = path[i]; }
    var base: i64 = 0;
    for i in path.len {
        if path[i] == 47 || path[i] == 92 { base = i + 1; }
    }
    for i in 16 { process.comm[i] = 0; }
    let name = path[base..];
    for i in min(name.len, 15) { process.comm[i] = name[i]; }
}

struct ParkedProcess {
    process: Process = Process {},
    descriptors: knix_resources::DescriptorBindings = knix_resources::DescriptorBindings {},
    io_entries: knix_windows_io::IoRequest[knix_execution::THREAD_LIMIT] =
        [knix_windows_io::IoRequest {}; knix_execution::THREAD_LIMIT],
    io_vectors: knix_windows_io::WriteSpan[:] = default<knix_windows_io::WriteSpan[:]>(),
    io_count: i64 = 0,
    child_tid_address: u64 = 0,
}

struct Trap {
    context: u64 = 0,
    address: u64 = 0,
    error: u64 = 0,
    registers: u64[knix_windows_gate::REGISTER_WORDS] = [0; knix_windows_gate::REGISTER_WORDS],
    flags: u64 = 0,
    syscall: bool = false,
    parked: bool = false,
    departed: bool = false,
    status: knix_execution::ProcessExit = knix_execution::ProcessExit {},
}

let PROCESS_QUANTUM_MS: i64 = 100;
fn process_clone_flags(flags: u64) -> bool {
    let allowed = knix_threads::SHARE_VM | knix_threads::VFORK | knix_threads::PARENT_SET |
                  knix_threads::CHILD_SET | knix_threads::CHILD_CLEAR | knix_threads::SET_TLS | knix_threads::CLEAR_SIGHAND |
                  process_abi::CLONE_PIDFD;
    return (flags & ~allowed) == 0 &&
           ((flags & knix_threads::SHARE_VM) == 0 || (flags & knix_threads::VFORK) != 0);
}

fn validate_clone_pidfd(memory: const knix_execution::GuestMemory&, request: knix_threads::CloneRequest) -> i64 {
    if (request.flags & process_abi::CLONE_PIDFD) == 0 { return 0; }
    if (request.flags & knix_threads::DETACHED) != 0 ||
       ((request.flags & knix_threads::PARENT_SET) != 0 && request.parent_tid == request.pidfd) {
        return knix_abi::ERR_INVAL;
    }
    return if knix_threads::writable(memory, request.pidfd, 4) { 0 } else { knix_abi::ERR_FAULT };
}

fn validate_thread_clone(memory: const knix_execution::GuestMemory&, request: knix_threads::CloneRequest) -> i64 {
    var thread = request;
    thread.flags &= ~process_abi::CLONE_PIDFD;
    let status = knix_threads::validate_clone(memory, thread);
    return if status == 0 { validate_clone_pidfd(memory, request) } else { status };
}

fn decode_clone(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                frame: const u64[:]) -> knix_threads::CloneRequest, i64, bool {
    let operation = frame[0];
    if operation == knix_abi::SYS_FORK { return knix_threads::CloneRequest {}, 0, true; }
    if operation == knix_abi::SYS_VFORK {
        return knix_threads::CloneRequest { flags: knix_threads::SHARE_VM | knix_threads::VFORK }, 0, true;
    }
    if operation == knix_abi::SYS_CLONE {
        let request = knix_threads::CloneRequest { frame[1] & ~255, frame[2], frame[3], frame[4], frame[5], frame[3] };
        let signal = frame[1] & 255;
        if signal == 0 { return request, validate_thread_clone(memory, request), false; }
        if signal != knix_execution::SIG_CHILD || !process_clone_flags(request.flags) ||
           (request.flags & knix_threads::CLEAR_SIGHAND) != 0 { return request, knix_abi::ERR_INVAL, true; }
        return request, validate_clone_pidfd(memory, request), true;
    }
    let read = fn[code: const knix_x64_code::CodeMap&](address: u64, bytes: u8[:]) -> i64 {
        knix_windows_code::read(code, address, bytes);
        return bytes.len;
    };
    let args, status = knix_threads::read_clone3(memory, frame[1], frame[2], read);
    if status < 0 { return knix_threads::CloneRequest {}, status, false; }
    if args.exit_signal == 0 {
        let request, decoded = knix_threads::thread_clone3(args);
        let valid = if decoded == 0 { validate_thread_clone(memory, request) } else { decoded };
        return request, valid, false;
    }
    let stack, valid = knix_threads::stack_pointer(args);
    if args.exit_signal != knix_execution::SIG_CHILD || !process_clone_flags(args.flags) || !valid ||
       args.set_tid != 0 || args.set_tid_size != 0 || args.cgroup != 0 {
        return knix_threads::CloneRequest {}, knix_abi::ERR_INVAL, true;
    }
    let request = knix_threads::CloneRequest { args.flags, stack, args.parent_tid, args.child_tid, args.tls, args.pidfd };
    return request, validate_clone_pidfd(memory, request), true;
}

fn open_pidfd(table: knix_resources::DescriptorTable&, pid: i32, flags: u64, state: knix_resources::PidFdState = .Running) -> i64 {
    let fd = knix_resources::open_resource(table, .PidFd, pid, true, 2 | flags);
    if fd < 0 { return knix_io::fd_result(fd); }
    table.descriptions[table.entries[fd]].pid_state = state;
    return fd;
}

fn save_process(bank: ParkedProcess&, process: const Process&, session: const Session&,
                requests: knix_windows_io::IoRequests&, vectors: slice_pool<knix_windows_io::WriteSpan>&) {
    bank.process = process;
    bank.descriptors = knix_resources::bindings(session.table);
    bank.io_entries = requests.entries;
    bank.io_count = requests.active;
    if requests.active != 0 { bank.io_vectors = vectors.alloc_copy(requests.vectors[..]); }
}

fn load_process(bank: ParkedProcess&, process: Process&, session: Session&, requests: knix_windows_io::IoRequests&,
                vectors: slice_pool<knix_windows_io::WriteSpan>&) {
    process = bank.process;
    process.threads.saved[process.slot].signals = process.signals;
    knix_resources::activate_bindings(session.table, bank.descriptors);
    session.table.allocation_limit = session.processes.entries[session.active].limits.open_files.soft as i64;
    requests.entries = bank.io_entries;
    requests.active = bank.io_count;
    requests.vectors.clear();
    requests.vectors.append(bank.io_vectors);
    vectors.free_slice(bank.io_vectors);
    bank.io_vectors = default<knix_windows_io::WriteSpan[:]>();
    if bank.child_tid_address != 0 {
        let memory: const knix_execution::GuestMemory& = session.spaces.entries[session.spaces.active].memory;
        if knix_threads::writable(memory, bank.child_tid_address, 4) {
            let tid = session.processes.entries[session.active].pid as u64;
            knix_win::copy_native_words(bank.child_tid_address, tid, 4);
        }
        bank.child_tid_address = 0;
    }
}

fn fork_process(trap: const Trap&, process: const Process&, session: Session&, bank: ParkedProcess&,
                child: i64, mappings: const knix_windows_space::Mappings&, code: knix_x64_code::CodeMap&,
                codes: slice_pool<u8>&, request: knix_threads::CloneRequest) -> i64, bool {
    let current_space = session.spaces.active;
    let shared_vm = (request.flags & knix_threads::SHARE_VM) != 0;
    let child_space = if shared_vm { current_space } else { knix_execution::unused_address_space(session.processes) };
    if child_space < 0 { return knix_abi::ERR_AGAIN, true; }
    let memory: const knix_execution::GuestMemory& = session.spaces.entries[current_space].memory;
    if ((request.flags & knix_threads::PARENT_SET) != 0 && !knix_threads::writable(memory, request.parent_tid, 4)) ||
       ((request.flags & (knix_threads::CHILD_SET | knix_threads::CHILD_CLEAR)) != 0 &&
        !knix_threads::writable(memory, request.child_tid, 4)) ||
       ((request.flags & knix_threads::SET_TLS) != 0 && request.tls != 0 && !knix_threads::writable(memory, request.tls, 1)) ||
       (request.stack_pointer != 0 && !knix_threads::writable(memory, request.stack_pointer - 1, 1)) {
        return knix_abi::ERR_FAULT, true;
    }
    if !knix_windows_code::enable_time_slicing(code) { return 0, false; }
    var pidfd = knix_resources::INVALID_FD;
    if (request.flags & process_abi::CLONE_PIDFD) != 0 {
        pidfd = open_pidfd(session.table, session.processes.next_id, 0);
        if pidfd < 0 { return pidfd, true; }
    }
    if !shared_vm {
        let captured, consistent = knix_windows_address_spaces::copy_space(session.spaces, child_space, mappings, code, codes);
        if !captured {
            if pidfd >= 0 { knix_resources::close_descriptor(session.table, knix_resources::GuestFd { pidfd }); }
            return knix_abi::ERR_NOMEM, consistent;
        }
    }
    bank = ParkedProcess {};
    let tid = process.threads.group.entries[process.slot].id;
    let caller = if (request.flags & knix_threads::VFORK) != 0 { tid } else { 0 };
    let pid = knix_execution::add_child(session.processes, session.active, child, child_space, caller, tid);
    let signal_state = knix_execution::SignalState { blocked: process.signals.blocked, stack: process.signals.stack };
    bank.process = Process { cwd: process.cwd, mask: process.mask, signals: signal_state, actions: process.actions,
                             comm: process.comm, exe: process.exe, exe_len: process.exe_len };
    bank.process.credentials[0] = process.credentials[process.slot];
    knix_credential_store::retain_groups(session.groups, bank.process.credentials[0].supplementary);
    if process.cwd.kind == .WorkspaceDirectory {
        knix_workspace_files::hold_directory(session.workspace, process.cwd.resource as u64);
    }
    if (request.flags & knix_threads::CLEAR_SIGHAND) != 0 { knix_execution::reset_for_exec(bank.process.actions); }
    bank.process.threads.group.next_id = pid;
    let clear = if (request.flags & knix_threads::CHILD_CLEAR) != 0 { request.child_tid } else { 0 };
    knix_execution::add_thread(bank.process.threads.group, 0, 0, clear);
    bank.process.threads.group.entries[0].scheduling =
        knix_execution::child_scheduling(process.threads.group.entries[process.slot].scheduling);
    let child_thread: knix_windows_threads::SavedThread& = bank.process.threads.saved[0];
    knix_windows_threads::save(child_thread, trap.registers[..], trap.flags, trap.context, process.state, signal_state);
    if request.stack_pointer != 0 { child_thread.state.stack_pointer = request.stack_pointer; }
    if (request.flags & knix_threads::SET_TLS) != 0 { child_thread.state.fs_base = request.tls; }
    let ip = trap.address + 2;
    child_thread.registers[knix_windows_gate::RAX] = 0;
    child_thread.registers[knix_windows_gate::RIP] = ip;
    child_thread.registers[knix_windows_gate::RCX] = ip;
    child_thread.registers[knix_windows_gate::R11] = trap.flags;
    bank.descriptors = knix_resources::inherit_bindings(session.table, pidfd);
    if (request.flags & knix_threads::CHILD_SET) != 0 { bank.child_tid_address = request.child_tid; }
    if pidfd >= 0 {
        let descriptor = pidfd as u64;
        knix_win::copy_native_words(request.pidfd, descriptor, 4);
    }
    if (request.flags & knix_threads::PARENT_SET) != 0 {
        let tid = pid as u64;
        knix_win::copy_native_words(request.parent_tid, tid, 4);
    }
    return pid, true;
}

fn wait_child(session: Session&, memory: const knix_execution::GuestMemory&, request: knix_windows_child_waits::Request) -> i64 {
    let parent = session.processes.entries[session.active].pid;
    return knix_windows_child_waits::finish(session.processes, session.table, memory, parent,
                                             session.workspace.identity.uid, request);
}

fn start_readiness(process: Process&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                   session: Session&, pipes: const knix_pipes::Pipes&,
                   terminals: const knix_terminals::Terminals&, sockets: const knix_unix_sockets::UnixSockets&,
                   operation: u64, arguments: const u64[:]) -> i64 {
    let request: knix_windows_readiness::Request& = process.readiness[process.slot];
    let now = knix_windows_threads::monotonic_ms();
    let status = knix_windows_readiness::prepare(request, memory, code, session.table, operation, arguments, now);
    if status != 0 {
        request.kind = .None;
        return status;
    }
    if request.kind == .EventPoll { knix_resources::retain_description(session.table, request.event_poll); }
    if request.use_mask {
        request.previous_mask = process.signals.blocked;
        process.signals.blocked = request.mask;
    }
    return resume_readiness(process, memory, session, pipes, terminals, sockets, now);
}

fn abandon_readiness(request: knix_windows_readiness::Request&, table: knix_resources::DescriptorTable&) {
    if request.kind == .EventPoll { knix_resources::release_description(table, request.event_poll); }
    request.kind = .None;
}

fn resume_readiness(process: Process&, memory: const knix_execution::GuestMemory&, session: Session&,
                    pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                    sockets: const knix_unix_sockets::UnixSockets&, now: i64) -> i64 {
    knix_windows_net::refresh_poll(session.worker_net, session.workspace.link);
    let request: knix_windows_readiness::Request& = process.readiness[process.slot];
    let interrupted = knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions) != 0;
    let pending = knix_execution::pending_mask(process.signals) | knix_execution::pending_mask(process.shared_signals);
    let result = knix_windows_readiness::resolve(request, memory, session.table, pipes, terminals, sockets, session.event_polls,
                                                pending, now, interrupted, session.worker_net.poll_events[..]);
    if result == knix_windows_readiness::WAIT { return result; }
    if request.use_mask {
        if result == knix_abi::ERR_INTR {
            // Select the handler with the temporary mask and restore the original through the signal frame.
            process.signals.saved_mask = request.previous_mask;
            process.signals.restore_saved_mask = true;
        } else { process.signals.blocked = request.previous_mask; }
    }
    abandon_readiness(request, session.table);
    return result;
}

fn ready_threads(process: Process&, session: const Session&, pid: i32, entries: const knix_windows_io::IoRequest[:],
                 descriptors: const i64[:],
                 pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                 sockets: const knix_unix_sockets::UnixSockets&, sock_rt: const knix_windows_sockets::SocketRuntime&,
                 now: i64, wall: i64, wake: i64&, ranks: const knix_execution::PriorityThread[:],
                 queue: knix_execution::RunQueue&) -> u64 {
    let group: knix_execution::ThreadGroup& = process.threads.group;
    var ready: bool[knix_execution::THREAD_LIMIT] = [false; knix_execution::THREAD_LIMIT];
    for i in knix_execution::THREAD_LIMIT {
        let entry = group.entries[i];
        if entry.id == 0 || knix_execution::awaiting_vfork(session.processes, entry.id) { continue; }
        let signals: const knix_execution::SignalState& = if i == process.slot { process.signals } else { process.threads.saved[i].signals };
        if signals.suspended {
            ready[i] = knix_windows_signals::interrupting(signals, process.shared_signals, process.actions) != 0;
            continue;
        }
        if entry.signal_wait.active {
            ready[i] = knix_windows_signals::wait_ready(entry.signal_wait, signals, process.shared_signals, process.actions, now, wake);
            continue;
        }
        if entry.wait.order != 0 {
            if entry.wait.expires >= 0 {
                let deadline = if entry.wait.realtime {
                    now + min(entry.wait.expires - wall, knix_windows_time::ADJUSTABLE_CLOCK_RECHECK_MS)
                } else { entry.wait.expires };
                if deadline < wake { wake = deadline; }
            }
            continue;
        }
        let request = process.waits[i];
        let watch: const knix_windows_readiness::Request& = process.readiness[i];
        if entry.clock_wait.deadline_ns >= 0 {
            ready[i] = knix_windows_time::ready(entry.clock_wait, now, wake);
        } else if watch.kind != .None {
            let pending = knix_execution::pending_mask(signals) | knix_execution::pending_mask(process.shared_signals);
            ready[i] = knix_windows_readiness::ready(watch, descriptors, session.table, pipes, terminals, sockets,
                                                     session.event_polls, pending, now, wake, session.worker_net.poll_events[..]);
            if !ready[i] && session.worker_net.has_active && now + 4 < wake { wake = now + 4; }
        } else if process.socket_waits[i] >= 0 {
            ready[i] = knix_windows_sockets::wait_ready(sock_rt, process.socket_waits[i], session.table, sockets, now, wake);
        } else if process.lock_waits[i].active {
            ready[i] = knix_file_locks::can_acquire_wait(session.locks, process.lock_waits[i]);
        } else if request.target.kind == .None {
            let io = entries[i];
            if io.description < 0 { ready[i] = true; }
            else {
                let file = session.table.descriptions[io.description];
                if file.kind == .SignalFd {
                    let pending = knix_execution::pending_mask(signals) | knix_execution::pending_mask(process.shared_signals);
                    ready[i] = (file.signal_mask & pending) != 0;
                } else if file.kind == .EventCounter {
                    ready[i] = knix_windows_event_fds::ready(io, file);
                } else if file.kind == .TimerFd {
                    ready[i] = file.timer_ready;
                } else {
                    ready[i] = knix_windows_io::ready(io, session.table, pipes, terminals, now, wake);
                    if !ready[i] {
                        let number = terminal_job_number(session, terminals, pid, file, io.operation, 0);
                        ready[i] = terminal_job_status(session.processes, pid, process.actions, signals.blocked, number) != 0;
                    }
                }
            }
        } else {
            let child, event, exists = knix_windows_child_waits::find(session.processes, pid, request);
            ready[i] = child >= 0 || !exists;
        }
        if !ready[i] {
            ready[i] = knix_windows_signals::interrupting(signals, process.shared_signals, process.actions) != 0;
        }
    }
    var mask: u64 = 0;
    for index in knix_execution::THREAD_LIMIT {
        if ready[index] { mask |= (1 as u64) << index; }
        if session.realtime_scheduling {
            knix_execution::observe_runnable(queue, group.entries[index].run_position, ranks[index].effective,
                                             ready[index] && ranks[index].deadline_source < 0);
        }
    }
    return mask;
}

fn snapshot_priorities(processes: const knix_execution::ProcessRegistry&, active: i64,
                       group: const knix_execution::ThreadGroup&, banks: const ParkedProcess[:],
                       ranks: knix_execution::PriorityThread[:], now: i64) {
    for slot in knix_execution::PROCESS_LIMIT {
        let offset = slot * knix_execution::THREAD_LIMIT;
        let entries = ranks[offset..offset + knix_execution::THREAD_LIMIT];
        let process = processes.entries[slot];
        if process.pid == 0 || process.exited {
            for index in entries.len { entries[index] = knix_execution::PriorityThread {}; }
        } else {
            let threads: const knix_execution::ThreadGroup& =
                if slot == active { group } else { banks[slot].process.threads.group };
            knix_execution::snapshot_priority(threads, entries, now);
        }
    }
}

fn priority_waiting(processes: const knix_execution::ProcessRegistry&, active: i64,
                    group: const knix_execution::ThreadGroup&, banks: const ParkedProcess[:],
                    key: knix_execution::FutexKey) -> bool {
    for slot in knix_execution::PROCESS_LIMIT {
        let process = processes.entries[slot];
        if process.pid == 0 || process.exited { continue; }
        let threads: const knix_execution::ThreadGroup& = if slot == active { group } else { banks[slot].process.threads.group };
        if knix_execution::has_priority_waiter(threads, key) { return true; }
    }
    return false;
}

fn handoff_priority(processes: const knix_execution::ProcessRegistry&, active: i64,
                    group: knix_execution::ThreadGroup&, banks: ParkedProcess[:],
                    key: knix_execution::FutexKey, successor: i32, status: i64 = 0) {
    for slot in knix_execution::PROCESS_LIMIT {
        let process = processes.entries[slot];
        if process.pid == 0 || process.exited { continue; }
        let threads: knix_execution::ThreadGroup& = if slot == active { group } else { banks[slot].process.threads.group };
        knix_execution::handoff_priority_wait(threads, key, successor, status);
    }
}

// F_SETOWN and O_ASYNC belong to the open description, including copies
// inherited across fork. Only Unix sockets have local peer transitions.
fn socket_owner(session: Session&, process: const Process&, banks: const ParkedProcess[:],
                number: u64, command: u64, argument: u64) -> i64 {
    let fd = knix_resources::GuestFd { (number & 0xffffffff) as i64 };
    let index = knix_resources::slot(session.table, fd);
    if index < 0 { return knix_abi::ERR_BADF; }
    if session.table.descriptions[index].kind != .UnixSocket { return knix_abi::ERR_INVAL; }
    if command == 9 { return session.table.descriptions[index].async_pid; }
    if (argument & 0xffffffff) > 0x7fffffff { return knix_abi::ERR_INVAL; }
    let pid = (argument & 0xffffffff) as i32;
    if pid != 0 && process_slot(session, process, banks, pid) < 0 { return knix_abi::ERR_SRCH; }
    session.table.descriptions[index].async_pid = pid;
    session.table.descriptions[index].async_ready = 0;
    if pid != 0 { session.async_sockets = true; }
    return 0;
}

fn notify_async_sockets(session: Session&, process: Process&, banks: ParkedProcess[:],
                        pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                        sockets: const knix_unix_sockets::UnixSockets&) {
    session.async_sockets = false;
    for index in knix_resources::FD_LIMIT {
        let file = session.table.descriptions[index];
        if file.references == 0 || file.async_pid == 0 || file.kind != .UnixSocket { continue; }
        session.async_sockets = true;
        let events = knix_windows_ready_sources::events(session.table, pipes, terminals, sockets, session.event_polls, index);
        let ready = events & (knix_ready_abi::POLLIN | knix_ready_abi::POLLHUP | knix_ready_abi::POLLERR);
        session.table.descriptions[index].async_ready = ready;
        if (file.status_flags & 0x2000) == 0 || (ready & ~file.async_ready) == 0 { continue; }
        let owner = process_slot(session, process, banks, file.async_pid);
        if owner >= 0 {
            let _ = send_signal(session, process, banks, owner, 0, knix_execution::PendingSignal { number: 29 });
        }
    }
}

fn refresh_event_polls(session: Session&, process: const Process&, banks: const ParkedProcess[:],
                       pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                       sockets: const knix_unix_sockets::UnixSockets&) {
    if session.event_polls.registrations.len > 0 && session.worker_net.has_active {
        knix_windows_net::refresh_poll(session.worker_net, session.workspace.link);
    }
    var signals: knix_windows_event_polls::SignalPoll[..knix_execution::PROCESS_LIMIT] = [];
    for watch in session.event_polls.registrations {
        if watch.signal_group == 0 { continue; }
        // Only calculate signal readiness when an event set has a signal descriptor.
        for entry, index in session.processes.entries {
            if entry.pid == 0 || entry.exited { continue; }
            let owner: const Process& = if index == session.active { process } else { banks[index].process };
            signals.push(knix_windows_event_polls::SignalPoll { entry.pid, owner.signal_arrivals });
        }
        break;
    }
    knix_windows_event_polls::refresh(session.event_polls, session.table, pipes, terminals, sockets, signals[..],
                                      session.worker_net.poll_events[..], session.worker_net.poll_gen[..]);
}

fn service_terminal(session: Session&, process: Process&, banks: ParkedProcess[:],
                    pipes: const knix_pipes::Pipes&, terminals: knix_terminals::Terminals&,
                    sockets: const knix_unix_sockets::UnixSockets&, now: i64) -> bool {
    if session.terminal.master < 0 { return true; }
    let transferred, disconnected, event = knix_windows_terminal_bridge::transfer(session.terminal, terminals);
    if !transferred { return false; }
    session.terminal.next_transfer = now + 8;
    if disconnected {
        knix_resources::release_description(session.table, session.terminal.master);
        session.terminal.master = -1;
        reap_terminals(terminals, session, process, banks);
    } else { terminal_event(session, process, banks, event); }
    refresh_event_polls(session, process, banks, pipes, terminals, sockets);
    return true;
}

fn native_timeout(now: i64, deadline: i64) -> u32 {
    let remaining = if deadline > now { deadline - now } else { 0 };
    return (if remaining <= 0xfffffffe { remaining } else { 0xfffffffe }) as u32;
}

fn complete_signal_wait(process: Process&, session: Session&, memory: const knix_execution::GuestMemory&) -> i64 {
    let wait: knix_execution::SignalWait& = process.threads.group.entries[process.slot].signal_wait;
    let alarm_pending = process.timers.real_waiting;
    let result = knix_windows_signals::finish_wait(memory, wait, process.signals, process.shared_signals, process.actions, process.timers);
    if alarm_pending && !process.timers.real_waiting { session.timer_wake = 0; }
    if result != knix_windows_time::WAIT { wait = knix_execution::SignalWait {}; }
    return result;
}

fn resume_signal_read(process: Process&, session: Session&, requests: knix_windows_io::IoRequests&,
                      memory: const knix_execution::GuestMemory&, initial: bool = false) -> i64 {
    let description = requests.entries[process.slot].description;
    let alarm_pending = process.timers.real_waiting;
    let result = knix_windows_signal_fds::read(requests, process.slot, memory, session.table.descriptions[description],
                                              process.signals, process.shared_signals, process.actions, process.timers, initial);
    if alarm_pending && !process.timers.real_waiting { session.timer_wake = 0; }
    if result != knix_windows_io::WAIT { knix_windows_io::finish(requests, process.slot, session.table); }
    return result;
}

fn select_process(gate: const knix_windows_gate::Gate&, session: Session&, process: Process&,
                  banks: ParkedProcess[:], requests: const knix_windows_io::IoRequests&,
                  pipes: const knix_pipes::Pipes&, terminals: knix_terminals::Terminals&,
                  sockets: const knix_unix_sockets::UnixSockets&, sock_rt: const knix_windows_sockets::SocketRuntime&,
                  rotate: bool) -> i64, i64, i64 {
    let first = session.active + (if rotate { 1 } else { 0 });
    var ranks: knix_execution::PriorityThread[FUTEX_THREAD_SLOTS] = [knix_execution::PriorityThread {}; FUTEX_THREAD_SLOTS];
    while true {
        let now = knix_windows_threads::monotonic_ms();
        if now >= session.deadline { return -1, -1, 124; }
        if service_timers(session, process, banks, now) { refresh_event_polls(session, process, banks, pipes, terminals, sockets); }
        if session.worker_net.has_active {
            knix_windows_net::refresh_poll(session.worker_net, session.workspace.link);
            if session.event_polls.registrations.len > 0 { refresh_event_polls(session, process, banks, pipes, terminals, sockets); }
        }
        if !service_terminal(session, process, banks, pipes, terminals, sockets, now) { return -1, -1, -1; }
        var wake = min(session.deadline, session.timer_wake);
        let wall = knix_windows_time::now(.Realtime) / knix_linux_clock::NANOS_PER_MILLISECOND;
        expire_futex_waits(session, process.threads.group, banks, now, wall);
        let now_ns = if session.deadline_enabled { knix_windows_time::now(.Monotonic) } else { 0 };
        snapshot_priorities(session.processes, session.active, process.threads.group, banks, ranks[..], now_ns);
        knix_execution::inherit_priorities(ranks[..]);
        var selected: i64 = -1;
        var selected_thread: i64 = -1;
        var highest: i32 = -1;
        var ticket: i64 = 0;
        var queue = session.realtime_queue;
        var deadline_target: i64 = -1;
        var deadline_choice = knix_execution::DeadlineChoice {};
        var active_bandwidth: u64 = 0;
        var inactive_at = knix_execution::DEADLINE_CLOCK_LIMIT;
        var reclaim_check = knix_execution::DEADLINE_CLOCK_LIMIT;
        var ready_masks: u64[knix_execution::PROCESS_LIMIT] = [0; knix_execution::PROCESS_LIMIT];
        var cohort = knix_execution::FairCohort {};
        for offset in knix_execution::PROCESS_LIMIT {
            let candidate = (first + offset) % knix_execution::PROCESS_LIMIT;
            let entry = session.processes.entries[candidate];
            if entry.pid == 0 || entry.exited { continue; }
            if entry.kill_pending {
                let slot = if candidate == session.active { process.slot } else { banks[candidate].process.slot };
                session.realtime_queue = queue;
                return candidate, slot, 0;
            }
            let guest: Process& = if candidate == session.active { process } else { banks[candidate].process };
            let start = candidate * knix_execution::THREAD_LIMIT;
            let ranked = ranks[start..start + knix_execution::THREAD_LIMIT];
            let priority = fn[ranked: const knix_execution::PriorityThread[:]](slot: i64) -> i32 { return ranked[slot].effective; };
            var mask: u64 = 0;
            if entry.stopped {
                if session.realtime_scheduling || session.fair_enabled {
                    for index in knix_execution::THREAD_LIMIT {
                        let blocked: knix_execution::GuestThread& = guest.threads.group.entries[index];
                        knix_execution::remove_runnable(blocked.run_position);
                        knix_execution::observe_fair(blocked.fair_position, session.fair_floor, false);
                    }
                }
            } else if candidate == session.active {
                mask = ready_threads(guest, session, entry.pid, requests.entries[..], session.table.entries[..],
                                     pipes, terminals, sockets, sock_rt, now, wall, wake, ranked, queue);
            } else {
                mask = ready_threads(guest, session, entry.pid, banks[candidate].io_entries[..],
                                     banks[candidate].descriptors.entries[..], pipes, terminals, sockets, sock_rt, now, wall, wake, ranked, queue);
            }
            if session.deadline_enabled {
                let current = if candidate == session.active { process.slot } else { -1 };
                let choice = knix_execution::schedule_deadline_threads(guest.threads.group, mask, now_ns, current, ranks[..], start);
                active_bandwidth += choice.active_bandwidth;
                inactive_at = min(inactive_at, choice.inactive_at_ns);
                if choice.release_ns != knix_execution::DEADLINE_CLOCK_LIMIT {
                    wake = min(wake, now + knix_linux_clock::ceil_milliseconds(max(1, choice.release_ns - now_ns)));
                }
                if choice.slot >= 0 && (choice.deadline_ns < deadline_choice.deadline_ns ||
                   (choice.deadline_ns == deadline_choice.deadline_ns && choice.slot == current)) {
                    deadline_target = candidate;
                    deadline_choice = choice;
                }
            }
            if entry.stopped { continue; }
            if session.fair_enabled {
                ready_masks[candidate] = mask;
                knix_execution::collect_fair_threads(guest.threads.group, mask, priority, session.fair_floor, cohort);
            }
            let thread = knix_execution::choose_ready_thread(guest.threads.group,
                fn[mask: u64](slot: i64) -> bool { return (mask & ((1 as u64) << slot)) != 0; }, priority);
            if thread < 0 { continue; }
            let rank = ranked[thread].effective;
            let order = guest.threads.group.entries[thread].run_position.ticket;
            if knix_execution::runs_before(rank, order, highest, ticket) {
                highest = rank;
                ticket = order;
                selected = candidate;
                selected_thread = thread;
            }
        }
        if cohort.total_weight > 0 {
            let eligibility = knix_execution::fair_eligible_until(cohort, session.fair_floor);
            session.fair_floor = cohort.minimum_ns;
            if deadline_target < 0 && highest == 0 {
                let target, slot = select_fair_process(session.active, process, banks, ready_masks[..], first, eligibility);
                if target >= 0 { selected = target; selected_thread = slot; }
            }
        }
        if deadline_target >= 0 {
            selected = deadline_target;
            selected_thread = deadline_choice.slot;
            let group: const knix_execution::ThreadGroup& =
                if selected == session.active { process.threads.group } else { banks[selected].process.threads.group };
            if knix_execution::running_deadline_parameters(group.entries[selected_thread]).reclaim { reclaim_check = inactive_at; }
            active_bandwidth += knix_execution::inherited_deadline_bandwidth(ranks[..]);
        }
        session.realtime_queue = queue;
        session.realtime_check_at = wake;
        session.deadline_active_bandwidth = active_bandwidth;
        session.deadline_check_ns = reclaim_check;
        if selected >= 0 {
            let threads: knix_execution::ThreadGroup& =
                if selected == session.active { process.threads.group } else { banks[selected].process.threads.group };
            knix_execution::advance_thread_cursor(threads, selected_thread);
            return selected, selected_thread, 0;
        }
        let timeout = native_timeout(knix_windows_threads::monotonic_ms(), wake);
        if session.terminal.master >= 0 {
            let handles: u64[2] = [gate.thread, session.terminal.link.handles.wake];
            let event = knix_win::wait_for_handles(2, handles[..], 0, timeout);
            if event != 1 && event != 258 { return -1, -1, -1; }
        } else if knix_win::wait(gate.thread, timeout) != 258 { return -1, -1, -1; }
    }
    return -1, -1, -1;
}

fn reserved_deadline_bandwidth(session: const Session&, process: const Process&, banks: const ParkedProcess[:],
                               owner: i64, except: i64) -> u64 {
    var total: u64 = 0;
    for index in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[index];
        if entry.pid == 0 || entry.exited { continue; }
        let group: const knix_execution::ThreadGroup& =
            if index == session.active { process.threads.group } else { banks[index].process.threads.group };
        total += knix_execution::reserved_deadline_bandwidth(group, if index == owner { except } else { -1 });
    }
    return total;
}

fn select_fair_process(active: i64, process: const Process&, banks: const ParkedProcess[:], masks: const u64[:],
                       first: i64, eligibility: i64) -> i64, i64 {
    let current = (masks[active] & ((1 as u64) << process.slot)) != 0;
    let protected = if current { knix_execution::protect_fair_thread(process.threads.group, process.slot) }
                    else { knix_execution::FairProtection {} };
    var selected = if protected.deadline_ns != 0 { active } else { -1 };
    var thread = process.slot;
    var deadline = knix_execution::FAIR_TIME_LIMIT;
    for offset in knix_execution::PROCESS_LIMIT {
        let candidate = (first + offset) % knix_execution::PROCESS_LIMIT;
        if masks[candidate] == 0 { continue; }
        let group: const knix_execution::ThreadGroup& =
            if candidate == active { process.threads.group } else { banks[candidate].process.threads.group };
        let slot, score = knix_execution::choose_fair_thread(group, eligibility, protected);
        if slot < 0 || score >= deadline { continue; }
        selected = candidate;
        thread = slot;
        deadline = score;
    }
    return selected, thread;
}

fn complete_wait(trap: Trap&, process: Process&, session: Session&, requests: knix_windows_io::IoRequests&,
                 code: const knix_x64_code::CodeMap&, pipes: knix_pipes::Pipes&, terminals: knix_terminals::Terminals&,
                 sockets: knix_unix_sockets::UnixSockets&, sock_rt: knix_windows_sockets::SocketRuntime&,
                 banks: ParkedProcess[:]) -> bool {
    let slot = process.slot;
    let regs = trap.registers[..];
    knix_windows_threads::reply(process.threads.group, slot, regs);
    if process.signals.suspended {
        if knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions) == 0 { return false; }
        process.signals.suspended = false;
        process.signals.restore_saved_mask = true;
        regs[knix_windows_gate::RAX] = knix_abi::ERR_INTR as! u64;
        return true;
    }
    let child = process.waits[slot];
    let memory: const knix_execution::GuestMemory& = session.spaces.entries[session.spaces.active].memory;
    if process.threads.group.entries[slot].signal_wait.active {
        let result = complete_signal_wait(process, session, memory);
        if result == knix_windows_time::WAIT { return false; }
        regs[knix_windows_gate::RAX] = result as! u64;
        return true;
    }
    let io = requests.entries[slot];
    let timer: knix_execution::ClockWait& = process.threads.group.entries[slot].clock_wait;
    if timer.deadline_ns >= 0 {
        let interrupted = knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions) != 0;
        let result = knix_windows_time::finish_wait(timer, memory, interrupted);
        if result == knix_windows_time::WAIT { return false; }
        regs[knix_windows_gate::RAX] = result as! u64;
        return true;
    }
    if process.readiness[slot].kind != .None {
        let result = resume_readiness(process, memory, session, pipes, terminals, sockets, knix_windows_threads::monotonic_ms());
        if result == knix_windows_readiness::WAIT { return false; }
        regs[knix_windows_gate::RAX] = result as! u64;
        return true;
    }
    var operation: u64 = 0;
    var response: i64 = 0;
    var blocked = false;
    if child.target.kind != .None {
        operation = if child.waitid { knix_abi::SYS_WAITID } else { knix_abi::SYS_WAIT4 };
        response = wait_child(session, memory, child);
        blocked = response == knix_windows_child_waits::WAIT;
        if !blocked { process.waits[slot] = knix_windows_child_waits::Request {}; }
    } else if process.socket_waits[slot] >= 0 {
        let wslot = process.socket_waits[slot];
        operation = sock_rt.waits[wslot].syscall_op;
        let caller = session.processes.entries[session.active];
        let result, broken = knix_windows_sockets::try_wait(sock_rt, wslot, memory, code, session.table, sockets,
                                                            process.credentials[slot], caller.pid);
        response = result;
        blocked = response == knix_windows_sockets::WAIT;
        if !blocked {
            knix_windows_sockets::finish_wait(sock_rt, wslot, session.table, sockets);
            process.socket_waits[slot] = -1;
        }
        if broken {
            knix_windows_signals::queue(process.signals, process.actions, knix_windows_io::SIGPIPE as u64,
                                        false, caller.pid, process.credentials[slot].user.real, process.signal_arrivals);
        }
    } else if process.lock_waits[slot].active {
        operation = process.lock_waits[slot].syscall_op;
        response = knix_file_locks::try_acquire_wait(session.locks, process.lock_waits[slot]);
        blocked = response == knix_file_locks::WAIT;
        if !blocked { process.lock_waits[slot] = knix_file_locks::LockWait {}; }
    } else if io.description >= 0 {
        operation = io.operation;
        let file = session.table.descriptions[io.description];
        if file.kind == .SignalFd {
            response = resume_signal_read(process, session, requests, memory);
            blocked = response == knix_windows_io::WAIT;
        } else if file.kind == .EventCounter {
            response = knix_windows_event_fds::resume(requests, slot, session.table, memory, code);
            blocked = response == knix_windows_io::WAIT;
        } else if file.kind == .TimerFd {
            response = knix_windows_timer_fds::resume(requests, slot, session.table, session.timer_descriptors,
                                                       memory, session.timer_wake);
            blocked = response == knix_windows_io::WAIT;
        } else {
            let caller = session.processes.entries[session.active];
            let job = terminal_job_number(session, terminals, caller.pid, file, operation, 0);
            response = terminal_job(session, process, banks, job);
            if response != 0 {
                knix_windows_io::finish(requests, slot, session.table);
                reap_terminals(terminals, session, process, banks);
                if io.completed != 0 { response = io.completed; }
                else if response == knix_abi::ERR_INTR && restart_job(process.actions, job) {
                    regs[knix_windows_gate::RAX] = operation;
                    regs[knix_windows_gate::RIP] -= 2;
                    return true;
                }
            } else {
                let interrupted = knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions) != 0;
                let result, broken, notice = knix_windows_io::resume(requests, slot, memory, code, session.table, pipes,
                                                                    terminals, knix_windows_threads::monotonic_ms(), interrupted);
                response = result;
                blocked = response == knix_windows_io::WAIT;
                terminal_event(session, process, banks, notice);
                if !blocked && knix_resources::is_terminal(file.kind) { reap_terminals(terminals, session, process, banks); }
                if broken {
                    knix_windows_signals::queue(process.signals, process.actions, knix_windows_io::SIGPIPE as u64,
                                                false, caller.pid, session.workspace.identity.uid, process.signal_arrivals);
                }
            }
        }
    } else { return true; }
    if blocked {
        let number = knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions);
        if number == 0 { return false; }
        var partial: i64 = 0;
        if child.target.kind != .None { process.waits[slot] = knix_windows_child_waits::Request {}; }
        else if process.socket_waits[slot] >= 0 {
            let wslot = process.socket_waits[slot];
            partial = sock_rt.waits[wslot].completed;
            knix_windows_sockets::cancel_wait(sock_rt, wslot, session.table, sockets);
            process.socket_waits[slot] = -1;
        } else if process.lock_waits[slot].active {
            process.lock_waits[slot] = knix_file_locks::LockWait {};
        } else {
            partial = requests.entries[slot].completed;
            knix_windows_io::finish(requests, slot, session.table);
            reap_terminals(terminals, session, process, banks);
        }
        response = if partial > 0 { partial } else { knix_abi::ERR_INTR };
        if child.waitid { response = knix_windows_child_waits::reply_id(memory, child.address, response); }
        if response == knix_abi::ERR_INTR && (process.actions.flags[number] & knix_execution::RESTART) != 0 {
            regs[knix_windows_gate::RAX] = operation;
            regs[knix_windows_gate::RIP] -= 2;
            return true;
        }
    }
    regs[knix_windows_gate::RAX] = response as! u64;
    return true;
}

fn send_child_notice(parent: Process&, child: const knix_execution::ProcessEntry, code: u32, value: u32, uid: u32) -> bool {
    let number = knix_execution::SIG_CHILD as i32;
    let handler = parent.actions.handlers[number];
    let flags = parent.actions.flags[number];
    let terminal = code == process_abi::CLD_EXITED || code == process_abi::CLD_KILLED;
    if handler != 1 && (terminal || (flags & knix_execution::NO_CHILD_STOP) == 0) {
        let info = knix_execution::PendingSignal { number: number, code: code, sender: child.pid, value: value, uid: uid };
        knix_windows_threads::signal_process(parent.threads, parent.slot, parent.signals, parent.shared_signals,
                                            parent.actions, info, parent.signal_arrivals);
    }
    return terminal && (handler == 1 || (flags & knix_execution::NO_CHILD_WAIT) != 0);
}

fn notify_parent(session: const Session&, process: Process&, banks: ParkedProcess[:], child: i64,
                 code: u32, value: u32) -> bool {
    let entry = session.processes.entries[child];
    let parent = knix_execution::process_slot(session.processes, entry.parent);
    if parent < 0 { return false; }
    let destination: Process& = if parent == session.active { process } else { banks[parent].process };
    return send_child_notice(destination, entry, code, value, session.workspace.identity.uid);
}

fn stop_guest(session: Session&, process: Process&, banks: ParkedProcess[:], child: i64, number: u32) {
    if knix_execution::stop_process(session.processes.entries[child], number) {
        notify_parent(session, process, banks, child, process_abi::CLD_STOPPED, number);
    }
}

fn notify_exit(session: Session&, process: Process&, banks: ParkedProcess[:], child: i64) {
    let status = session.processes.entries[child].status;
    let code = if status.signaled { process_abi::CLD_KILLED } else { process_abi::CLD_EXITED };
    if notify_parent(session, process, banks, child, code, status.value) {
        knix_windows_child_waits::collect(session.processes, session.table, child, .Exited, false);
    }
}

fn resume_orphans(session: Session&, process: Process&, banks: ParkedProcess[:], formerly_connected: const i32[:]) {
    for pgid in formerly_connected {
        var orphaned = false;
        for slot in knix_execution::PROCESS_LIMIT {
            let entry = session.processes.entries[slot];
            if entry.pgid == pgid && !entry.exited && entry.stopped {
                orphaned = knix_execution::orphaned(session.processes, slot);
                break;
            }
        }
        if !orphaned { continue; }
        for number in [knix_execution::SIG_HUP, knix_execution::SIG_CONT] {
            let info = knix_execution::PendingSignal { number as i32, 128 }; // SI_KERNEL.
            for slot in knix_execution::PROCESS_LIMIT {
                let entry = session.processes.entries[slot];
                if entry.pgid == pgid && !entry.exited { send_signal(session, process, banks, slot, 0, info); }
            }
        }
    }
}

fn first_parked_futex(processes: const knix_execution::ProcessRegistry&, active: i64,
                       banks: const ParkedProcess[:], key: knix_execution::FutexKey,
                       bitset: u32, after: knix_execution::FutexMatch = knix_execution::FutexMatch {},
                       include_pi: bool = false) -> i64, knix_execution::FutexMatch {
    var owner: i64 = -1;
    var selected = knix_execution::FutexMatch {};
    for slot in knix_execution::PROCESS_LIMIT {
        let entry = processes.entries[slot];
        if slot == active || entry.pid == 0 || entry.exited { continue; }
        let waiter = knix_execution::first_futex_waiter(banks[slot].process.threads.group, key, bitset, after, include_pi);
        if knix_execution::earlier_futex_match(waiter, selected) {
            owner = slot;
            selected = waiter;
        }
    }
    return owner, selected;
}

fn first_guest_futex(processes: const knix_execution::ProcessRegistry&, active: i64,
                     group: const knix_execution::ThreadGroup&, banks: const ParkedProcess[:],
                     key: knix_execution::FutexKey, bitset: u32, after: knix_execution::FutexMatch = knix_execution::FutexMatch {},
                     include_pi: bool = false) -> i64, knix_execution::FutexMatch {
    let local = knix_execution::first_futex_waiter(group, key, bitset, after, include_pi);
    let owner, remote = first_parked_futex(processes, active, banks, key, bitset, after, include_pi);
    if knix_execution::earlier_futex_match(local, remote) { return active, local; }
    return owner, remote;
}

fn wake_futex(processes: const knix_execution::ProcessRegistry&, active: i64,
              group: knix_execution::ThreadGroup&, banks: ParkedProcess[:],
              key: knix_execution::FutexKey, bitset: u32, limit: i64) -> i64 {
    var woken: i64 = 0;
    while woken < limit {
        let owner, waiter = first_guest_futex(processes, active, group, banks, key, bitset);
        if waiter.thread < 0 { break; }
        let threads: knix_execution::ThreadGroup& = if owner == active { group } else { banks[owner].process.threads.group };
        knix_execution::wake_futex_match(threads, waiter);
        woken += 1;
    }
    return woken;
}

fn requeue_futex(processes: const knix_execution::ProcessRegistry&, active: i64,
                 group: knix_execution::ThreadGroup&, banks: ParkedProcess[:],
                 source: knix_execution::FutexKey, destination: knix_execution::FutexLocation, limit: i64) -> i64 {
    var moved: i64 = 0;
    var after = knix_execution::FutexMatch {};
    while moved < limit {
        let owner, waiter = first_guest_futex(processes, active, group, banks, source, 0xffffffff, after);
        if waiter.thread < 0 { break; }
        let threads: knix_execution::ThreadGroup& = if owner == active { group } else { banks[owner].process.threads.group };
        knix_execution::move_futex(threads, waiter, destination);
        // A source alias may resolve to the same key as the destination.
        after = waiter;
        moved += 1;
    }
    return moved;
}

fn advance_futex_waits(session: const Session&, group: knix_execution::ThreadGroup&, banks: ParkedProcess[:]) {
    let now = knix_windows_threads::monotonic_ms();
    let wall = knix_windows_time::now(.Realtime) / knix_linux_clock::NANOS_PER_MILLISECOND;
    expire_futex_waits(session, group, banks, now, wall);
}

fn expire_futex_waits(session: const Session&, group: knix_execution::ThreadGroup&, banks: ParkedProcess[:],
                     now: i64, wall: i64) {
    knix_execution::expire_futex(group, now, knix_abi::ERR_TIMEDOUT, wall);
    for slot in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[slot];
        if slot != session.active && entry.pid != 0 && !entry.exited {
            knix_execution::expire_futex(banks[slot].process.threads.group, now, knix_abi::ERR_TIMEDOUT, wall);
        }
    }
}

fn reap_shared(session: Session&, group: const knix_execution::ThreadGroup&, banks: const ParkedProcess[:]) {
    if session.backings.active == 0 { return; }
    var retained: bool[shared::LEASE_LIMIT] = [false; shared::LEASE_LIMIT];
    for space in session.spaces.entries.len {
        if knix_execution::address_space_users(session.processes, space) == 0 { continue; }
        for binding in session.spaces.entries[space].memory.shared_ranges.entries {
            let index = shared::lease_index(session.backings, binding.lease);
            if index >= 0 { retained[index] = true; }
        }
    }
    // A futex wait can keep a backing alive after its last guest mapping disappears.
    for slot in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[slot];
        if entry.pid == 0 || entry.exited { continue; }
        let threads = if slot == session.active { group.entries[..] } else { banks[slot].process.threads.group.entries[..] };
        for thread in threads {
            let index = shared::lease_index(session.backings, thread.wait.lease);
            if index >= 0 { retained[index] = true; }
            let target = shared::lease_index(session.backings, thread.wait.pi_target.lease);
            if target >= 0 { retained[target] = true; }
            for registration in thread.wait.vector {
                let lease = shared::lease_index(session.backings, registration.location.lease);
                if lease >= 0 { retained[lease] = true; }
            }
        }
    }
    for entry in session.memfds.entries {
        if entry.active && entry.shared_lease != 0 {
            let idx = shared::lease_index(session.backings, entry.shared_lease);
            if idx >= 0 { retained[idx] = true; }
        }
    }
    for i in retained.len {
        let ipc = session.backings.leases[i].ipc;
        if !retained[i] && (ipc.size == 0 || ipc.removed) {
            shared::release(session.backings, session.workspace, i);
        }
    }
}

fn clear_shared_tids(session: Session&, process: const Process&, banks: ParkedProcess[:], space: i64) -> bool {
    let address_space: const knix_windows_address_spaces::AddressSpace& = session.spaces.entries[space];
    let scope = session.processes.entries[session.active].exec_state_id;
    for thread in process.threads.group.entries {
        let address = thread.clear_tid;
        if thread.id == 0 || address == 0 || !knix_threads::writable(address_space.memory, address, 4) { continue; }
        if space == session.spaces.active {
            let zero: u64 = 0;
            knix_win::copy_native_words(address, zero, 4);
        } else if !knix_windows_address_spaces::clear_parked_tid(address_space, session.backings, address) {
            continue;
        }
        let location = shared::futex_location(session.backings, address_space.memory, address, false, scope);
        let owner, waiter = first_parked_futex(session.processes, session.active, banks, location.key, 0xffffffff);
        if owner >= 0 { knix_execution::wake_futex_match(banks[owner].process.threads.group, waiter); }
    }
    return true;
}

fn finish_child(session: Session&, process: Process&, banks: ParkedProcess[:], requests: knix_windows_io::IoRequests&,
                terminals: knix_terminals::Terminals&, sockets: knix_unix_sockets::UnixSockets&,
                sock_rt: knix_windows_sockets::SocketRuntime&, status: knix_execution::ProcessExit) {
    for i in knix_execution::THREAD_LIMIT {
        if requests.entries[i].description >= 0 { knix_windows_io::finish(requests, i, session.table); }
        if process.socket_waits[i] >= 0 {
            knix_windows_sockets::cancel_wait(sock_rt, process.socket_waits[i], session.table, sockets);
            process.socket_waits[i] = -1;
        }
        abandon_readiness(process.readiness[i], session.table);
        process.lock_waits[i] = knix_file_locks::LockWait {};
    }
    if process.cwd.kind == .WorkspaceDirectory {
        knix_workspace_files::release_directory(session.workspace, process.cwd.resource as u64);
    }
    let exiting = session.processes.entries[session.active].pid;
    knix_file_locks::release_posix_process(session.locks, exiting);
    knix_resources::close_descriptors(session.table);
    knix_windows_sockets::reap(sockets, session.table);
    knix_workspace_files::reap(session.workspace, session.table);
    knix_windows_parity::reap_memfds(session.memfds, session.table);
    knix_windows_parity::reap_locks(session.locks, session.table);
    var adopted_zombies: i64[..knix_execution::PROCESS_LIMIT] = [];
    var pdeath_targets: i64[..knix_execution::PROCESS_LIMIT] = [];
    var connected_groups: i32[..knix_execution::PROCESS_LIMIT] = [];
    for slot in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[slot];
        if entry.exited && entry.parent == exiting { adopted_zombies.push(slot); }
        if slot != session.active && entry.pid != 0 && !entry.exited && entry.pdeathsig > 0 && entry.parent == exiting {
            pdeath_targets.push(slot);
        }
        if !entry.stopped || entry.exited || knix_execution::orphaned(session.processes, slot) { continue; }
        var tracked = false;
        for pgid in connected_groups {
            if entry.pgid == pgid { tracked = true; break; }
        }
        if !tracked { connected_groups.push(entry.pgid); }
    }
    let leader = session.processes.entries[session.active].sid == exiting;
    knix_execution::exit_child(session.processes, session.active, status);
    knix_resources::set_pidfd_state(session.table, exiting, .Exited);
    reap_thread_pidfds(session.table, process.threads.group, exiting);
    if leader {
        let index = knix_terminals::controlling(terminals, exiting);
        if index >= 0 {
            let tty: knix_terminals::Terminal& = terminals.entries[index];
            let notice = knix_windows_terminals::detach(session.processes, tty, index);
            terminal_event(session, process, banks, notice);
        }
    }
    reap_terminals(terminals, session, process, banks);
    for child in adopted_zombies { notify_exit(session, process, banks, child); }
    for slot in pdeath_targets {
        let sig = session.processes.entries[slot].pdeathsig;
        let info = knix_execution::PendingSignal { number: sig, sender: exiting, uid: process.credentials[0].user.real };
        send_signal(session, process, banks, slot, 0, info);
    }
    resume_orphans(session, process, banks, connected_groups[..]);
    notify_exit(session, process, banks, session.active);
}

fn reap_thread_pidfds(table: knix_resources::DescriptorTable&, group: const knix_execution::ThreadGroup&, pid: i32) {
    for thread in group.entries {
        if thread.id != 0 && thread.id != pid { knix_resources::set_pidfd_state(table, thread.id, .Reaped); }
    }
}

fn thread_departed(session: Session&, group: const knix_execution::ThreadGroup&, pid: i32, tid: i32) {
    if tid != pid { knix_resources::set_pidfd_state(session.table, tid, .Reaped); }
    for thread in group.entries {
        if thread.id != 0 {
            knix_execution::reassign_child_threads(session.processes, pid, tid, thread.id);
            return;
        }
    }
}

fn process_errno(problem: knix_execution::ProcessError) -> i64 {
    if problem == .Invalid { return knix_abi::ERR_INVAL; }
    if problem == .Missing { return knix_abi::ERR_SRCH; }
    if problem == .Permission { return knix_abi::ERR_PERM; }
    if problem == .ChildExecuted { return knix_abi::ERR_ACCES; }
    return 0;
}

fn thread_owner(session: const Session&, process: const Process&, banks: const ParkedProcess[:], tid: i32) -> i64 {
    for slot in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[slot];
        if entry.pid == 0 || entry.exited { continue; }
        let found = if slot == session.active {
            knix_execution::thread_slot(process.threads.group, tid as u64)
        } else {
            knix_execution::thread_slot(banks[slot].process.threads.group, tid as u64)
        };
        if found >= 0 { return slot; }
    }
    return -1;
}

fn process_slot(session: const Session&, process: const Process&, banks: const ParkedProcess[:], pid: i32) -> i64 {
    if pid == 0 { return session.active; }
    let found = knix_execution::process_slot(session.processes, pid);
    return if found >= 0 || pid < 0 { found } else { thread_owner(session, process, banks, pid) };
}

fn clear_signal(process: Process&, number: i32) {
    knix_execution::clear_pending(process.signals, number);
    knix_execution::clear_pending(process.shared_signals, number);
    for i in knix_execution::THREAD_LIMIT {
        if i != process.slot && process.threads.group.entries[i].id != 0 {
            knix_execution::clear_pending(process.threads.saved[i].signals, number);
        }
    }
}

fn clear_timer_signals(process: Process&, timer: i32 = -1) {
    knix_execution::clear_timer_pending(process.signals, timer);
    knix_execution::clear_timer_pending(process.shared_signals, timer);
    for i in knix_execution::THREAD_LIMIT {
        if i != process.slot && process.threads.group.entries[i].id != 0 {
            knix_execution::clear_timer_pending(process.threads.saved[i].signals, timer);
        }
    }
}

fn extend_timer_signal(process: Process&, timer: i32, periods: i64) -> bool {
    if knix_execution::extend_timer_pending(process.signals, timer, periods) ||
       knix_execution::extend_timer_pending(process.shared_signals, timer, periods) { return true; }
    for i in knix_execution::THREAD_LIMIT {
        if i != process.slot && process.threads.group.entries[i].id != 0 &&
           knix_execution::extend_timer_pending(process.threads.saved[i].signals, timer, periods) { return true; }
    }
    return false;
}

fn service_timers(session: Session&, process: Process&, banks: ParkedProcess[:], now: i64) -> bool {
    if now < session.timer_wake { return false; }
    var wake = knix_timers::MAX_INTERVAL;
    var serviced = false;
    for target in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[target];
        if entry.pid == 0 || entry.exited { continue; }
        let destination: Process& = if target == session.active { process } else { banks[target].process };
        var events: knix_windows_timers::Expiration[..knix_timers::LIMIT + 1] = [];
        knix_windows_timers::expire(destination.timers, now, wake, events);
        for event in events {
            serviced = true;
            if event.signal.posix_timer &&
               extend_timer_signal(destination, event.signal.sender, event.periods) { continue; }
            send_signal(session, process, banks, target, event.tid, event.signal);
        }
    }
    if knix_windows_timer_fds::service(session.table, session.timer_descriptors, now, wake) { serviced = true; }
    session.timer_wake = wake;
    return serviced;
}

// Apply job-control effects before selecting the thread that will receive a caught signal.
fn post_signal(process: Process&, entry: knix_execution::ProcessEntry&, info: knix_execution::PendingSignal,
               tid: i32, orphaned: bool) -> i64, u32 {
    let thread = if tid == 0 { -1 } else { knix_execution::thread_slot(process.threads.group, tid as u64) };
    if tid != 0 && thread < 0 { return knix_abi::ERR_SRCH, 0; }
    let number = info.number as u64;
    if number == 0 { return 0, 0; }
    if number == knix_execution::SIG_KILL {
        entry.kill_pending = true;
        return 0, 0;
    }
    if number == knix_execution::SIG_STOP || knix_execution::terminal_stop(number) {
        clear_signal(process, knix_execution::SIG_CONT as i32);
    }
    var notice: u32 = 0;
    if number == knix_execution::SIG_CONT {
        for stop in knix_execution::SIG_STOP..knix_execution::SIG_TTOU + 1 { clear_signal(process, stop as i32); }
        if knix_execution::continue_process(entry) { notice = process_abi::CLD_CONTINUED; }
    }
    if number == knix_execution::SIG_STOP {
        return 0, if knix_execution::stop_process(entry, number as u32) { process_abi::CLD_STOPPED } else { 0 };
    }
    if knix_execution::terminal_stop(number) && process.actions.handlers[info.number] == 0 {
        let recipient = if thread < 0 {
            knix_windows_threads::unblocked_thread(process.threads, process.slot, process.signals, info.number)
        } else { thread };
        if recipient >= 0 {
            let mask = if recipient == process.slot { process.signals.blocked } else { process.threads.saved[recipient].signals.blocked };
            if (mask & knix_execution::signal_bit(info.number)) == 0 {
                return 0, if !orphaned && knix_execution::stop_process(entry, number as u32) { process_abi::CLD_STOPPED } else { 0 };
            }
        }
    }
    let result = if thread < 0 {
        knix_windows_threads::signal_process(process.threads, process.slot, process.signals, process.shared_signals,
                                             process.actions, info, process.signal_arrivals)
    } else {
        knix_windows_threads::signal_thread(process.threads, process.slot, process.signals, thread, process.actions,
                                            info, process.signal_arrivals)
    };
    return result, notice;
}

fn send_signal(session: Session&, process: Process&, banks: ParkedProcess[:], target: i64, tid: i32,
               info: knix_execution::PendingSignal) -> i64 {
    let entry: knix_execution::ProcessEntry& = session.processes.entries[target];
    if entry.exited { return if tid == 0 { 0 } else { knix_abi::ERR_SRCH }; }
    let number = info.number as u64;
    let orphaned = knix_execution::terminal_stop(number) && knix_execution::orphaned(session.processes, target);
    let destination: Process& = if target == session.active { process } else { banks[target].process };
    let result, notice = post_signal(destination, entry, info, tid, orphaned);
    if notice != 0 { notify_parent(session, process, banks, target, notice, number as u32); }
    if result == 0 && number != 0 && target != session.active { session.switch_at = 0; }
    return result;
}

fn kill(session: Session&, process: Process&, banks: ParkedProcess[:], pid: i32, number: u64) -> i64 {
    if number > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    let caller = session.processes.entries[session.active];
    let info = knix_execution::PendingSignal { number: number as i32, sender: caller.pid, uid: session.workspace.identity.uid };
    if pid > 0 {
        let target = process_slot(session, process, banks, pid);
        return if target < 0 { knix_abi::ERR_SRCH } else { send_signal(session, process, banks, target, 0, info) };
    }
    let selector = knix_execution::select_process_id(caller, pid);
    return send_matching(session, process, banks, selector, info);
}

fn send_matching(session: Session&, process: Process&, banks: ParkedProcess[:],
                 selector: knix_execution::ProcessSelector, info: knix_execution::PendingSignal) -> i64 {
    var result = knix_abi::ERR_SRCH;
    for target in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[target];
        if !knix_execution::matches_process(entry, selector) ||
           (selector.kind == .Any && (target == session.active || entry.pid == knix_execution::INIT_PID)) { continue; }
        let sent = send_signal(session, process, banks, target, 0, info);
        if sent == 0 || result != 0 { result = sent; }
    }
    return result;
}

fn thread_kill(session: Session&, process: Process&, banks: ParkedProcess[:], tgid: i32, tid: i32, number: u64) -> i64 {
    if tgid < 0 || tid <= 0 || number > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    let owner = if tgid == 0 { thread_owner(session, process, banks, tid) } else { knix_execution::process_slot(session.processes, tgid) };
    if owner < 0 { return knix_abi::ERR_SRCH; }
    let sender = session.processes.entries[session.active].pid;
    let info = knix_execution::PendingSignal {
        number: number as i32, code: knix_execution::SI_TKILL, sender: sender, uid: session.workspace.identity.uid,
    };
    return send_signal(session, process, banks, owner, tid, info);
}

fn queue_signal(session: Session&, process: Process&, banks: ParkedProcess[:], directed: bool, tgid: i32, id: i32,
                info: knix_execution::PendingSignal) -> i64 {
    if directed && (tgid <= 0 || id <= 0) { return knix_abi::ERR_INVAL; }
    let tid = process.threads.group.entries[process.slot].id;
    if id != tid && ((info.code as! i32) >= 0 || info.code == knix_execution::SI_TKILL) { return knix_abi::ERR_PERM; }
    if id <= 0 { return knix_abi::ERR_SRCH; }
    let target = if directed { thread_owner(session, process, banks, id) } else { process_slot(session, process, banks, id) };
    if target < 0 || (directed && session.processes.entries[target].pid != tgid) { return knix_abi::ERR_SRCH; }
    if info.number < 0 || (info.number as u64) > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    return send_signal(session, process, banks, target, if directed { id } else { 0 }, info);
}


fn terminal_event(session: Session&, process: Process&, banks: ParkedProcess[:], event: knix_windows_terminals::Event) {
    if event.sid == 0 || event.pgid <= 0 || event.signals == 0 { return; }
    for number in 1..knix_execution::SIGNAL_COUNT + 1 {
        if (event.signals & knix_execution::signal_bit(number as i32)) == 0 { continue; }
        let info = knix_execution::PendingSignal { number as i32, 128, 0 };
        for entry, index in session.processes.entries {
            if entry.pid != 0 && !entry.exited && entry.sid == event.sid && entry.pgid == event.pgid {
                send_signal(session, process, banks, index, 0, info);
            }
        }
    }
}

fn reap_terminals(terminals: knix_terminals::Terminals&, session: Session&, process: Process&, banks: ParkedProcess[:]) {
    for index in terminals.entries.len {
        let tty: knix_terminals::Terminal& = terminals.entries[index];
        if !tty.allocated { continue; }
        let master, slave = knix_terminals::ends(session.table, index);
        if master { continue; }
        if !tty.hung_up {
            let notice = knix_windows_terminals::detach(session.processes, tty, index);
            knix_terminals::hang_up(tty);
            terminal_event(session, process, banks, notice);
        }
        if !slave { terminals.entries[index] = knix_terminals::Terminal {}; }
    }
}

fn terminal_job_number(session: const Session&, terminals: const knix_terminals::Terminals&, pid: i32,
                       file: knix_resources::OpenFileDescription, operation: u64, request: u64) -> u64 {
    if file.kind != .TerminalSlave { return 0; }
    let index = knix_execution::process_slot(session.processes, pid);
    return knix_windows_terminals::job_signal(terminals.entries[file.resource], session.processes.entries[index], file, operation, request);
}

fn terminal_job_status(processes: const knix_execution::ProcessRegistry&, pid: i32, actions: const knix_execution::SignalActions&,
                       blocked: u64, number: u64) -> i64 {
    if number == 0 { return 0; }
    if actions.handlers[number] == 1 || (blocked & knix_execution::signal_bit(number as i32)) != 0 {
        return if number == knix_execution::SIG_TTIN { knix_abi::ERR_IO } else { 0 };
    }
    let caller = knix_execution::process_slot(processes, pid);
    return if knix_execution::orphaned(processes, caller) { knix_abi::ERR_IO } else { knix_abi::ERR_INTR };
}

fn terminal_job(session: Session&, process: Process&, banks: ParkedProcess[:], number: u64) -> i64 {
    let caller = session.processes.entries[session.active];
    let status = terminal_job_status(session.processes, caller.pid, process.actions, process.signals.blocked, number);
    if status == knix_abi::ERR_INTR {
        terminal_event(session, process, banks, knix_windows_terminals::Event {
            caller.sid, caller.pgid, knix_execution::signal_bit(number as i32),
        });
    }
    return status;
}

fn restart_job(actions: const knix_execution::SignalActions&, number: u64) -> bool {
    return actions.handlers[number] == 0 || (actions.flags[number] & knix_execution::RESTART) != 0;
}
