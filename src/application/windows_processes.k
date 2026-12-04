import slice_pool;
import application.thread_calls;
import application.windows_code;
import application.windows_instructions;
import application.windows_pipes;
import application.windows_signals;
import application.windows_space;
import application.windows_threads;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.resources.descriptor_table;
import domain.resources.pipes;
import platform.windows_api;
import platform.windows_gate;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_processes;

struct Session {
    table: knix_resources::DescriptorTable = knix_resources::DescriptorTable {},
    deadline: i64 = 0,
    used: u64 = 0,
    processes: knix_execution::ProcessRegistry = knix_execution::ProcessRegistry {},
    active: i64 = 0,
    backing_bytes: u64 = 0,
    switch_at: i64 = 0,
}

struct ChildWait {
    target: knix_execution::ProcessSelector = knix_execution::ProcessSelector {},
    address: u64 = 0,
    options: u64 = 0,
}

struct Process {
    memory: knix_execution::GuestMemory = knix_execution::GuestMemory {},
    state: knix_windows_instructions::State = knix_windows_instructions::State {},
    threads: knix_windows_threads::Threads = knix_windows_threads::Threads {},
    slot: i64 = 0,
    quantum_end: i64 = 0,
    signals: knix_execution::SignalState = knix_execution::SignalState {},
    shared_signals: knix_execution::SignalState = knix_execution::SignalState {},
    actions: knix_execution::SignalActions = knix_execution::SignalActions {},
    waits: ChildWait[knix_execution::THREAD_LIMIT] = [ChildWait {}; knix_execution::THREAD_LIMIT],
}

struct ParkedProcess {
    process: Process = Process {},
    pages: knix_windows_space::Snapshot = knix_windows_space::Snapshot {},
    descriptors: knix_resources::DescriptorBindings = knix_resources::DescriptorBindings {},
    regions: knix_x64_code::Region[..32] = [],
    original: u8[:] = default<u8[:]>(),
    prepared: u8[:] = default<u8[:]>(),
    marks: u8[:] = default<u8[:]>(),
    time_slicing: bool = false,
    pipe_entries: knix_windows_pipes::PipeRequest[knix_execution::THREAD_LIMIT] =
        [knix_windows_pipes::PipeRequest {}; knix_execution::THREAD_LIMIT],
    pipe_vectors: knix_windows_pipes::WriteSpan[:] = default<knix_windows_pipes::WriteSpan[:]>(),
    pipe_count: i64 = 0,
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

let MAX_PARKED_BYTES: u64 = 384 * 1024 * 1024;
let PROCESS_QUANTUM_MS: i64 = 100;
let WAIT_CHILD: i64 = -4097;
let WNOHANG: u64 = 1;
let WUNTRACED: u64 = 2;
let WCONTINUED: u64 = 8;
let WAIT_OPTIONS: u64 = WNOHANG | WUNTRACED | WCONTINUED;
let CLD_EXITED: u32 = 1;
let CLD_KILLED: u32 = 2;
let CLD_STOPPED: u32 = 5;
let CLD_CONTINUED: u32 = 6;

fn save_code(bank: ParkedProcess&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) {
    bank.regions = code.regions;
    bank.original = pool.alloc_copy(code.original[..]);
    bank.prepared = pool.alloc_copy(code.prepared[..]);
    bank.marks = pool.alloc_copy(code.marks[..]);
    bank.time_slicing = code.time_slicing;
}

fn restore_code(bank: ParkedProcess&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) {
    code.regions = bank.regions;
    code.original.clear();
    code.original.append(bank.original);
    code.prepared.clear();
    code.prepared.append(bank.prepared);
    code.marks.clear();
    code.marks.append(bank.marks);
    code.time_slicing = bank.time_slicing;
    pool.free_slice(bank.original);
    pool.free_slice(bank.prepared);
    pool.free_slice(bank.marks);
    bank.original = default<u8[:]>();
    bank.prepared = default<u8[:]>();
    bank.marks = default<u8[:]>();
}

fn save_process(bank: ParkedProcess&, process: const Process&, session: Session&,
                mappings: const knix_windows_space::Mappings&, code: knix_x64_code::CodeMap&,
                requests: knix_windows_pipes::PipeRequests&, codes: slice_pool<u8>&,
                vectors: slice_pool<knix_windows_pipes::WriteSpan>&) -> bool {
    let captured, consistent = knix_windows_space::capture(mappings, bank.pages, MAX_PARKED_BYTES - session.backing_bytes);
    if !captured || !consistent { return false; }
    session.backing_bytes += bank.pages.size;
    bank.process = process;
    bank.descriptors = knix_resources::bindings(session.table);
    save_code(bank, code, codes);
    bank.pipe_entries = requests.entries;
    bank.pipe_count = requests.active;
    if requests.active != 0 { bank.pipe_vectors = vectors.alloc_copy(requests.vectors[..]); }
    return true;
}

fn load_process(bank: ParkedProcess&, process: Process&, session: Session&, mappings: knix_windows_space::Mappings&,
                code: knix_x64_code::CodeMap&, gate: const knix_windows_gate::Gate&,
                requests: knix_windows_pipes::PipeRequests&, codes: slice_pool<u8>&,
                vectors: slice_pool<knix_windows_pipes::WriteSpan>&) -> bool {
    if !knix_windows_space::release(mappings) || !knix_windows_space::restore(mappings, bank.pages) { return false; }
    session.backing_bytes -= bank.pages.size;
    knix_windows_space::discard(bank.pages);
    process = bank.process;
    process.threads.saved[process.slot].signals = process.signals;
    var ranges: u64[..66] = [];
    for segment in process.memory.image.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 {
            ranges.push(segment.address.value);
            ranges.push(segment.address.value + segment.file_size);
        }
    }
    ranges.push(knix_execution::ARENA_START);
    ranges.push(knix_execution::ARENA_END);
    if !knix_windows_gate::set_ranges(gate, ranges[..]) { return false; }
    restore_code(bank, code, codes);
    knix_resources::activate_bindings(session.table, bank.descriptors);
    requests.entries = bank.pipe_entries;
    requests.active = bank.pipe_count;
    requests.vectors.clear();
    requests.vectors.append(bank.pipe_vectors);
    vectors.free_slice(bank.pipe_vectors);
    bank.pipe_vectors = default<knix_windows_pipes::WriteSpan[:]>();
    if bank.child_tid_address != 0 {
        let tid = session.processes.entries[session.active].pid as u64;
        knix_win::copy_native_words(bank.child_tid_address, tid, 4);
        bank.child_tid_address = 0;
    }
    return true;
}

fn fork_process(trap: const Trap&, process: const Process&, session: Session&, bank: ParkedProcess&,
                child: i64, mappings: const knix_windows_space::Mappings&, code: knix_x64_code::CodeMap&,
                codes: slice_pool<u8>&, clone_flags: u64) -> i64, bool {
    let parent_tid = trap.registers[knix_windows_gate::RDX];
    let child_tid = trap.registers[knix_windows_gate::R10];
    if ((clone_flags & knix_threads::PARENT_SET) != 0 && !knix_threads::writable(process.memory, parent_tid, 4)) ||
       ((clone_flags & knix_threads::CHILD_SET) != 0 && !knix_threads::writable(process.memory, child_tid, 4)) {
        return knix_abi::ERR_FAULT, true;
    }
    bank = ParkedProcess {};
    if !knix_windows_code::enable_time_slicing(code) { return 0, false; }
    let available = MAX_PARKED_BYTES - session.backing_bytes;
    let budget = if available > knix_windows_space::MAX_COMMITTED_BYTES {
        available - knix_windows_space::MAX_COMMITTED_BYTES
    } else { 0 };
    let captured, consistent = knix_windows_space::capture(mappings, bank.pages, budget);
    if !captured { return knix_abi::ERR_NOMEM, consistent; }
    session.backing_bytes += bank.pages.size;
    let pid = knix_execution::add_child(session.processes, session.active, child);
    let signal_state = knix_execution::SignalState { blocked: process.signals.blocked, stack: process.signals.stack };
    bank.process = Process { memory: process.memory, actions: process.actions, signals: signal_state };
    bank.process.threads.group.next_id = pid;
    let clear = if (clone_flags & knix_threads::CHILD_CLEAR) != 0 { child_tid } else { 0 };
    knix_execution::add_thread(bank.process.threads.group, 0, 0, clear);
    let child_thread: knix_windows_threads::SavedThread& = bank.process.threads.saved[0];
    knix_windows_threads::save(child_thread, trap.registers[..], trap.flags, trap.context, process.state, signal_state);
    let ip = trap.address + 2;
    child_thread.registers[knix_windows_gate::RAX] = 0;
    child_thread.registers[knix_windows_gate::RIP] = ip;
    child_thread.registers[knix_windows_gate::RCX] = ip;
    child_thread.registers[knix_windows_gate::R11] = trap.flags;
    bank.descriptors = knix_resources::inherit_bindings(session.table);
    save_code(bank, code, codes);
    if (clone_flags & knix_threads::CHILD_SET) != 0 { bank.child_tid_address = child_tid; }
    if (clone_flags & knix_threads::PARENT_SET) != 0 {
        let tid = pid as u64;
        knix_win::copy_native_words(parent_tid, tid, 4);
    }
    return pid, true;
}

fn wait_child(session: Session&, memory: const knix_execution::GuestMemory&, request: ChildWait) -> i64 {
    let parent = session.processes.entries[session.active].pid;
    let child, event, exists = find_waitable(session.processes, parent, request);
    if !exists { return knix_abi::ERR_CHILD; }
    if child < 0 { return if (request.options & WNOHANG) != 0 { 0 } else { WAIT_CHILD }; }
    let entry = session.processes.entries[child];
    if request.address != 0 {
        if !knix_threads::writable(memory, request.address, 4) { return knix_abi::ERR_FAULT; }
        let status = knix_execution::child_wait_status(entry, event) as u64;
        knix_win::copy_native_words(request.address, status, 4);
    }
    knix_execution::collect_child(session.processes, child, event);
    return entry.pid;
}

fn find_waitable(processes: const knix_execution::ProcessRegistry&, parent: i32, wait: ChildWait) -> i64, knix_execution::ChildEvent, bool {
    return knix_execution::find_child(processes, parent, wait.target,
                                      (wait.options & WUNTRACED) != 0, (wait.options & WCONTINUED) != 0);
}

fn ready_thread(process: Process&, session: const Session&, pid: i32, entries: const knix_windows_pipes::PipeRequest[:],
                 pipes: const knix_pipes::Pipes&, now: i64, wake: i64&) -> i64 {
    let group: knix_execution::ThreadGroup& = process.threads.group;
    knix_execution::expire_futex(group, now, knix_abi::ERR_TIMEDOUT);
    var ready: bool[knix_execution::THREAD_LIMIT] = [false; knix_execution::THREAD_LIMIT];
    for i in knix_execution::THREAD_LIMIT {
        let entry = group.entries[i];
        if entry.id == 0 { continue; }
        if entry.wait.key.address != 0 {
            if entry.wait.expires >= 0 && entry.wait.expires < wake { wake = entry.wait.expires; }
            continue;
        }
        let request = process.waits[i];
        if request.target.kind == .None {
            ready[i] = knix_windows_pipes::ready(entries[i], session.table, pipes);
        } else {
            let child, event, exists = find_waitable(session.processes, pid, request);
            ready[i] = child >= 0 || !exists;
        }
        if !ready[i] {
            let signals = if i == process.slot { process.signals } else { process.threads.saved[i].signals };
            ready[i] = knix_windows_signals::interrupting(signals, process.shared_signals, process.actions) != 0;
        }
    }
    return knix_execution::next_ready_thread(group, fn[ready: const bool[:]](index: i64) -> bool { return ready[index]; });
}

fn select_process(gate: const knix_windows_gate::Gate&, session: const Session&, process: Process&,
                  banks: ParkedProcess[:], requests: const knix_windows_pipes::PipeRequests&,
                  pipes: const knix_pipes::Pipes&, rotate: bool) -> i64, i64, i64 {
    let first = session.active + (if rotate { 1 } else { 0 });
    while true {
        let now = knix_windows_threads::monotonic_ms();
        if now >= session.deadline { return -1, -1, 124; }
        var wake = session.deadline;
        for offset in knix_execution::PROCESS_LIMIT {
            let candidate = (first + offset) % knix_execution::PROCESS_LIMIT;
            let entry = session.processes.entries[candidate];
            if entry.pid == 0 || entry.exited { continue; }
            if entry.kill_pending {
                let slot = if candidate == session.active { process.slot } else { banks[candidate].process.slot };
                return candidate, slot, 0;
            }
            if entry.stopped { continue; }
            let thread = if candidate == session.active {
                ready_thread(process, session, entry.pid, requests.entries[..], pipes, now, wake)
            } else {
                ready_thread(banks[candidate].process, session, entry.pid, banks[candidate].pipe_entries[..], pipes, now, wake)
            };
            if thread >= 0 { return candidate, thread, 0; }
        }
        if knix_win::wait(gate.thread, (wake - now) as u32) != 258 { return -1, -1, -1; }
    }
    return -1, -1, -1;
}

fn complete_wait(trap: Trap&, process: Process&, session: Session&, requests: knix_windows_pipes::PipeRequests&,
                 code: const knix_x64_code::CodeMap&, pipes: knix_pipes::Pipes&) -> bool {
    let slot = process.slot;
    let regs = trap.registers[..];
    knix_windows_threads::reply(process.threads.group, slot, regs);
    let child = process.waits[slot];
    let pipe = requests.entries[slot];
    var operation: u64 = 0;
    var response: i64 = 0;
    var blocked = false;
    if child.target.kind != .None {
        operation = knix_abi::SYS_WAIT4;
        response = wait_child(session, process.memory, child);
        blocked = response == WAIT_CHILD;
        if !blocked { process.waits[slot] = ChildWait {}; }
    } else if pipe.description >= 0 {
        operation = pipe.operation;
        let result, broken = knix_windows_pipes::resume(requests, slot, process.memory, code, session.table, pipes);
        response = result;
        blocked = response == knix_windows_pipes::WAIT;
        if broken {
            let sender = session.processes.entries[session.active].pid;
            knix_windows_signals::queue(process.signals, process.actions, knix_windows_pipes::SIGPIPE as u64, false, sender);
        }
    } else { return true; }
    if blocked {
        let number = knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions);
        if number == 0 { return false; }
        if child.target.kind != .None { process.waits[slot] = ChildWait {}; }
        else { knix_windows_pipes::finish(requests, slot, session.table); }
        response = if pipe.completed > 0 { pipe.completed } else { knix_abi::ERR_INTR };
        if pipe.completed == 0 && (process.actions.flags[number] & knix_execution::RESTART) != 0 {
            regs[knix_windows_gate::RAX] = operation;
            regs[knix_windows_gate::RIP] -= 2;
            return true;
        }
    }
    regs[knix_windows_gate::RAX] = response as! u64;
    return true;
}

fn send_child_notice(parent: Process&, child: const knix_execution::ProcessEntry, code: u32, value: u32) -> bool {
    let number = knix_execution::SIG_CHILD as i32;
    let handler = parent.actions.handlers[number];
    let flags = parent.actions.flags[number];
    let terminal = code == CLD_EXITED || code == CLD_KILLED;
    if handler != 1 && (terminal || (flags & knix_execution::NO_CHILD_STOP) == 0) {
        let info = knix_execution::PendingSignal { number, code, child.pid, value };
        knix_windows_threads::signal_process(parent.threads, parent.slot, parent.signals, parent.shared_signals,
                                            parent.actions, info);
    }
    return terminal && (handler == 1 || (flags & knix_execution::NO_CHILD_WAIT) != 0);
}

fn notify_parent(session: const Session&, process: Process&, banks: ParkedProcess[:], child: i64,
                 code: u32, value: u32) -> bool {
    let entry = session.processes.entries[child];
    let parent = knix_execution::process_slot(session.processes, entry.parent);
    if parent < 0 { return false; }
    if parent == session.active { return send_child_notice(process, entry, code, value); }
    return send_child_notice(banks[parent].process, entry, code, value);
}

fn stop_guest(session: Session&, process: Process&, banks: ParkedProcess[:], child: i64, number: u32) {
    if knix_execution::stop_process(session.processes.entries[child], number) {
        notify_parent(session, process, banks, child, CLD_STOPPED, number);
    }
}

fn notify_exit(session: Session&, process: Process&, banks: ParkedProcess[:], child: i64) {
    let status = session.processes.entries[child].status;
    let code = if status.signaled { CLD_KILLED } else { CLD_EXITED };
    if notify_parent(session, process, banks, child, code, status.value) {
        knix_execution::collect_child(session.processes, child, .Exited);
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

fn finish_child(session: Session&, process: Process&, banks: ParkedProcess[:], requests: knix_windows_pipes::PipeRequests&,
                status: knix_execution::ProcessExit) {
    for i in knix_execution::THREAD_LIMIT {
        if requests.entries[i].description >= 0 { knix_windows_pipes::finish(requests, i, session.table); }
    }
    knix_resources::close_descriptors(session.table);
    let exiting = session.processes.entries[session.active].pid;
    var adopted_zombies: i64[..knix_execution::PROCESS_LIMIT] = [];
    var connected_groups: i32[..knix_execution::PROCESS_LIMIT] = [];
    for slot in knix_execution::PROCESS_LIMIT {
        let entry = session.processes.entries[slot];
        if entry.exited && entry.parent == exiting { adopted_zombies.push(slot); }
        if !entry.stopped || entry.exited || knix_execution::orphaned(session.processes, slot) { continue; }
        var tracked = false;
        for pgid in connected_groups {
            if entry.pgid == pgid { tracked = true; break; }
        }
        if !tracked { connected_groups.push(entry.pgid); }
    }
    knix_execution::exit_child(session.processes, session.active, status);
    for child in adopted_zombies { notify_exit(session, process, banks, child); }
    resume_orphans(session, process, banks, connected_groups[..]);
    notify_exit(session, process, banks, session.active);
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
        if knix_execution::continue_process(entry) { notice = CLD_CONTINUED; }
    }
    if number == knix_execution::SIG_STOP {
        return 0, if knix_execution::stop_process(entry, number as u32) { CLD_STOPPED } else { 0 };
    }
    if knix_execution::terminal_stop(number) && process.actions.handlers[info.number] == 0 {
        let recipient = if thread < 0 {
            knix_windows_threads::unblocked_thread(process.threads, process.slot, process.signals, info.number)
        } else { thread };
        if recipient >= 0 {
            let mask = if recipient == process.slot { process.signals.blocked } else { process.threads.saved[recipient].signals.blocked };
            if (mask & knix_execution::signal_bit(info.number)) == 0 {
                return 0, if !orphaned && knix_execution::stop_process(entry, number as u32) { CLD_STOPPED } else { 0 };
            }
        }
    }
    let result = if thread < 0 {
        knix_windows_threads::signal_process(process.threads, process.slot, process.signals, process.shared_signals, process.actions, info)
    } else {
        knix_windows_threads::signal_thread(process.threads, process.slot, process.signals, thread, process.actions, info)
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
    let info = knix_execution::PendingSignal { number as i32, 0, caller.pid };
    if pid > 0 {
        let target = process_slot(session, process, banks, pid);
        return if target < 0 { knix_abi::ERR_SRCH } else { send_signal(session, process, banks, target, 0, info) };
    }
    let selector = knix_execution::select_process_id(caller, pid);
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
    return send_signal(session, process, banks, owner, tid, knix_execution::PendingSignal { number as i32, 0xfffffffa, sender });
}
