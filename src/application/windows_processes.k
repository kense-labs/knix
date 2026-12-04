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
    group: knix_execution::ProcessGroup = knix_execution::ProcessGroup {},
    active: i64 = 0,
    backing_bytes: u64 = 0,
    switch_at: i64 = 0,
}

struct ChildWait {
    target: i32 = 0,
    address: u64 = 0,
    nonblocking: bool = false,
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
let SIGCHLD: u64 = 17;
let WAIT_CHILD: i64 = -4097;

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
        let tid = session.group.entries[session.active].pid as u64;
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
    let pid = knix_execution::add_child(session.group, session.active, child);
    bank.process = Process { memory: process.memory, actions: process.actions };
    bank.process.threads.group.next_id = pid;
    let clear = if (clone_flags & knix_threads::CHILD_CLEAR) != 0 { child_tid } else { 0 };
    knix_execution::add_thread(bank.process.threads.group, 0, 0, clear);
    let signal_state = knix_execution::SignalState { blocked: process.signals.blocked, stack: process.signals.stack };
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
    let parent = session.group.entries[session.active].pid;
    let child, exists = knix_execution::find_child(session.group, parent, request.target);
    if !exists { return knix_abi::ERR_CHILD; }
    if child < 0 { return if request.nonblocking { 0 } else { WAIT_CHILD }; }
    let entry = session.group.entries[child];
    if request.address != 0 {
        if !knix_threads::writable(memory, request.address, 4) { return knix_abi::ERR_FAULT; }
        let status = knix_execution::wait_status(entry.status) as u64;
        knix_win::copy_native_words(request.address, status, 4);
    }
    session.group.entries[child] = knix_execution::ProcessEntry {};
    return entry.pid;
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
        if request.target == 0 {
            ready[i] = knix_windows_pipes::ready(entries[i], session.table, pipes);
        } else {
            let child, exists = knix_execution::find_child(session.group, pid, request.target);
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
            let entry = session.group.entries[candidate];
            if entry.pid == 0 || entry.exited { continue; }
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
    if child.target != 0 {
        operation = knix_abi::SYS_WAIT4;
        response = wait_child(session, process.memory, child);
        blocked = response == WAIT_CHILD;
        if !blocked { process.waits[slot] = ChildWait {}; }
    } else if pipe.description >= 0 {
        operation = pipe.operation;
        let result, broken = knix_windows_pipes::resume(requests, slot, process.memory, code, session.table, pipes);
        response = result;
        blocked = response == knix_windows_pipes::WAIT;
        if broken { knix_windows_signals::queue(process.signals, process.actions, knix_windows_pipes::SIGPIPE as u64, false); }
    } else { return true; }
    if blocked {
        let number = knix_windows_signals::interrupting(process.signals, process.shared_signals, process.actions);
        if number == 0 { return false; }
        if child.target != 0 { process.waits[slot] = ChildWait {}; }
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

fn finish_child(session: Session&, banks: ParkedProcess[:], requests: knix_windows_pipes::PipeRequests&,
                status: knix_execution::ProcessExit) {
    let parent = session.group.entries[session.active].parent;
    for i in knix_execution::THREAD_LIMIT {
        if requests.entries[i].description >= 0 { knix_windows_pipes::finish(requests, i, session.table); }
    }
    knix_resources::close_descriptors(session.table);
    knix_execution::exit_child(session.group, session.active, status);
    for i in knix_execution::PROCESS_LIMIT {
        if session.group.entries[i].pid != parent { continue; }
        let process: Process& = banks[i].process;
        knix_windows_signals::queue(process.shared_signals, process.actions, SIGCHLD, false);
        break;
    }
}
