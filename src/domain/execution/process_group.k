import domain.execution.cpu_time;
import domain.execution.resource_limits;
import domain.execution.thread_group;

namespace knix_execution;

let DEFAULT_PROCESS_LIMIT: i64 = 8;
let PROCESS_LIMIT: i64 = 16;
let INIT_PID: i32 = 1;

struct ProcessExit {
    value: u32 = 0,
    signaled: bool = false,
}

fn wait_status(status: ProcessExit) -> u32 {
    return if status.signaled { status.value } else { status.value << 8 };
}

fn shell_status(status: ProcessExit) -> u32 {
    return if status.signaled { 128 + status.value } else { status.value };
}

struct ProcessEntry {
    pid: i32 = 0,
    parent: i32 = 0,
    pgid: i32 = 0,
    sid: i32 = 0,
    execed: bool = false,
    exited: bool = false,
    stopped: bool = false,
    stop_report: u32 = 0,
    continue_report: bool = false,
    kill_pending: bool = false,
    status: ProcessExit = ProcessExit {},
    address_space: i64 = -1,
    vfork_caller: i32 = 0,
    controlling_terminal: i64 = -1,
    limits: knix_limits::Limits = knix_limits::Limits {},
    cpu: CpuTime = CpuTime {},
    waited_cpu: CpuTime = CpuTime {},
    parent_thread: i32 = 0,
    exec_state_id: u64 = 0,
    dumpable: bool = true,
    pdeathsig: i32 = 0,
}

struct ProcessRegistry {
    entries: ProcessEntry[PROCESS_LIMIT] = [ProcessEntry {}; PROCESS_LIMIT],
    next_id: i32 = INIT_PID + 1,
    next_exec_state_id: u64 = 1,
    process_limit: i64 = DEFAULT_PROCESS_LIMIT,
}

enum ProcessError { None, Invalid, Missing, Permission, ChildExecuted }
enum ChildEvent { None, Exited, Stopped, Continued }
enum ProcessMatch { None, Id, Group, Any }

struct ProcessSelector {
    kind: ProcessMatch = ProcessMatch.None,
    id: i64 = 0,
}

fn start_group(group: ProcessRegistry&, limits: knix_limits::Limits = knix_limits::Limits {}) {
    let exec_state = new_exec_state_id(group);
    group.entries[0] = ProcessEntry { pid: INIT_PID, pgid: INIT_PID, sid: INIT_PID, address_space: 0,
                                      limits: limits, exec_state_id: exec_state };
}

fn process_slot(group: const ProcessRegistry&, pid: i32) -> i64 {
    if pid <= 0 { return -1; }
    for slot in PROCESS_LIMIT {
        if group.entries[slot].pid == pid { return slot; }
    }
    return -1;
}

fn free_process(group: const ProcessRegistry&) -> i64 {
    if group.next_id >= THREAD_ID_LIMIT { return -1; }
    let limit = if group.process_limit <= 0 || group.process_limit > PROCESS_LIMIT {
        PROCESS_LIMIT
    } else { group.process_limit };
    for slot in 1..limit {
        if group.entries[slot].pid == 0 { return slot; }
    }
    return -1;
}

fn add_child(group: ProcessRegistry&, parent: i64, child: i64, address_space: i64 = -1, vfork_caller: i32 = 0,
             parent_thread: i32 = 0) -> i32 {
    let owner = group.entries[parent];
    let pid = group.next_id;
    group.next_id += 1;
    let shares_image = address_space >= 0 && address_space == owner.address_space;
    let exec_state = if shares_image { owner.exec_state_id } else { new_exec_state_id(group) };
    group.entries[child] = ProcessEntry { pid: pid, parent: owner.pid, pgid: owner.pgid, sid: owner.sid,
                                         address_space: address_space, vfork_caller: vfork_caller,
                                         controlling_terminal: owner.controlling_terminal, limits: owner.limits,
                                         parent_thread: if parent_thread == 0 { owner.pid } else { parent_thread },
                                         exec_state_id: exec_state, dumpable: owner.dumpable };
    return pid;
}

fn new_exec_state_id(group: ProcessRegistry&) -> u64 {
    let identifier = group.next_exec_state_id;
    group.next_exec_state_id += 1;
    return identifier;
}

fn set_dumpable(group: ProcessRegistry&, slot: i64, dumpable: bool) {
    let shared_state = group.entries[slot].exec_state_id;
    for index in PROCESS_LIMIT {
        if group.entries[index].exec_state_id == shared_state { group.entries[index].dumpable = dumpable; }
    }
}

fn address_space_users(group: const ProcessRegistry&, space: i64) -> i64 {
    if space < 0 { return 0; }
    var users: i64 = 0;
    for entry in group.entries {
        if entry.address_space == space { users += 1; }
    }
    return users;
}

fn unused_address_space(group: const ProcessRegistry&) -> i64 {
    for space in PROCESS_LIMIT {
        if address_space_users(group, space) == 0 { return space; }
    }
    return -1;
}

fn awaiting_vfork(group: const ProcessRegistry&, tid: i32) -> bool {
    if tid <= 0 { return false; }
    for entry in group.entries {
        if entry.vfork_caller == tid { return true; }
    }
    return false;
}

fn has_other_process(group: const ProcessRegistry&, active: i64) -> bool {
    for slot in PROCESS_LIMIT {
        if slot != active && group.entries[slot].pid != 0 && !group.entries[slot].exited { return true; }
    }
    return false;
}

fn exec_process(group: ProcessRegistry&, slot: i64, space: i64) -> bool {
    let exec_state = new_exec_state_id(group);
    let entry: ProcessEntry& = group.entries[slot];
    let releases_caller = entry.vfork_caller != 0;
    entry.address_space = space;
    entry.vfork_caller = 0;
    entry.execed = true;
    entry.exec_state_id = exec_state;
    entry.dumpable = true;
    return releases_caller;
}

fn set_process_group(group: ProcessRegistry&, sender: i64, pid: i32, pgid: i32) -> ProcessError {
    if pgid < 0 { return .Invalid; }
    let caller = group.entries[sender];
    let target = if pid == 0 { sender } else { process_slot(group, pid) };
    if target < 0 { return .Missing; }
    let entry: ProcessEntry& = group.entries[target];
    if target != sender {
        if entry.parent != caller.pid { return .Missing; }
        if entry.sid != caller.sid { return .Permission; }
        if entry.execed { return .ChildExecuted; }
    }
    if entry.sid == entry.pid { return .Permission; }
    let requested = if pgid == 0 { entry.pid } else { pgid };
    if requested != entry.pid {
        var exists = false;
        for member in group.entries {
            if member.pgid == requested && member.sid == entry.sid { exists = true; break; }
        }
        if !exists { return .Permission; }
    }
    entry.pgid = requested;
    return .None;
}

fn start_session(group: ProcessRegistry&, caller: i64) -> ProcessError {
    let pid = group.entries[caller].pid;
    for entrant in group.entries {
        if entrant.pgid == pid { return .Permission; }
    }
    group.entries[caller].pgid = pid;
    group.entries[caller].sid = pid;
    group.entries[caller].controlling_terminal = -1;
    return .None;
}

fn orphaned(group: const ProcessRegistry&, slot: i64) -> bool {
    let member = group.entries[slot];
    for entry in group.entries {
        if entry.pgid != member.pgid || entry.exited { continue; }
        let parent = process_slot(group, entry.parent);
        if parent >= 0 {
            let owner = group.entries[parent];
            if !owner.exited && owner.sid == member.sid && owner.pgid != member.pgid { return false; }
        }
    }
    return true;
}

fn stop_process(entry: ProcessEntry&, signal: u32) -> bool {
    if entry.stopped { return false; }
    entry.stopped = true;
    entry.stop_report = signal;
    entry.continue_report = false;
    return true;
}

fn continue_process(entry: ProcessEntry&) -> bool {
    if !entry.stopped { return false; }
    entry.stopped = false;
    entry.stop_report = 0;
    entry.continue_report = true;
    return true;
}

fn exit_child(group: ProcessRegistry&, child: i64, status: ProcessExit) {
    let pid = group.entries[child].pid;
    group.entries[child].exited = true;
    group.entries[child].status = status;
    group.entries[child].address_space = -1;
    group.entries[child].vfork_caller = 0;
    for slot in 1..PROCESS_LIMIT {
        if group.entries[slot].parent == pid {
            group.entries[slot].parent = INIT_PID;
            group.entries[slot].parent_thread = INIT_PID;
        }
    }
}

fn reassign_child_threads(group: ProcessRegistry&, parent: i32, departing: i32, adopter: i32) {
    for index in PROCESS_LIMIT {
        let child: ProcessEntry& = group.entries[index];
        if child.parent == parent && (departing == 0 || child.parent_thread == departing) {
            child.parent_thread = adopter;
        }
    }
}

fn select_process_id(caller: const ProcessEntry&, argument: i32) -> ProcessSelector {
    if argument > 0 { return ProcessSelector { .Id, argument }; }
    if argument == 0 { return ProcessSelector { .Group, caller.pgid }; }
    if argument == -1 { return ProcessSelector { .Any }; }
    return ProcessSelector { .Group, -(argument as i64) };
}

fn matches_process(entry: const ProcessEntry&, selector: ProcessSelector) -> bool {
    return entry.pid != 0 && (selector.kind == .Any ||
           (selector.kind == .Id && entry.pid == selector.id) ||
           (selector.kind == .Group && entry.pgid == selector.id));
}

fn find_child(group: const ProcessRegistry&, parent: i32, selector: ProcessSelector,
              stopped: bool, continued: bool, exited: bool = true, parent_thread: i32 = 0) -> i64, ChildEvent, bool {
    var exists = false;
    for slot in 1..PROCESS_LIMIT {
        let candidate = group.entries[slot];
        if candidate.parent != parent || !matches_process(candidate, selector) ||
           (parent_thread != 0 && candidate.parent_thread != parent_thread) { continue; }
        if candidate.exited {
            if exited { return slot, .Exited, true; }
        } else {
            if stopped && candidate.stop_report != 0 { return slot, .Stopped, true; }
            if continued && candidate.continue_report { return slot, .Continued, true; }
        }
        exists = true;
    }
    return -1, .None, exists;
}

fn child_wait_status(entry: const ProcessEntry&, event: ChildEvent) -> u32 {
    if event == .Stopped { return (entry.stop_report << 8) | 0x7f; }
    if event == .Continued { return 0xffff; }
    return wait_status(entry.status);
}

fn collect_child(group: ProcessRegistry&, child: i64, event: ChildEvent, waited: bool = true) {
    if event == .Exited {
        let entry = group.entries[child];
        let parent = process_slot(group, entry.parent);
        if waited && parent >= 0 {
            let collected = sum_cpu(entry.cpu, entry.waited_cpu);
            group.entries[parent].waited_cpu = sum_cpu(group.entries[parent].waited_cpu, collected);
        }
        group.entries[child] = ProcessEntry {};
    } else if event == .Stopped { group.entries[child].stop_report = 0; }
    else if event == .Continued { group.entries[child].continue_report = false; }
}
