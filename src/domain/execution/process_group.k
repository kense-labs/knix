import domain.execution.thread_group;

namespace knix_execution;

let PROCESS_LIMIT: i64 = 8;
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
    exited: bool = false,
    status: ProcessExit = ProcessExit {},
}

struct ProcessGroup {
    entries: ProcessEntry[PROCESS_LIMIT] = [ProcessEntry {}; PROCESS_LIMIT],
    next_id: i32 = INIT_PID + 1,
}

fn start_group(group: ProcessGroup&) {
    group.entries[0] = ProcessEntry { pid: INIT_PID };
}

fn free_process(group: const ProcessGroup&) -> i64 {
    if group.next_id >= THREAD_ID_LIMIT { return -1; }
    for slot in 1..PROCESS_LIMIT {
        if group.entries[slot].pid == 0 { return slot; }
    }
    return -1;
}

fn add_child(group: ProcessGroup&, parent: i64, child: i64) -> i32 {
    let pid = group.next_id;
    group.next_id += 1;
    group.entries[child] = ProcessEntry { pid, group.entries[parent].pid };
    return pid;
}

fn exit_child(group: ProcessGroup&, child: i64, status: ProcessExit) {
    let pid = group.entries[child].pid;
    group.entries[child].exited = true;
    group.entries[child].status = status;
    for slot in 1..PROCESS_LIMIT {
        if group.entries[slot].parent == pid { group.entries[slot].parent = INIT_PID; }
    }
}

// Return a zombie slot when there is a matching exit, or whether a live child can exit later.
fn find_child(group: const ProcessGroup&, parent: i32, target: i32) -> i64, bool {
    var exists = false;
    for slot in 1..PROCESS_LIMIT {
        let candidate = group.entries[slot];
        if candidate.parent != parent || (target != -1 && candidate.pid != target) { continue; }
        if candidate.exited { return slot, true; }
        exists = true;
    }
    return -1, exists;
}
