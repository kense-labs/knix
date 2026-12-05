import domain.execution.thread_group;

namespace knix_execution;

struct PriorityThread {
    id: i32 = 0,
    owner: i32 = 0,
    base: i32 = 0,
    effective: i32 = 0,
    wait_key: FutexKey = FutexKey {},
    wait_order: u64 = 0,
    address: u64 = 0,
    lease: u64 = 0,
}

fn snapshot_priority(group: const ThreadGroup&, entries: PriorityThread[:]) {
    for slot in THREAD_LIMIT {
        let entry: const GuestThread& = group.entries[slot];
        entries[slot] = PriorityThread { id: entry.id, base: entry.scheduling.priority };
        if entry.id != 0 && is_priority_lock(entry.wait.kind) {
            let task: PriorityThread& = entries[slot];
            task.owner = entry.wait.pi_owner;
            task.wait_key = entry.wait.key;
            task.wait_order = entry.wait.order;
            task.address = entry.wait.pi_address;
            task.lease = entry.wait.lease;
        }
    }
}

fn priority_thread(entries: const PriorityThread[:], id: i32) -> i64 {
    if id == 0 { return -1; }
    for entry, index in entries {
        if entry.id == id { return index; }
    }
    return -1;
}

fn priority_cycle(entries: const PriorityThread[:], waiter: i32, owner: i64) -> bool {
    var current = owner;
    for _ in entries.len {
        if current < 0 { return false; }
        if entries[current].id == waiter { return true; }
        current = priority_thread(entries, entries[current].owner);
    }
    return current >= 0;
}

fn inherit_priorities(entries: PriorityThread[:]) {
    for index in entries.len { entries[index].effective = entries[index].base; }
    // Each wait contributes its base priority to every owner in its dependency chain.
    for entry in entries {
        if entry.base == 0 || entry.owner == 0 { continue; }
        var owner = priority_thread(entries, entry.owner);
        while owner >= 0 && entries[owner].effective < entry.base {
            entries[owner].effective = entry.base;
            owner = priority_thread(entries, entries[owner].owner);
        }
    }
}

fn priority_waiter(entries: const PriorityThread[:], key: FutexKey) -> i64 {
    var selected: i64 = -1;
    for entry, index in entries {
        if entry.wait_order == 0 || entry.wait_key != key { continue; }
        if selected < 0 || entry.effective > entries[selected].effective ||
           (entry.effective == entries[selected].effective && entry.wait_order < entries[selected].wait_order) {
            selected = index;
        }
    }
    return selected;
}

fn has_priority_waiter(group: const ThreadGroup&, key: FutexKey) -> bool {
    for entry in group.entries {
        if entry.id != 0 && is_priority_wait(entry.wait.kind) && entry.wait.key == key { return true; }
    }
    return false;
}

fn has_priority_dependants(group: const ThreadGroup&, owner: i32) -> bool {
    for entry in group.entries { if entry.wait.pi_owner == owner { return true; } }
    return false;
}

fn handoff_priority_wait(group: ThreadGroup&, key: FutexKey, successor: i32, status: i64 = 0) {
    for slot in THREAD_LIMIT {
        let entry: GuestThread& = group.entries[slot];
        if entry.id == 0 || !is_priority_lock(entry.wait.kind) || entry.wait.key != key { continue; }
        if entry.id == successor || status < 0 { ready_futex(group, slot, status); }
        else { entry.wait.pi_owner = successor; }
    }
}

fn requeue_priority_wait(group: ThreadGroup&, slot: i64, owner: i32, order: u64) {
    if owner == 0 {
        ready_futex(group, slot, 0);
        return;
    }
    let thread: GuestThread& = group.entries[slot];
    let wait: FutexWait& = thread.wait;
    wait.kind = .RequeuedPriorityLock;
    wait.key = wait.pi_target.key;
    wait.lease = wait.pi_target.lease;
    wait.pi_target = FutexLocation {};
    wait.pi_owner = owner;
    wait.order = order;
    wait.queue_priority = thread.scheduling.priority;
}
