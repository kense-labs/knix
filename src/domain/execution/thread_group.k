namespace knix_execution;

let THREAD_LIMIT: i64 = 32;

struct FutexKey {
    address: u64 = 0,
    process_private: bool = false,
}

struct FutexWait {
    key: FutexKey = FutexKey {},
    bitset: u32 = 0,
    expires: i64 = -1,
    order: u64 = 0,
}

struct GuestThread {
    id: i32 = 0,
    kernel_id: i32 = 0,
    clear_tid: u64 = 0,
    delivery: i32 = 0,
    wait: FutexWait = FutexWait {},
    reply_pending: bool = false,
    reply: i64 = 0,
}

struct ThreadGroup {
    entries: GuestThread[32] = [GuestThread {}; 32],
    active: i64 = 0,
    cursor: i64 = 0,
    next_id: i32 = 1,
    last_status: i64 = 0,
    next_wait: u64 = 1,
}

fn free_thread(group: const ThreadGroup&) -> i64 {
    if group.next_id >= 2147483647 { return -1; }
    for slot in THREAD_LIMIT {
        if group.entries[slot].id == 0 { return slot; }
    }
    return -1;
}

fn add_thread(group: ThreadGroup&, slot: i64, kernel_id: i32, clear_tid: u64) -> i32 {
    let id = group.next_id;
    group.entries[slot] = GuestThread { id, kernel_id, clear_tid };
    group.next_id += 1;
    group.active += 1;
    return id;
}

fn next_thread(group: ThreadGroup&) -> i64 {
    for offset in THREAD_LIMIT {
        let slot = (group.cursor + offset) % THREAD_LIMIT;
        if group.entries[slot].id != 0 && group.entries[slot].wait.key.address == 0 {
            group.cursor = (slot + 1) % THREAD_LIMIT;
            return slot;
        }
    }
    return -1;
}

fn thread_kernel_id(group: const ThreadGroup&, id: u64) -> i32 {
    if id > 2147483647 || id == 0 { return 0; }
    for thread in group.entries {
        if thread.id == (id as i32) { return thread.kernel_id; }
    }
    return 0;
}

fn remove_thread(group: ThreadGroup&, slot: i64, status: i64) {
    group.entries[slot] = GuestThread {};
    group.active -= 1;
    group.last_status = status;
}

fn park_futex(group: ThreadGroup&, slot: i64, key: FutexKey, bitset: u32, expires: i64) {
    group.entries[slot].wait = FutexWait { key, bitset, expires, group.next_wait };
    group.next_wait += 1;
}

fn ready_futex(group: ThreadGroup&, slot: i64, status: i64) {
    group.entries[slot].wait = FutexWait {};
    group.entries[slot].reply_pending = true;
    group.entries[slot].reply = status;
}

fn expire_futex(group: ThreadGroup&, now: i64, status: i64) {
    for slot in THREAD_LIMIT {
        let wait = group.entries[slot].wait;
        if wait.key.address != 0 && wait.expires >= 0 && wait.expires <= now {
            ready_futex(group, slot, status);
        }
    }
}

fn wake_futex(group: ThreadGroup&, key: FutexKey, bitset: u32, limit: i64) -> i64 {
    var count = 0;
    while count < limit {
        var selected = -1;
        var oldest: u64 = 0;
        for slot in THREAD_LIMIT {
            let wait = group.entries[slot].wait;
            if wait.key == key && (wait.bitset & bitset) != 0 &&
               (selected < 0 || wait.order < oldest) {
                oldest = wait.order;
                selected = slot;
            }
        }
        if selected < 0 { break; }
        ready_futex(group, selected, 0);
        count += 1;
    }
    return count;
}
