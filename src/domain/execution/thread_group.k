import domain.execution.clock_wait;
import domain.execution.cpu_time;
import domain.execution.signal_mask;

namespace knix_execution;

let THREAD_LIMIT: i64 = 32;
let THREAD_ID_LIMIT: i32 = 0x3fffffff;

struct FutexKey {
    address: u64 = 0,
    process_private: bool = false,
    backing: u64 = 0,
    address_space_id: u64 = 0,
}

struct FutexLocation {
    key: FutexKey = FutexKey {},
    lease: u64 = 0,
}

enum FutexOperation { Set, Add, Or, AndNot, Xor }

struct FutexWordUpdate {
    operation: FutexOperation = .Set,
    operand: u32 = 0,
}

fn updated_futex_word(update: FutexWordUpdate, word: u32) -> u32 {
    let operand = update.operand;
    if update.operation == .Add { return (((word as u64) + operand) & 0xffffffff) as u32; }
    if update.operation == .Or { return word | operand; }
    if update.operation == .AndNot { return word & ~operand; }
    if update.operation == .Xor { return word ^ operand; }
    return operand;
}

struct FutexWait {
    key: FutexKey = FutexKey {},
    bitset: u32 = 0,
    expires: i64 = -1,
    order: u64 = 0,
    lease: u64 = 0,
}

struct GuestThread {
    id: i32 = 0,
    kernel_id: i32 = 0,
    clear_tid: u64 = 0,
    delivery: i32 = 0,
    wait: FutexWait = FutexWait {},
    reply_pending: bool = false,
    reply: i64 = 0,
    robust_head: u64 = 0,
    cpu: CpuTime = CpuTime {},
    clock_wait: ClockWait = ClockWait {},
    signal_wait: SignalWait = SignalWait {},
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
    if group.next_id >= THREAD_ID_LIMIT { return -1; }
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
    return next_ready_thread(group, fn(slot: i64) -> bool { return true; });
}

fn next_ready_thread<Ready>(group: ThreadGroup&, ready: Ready) -> i64 {
    for offset in THREAD_LIMIT {
        let slot = (group.cursor + offset) % THREAD_LIMIT;
        if group.entries[slot].id != 0 && group.entries[slot].wait.order == 0 && ready(slot) {
            group.cursor = (slot + 1) % THREAD_LIMIT;
            return slot;
        }
    }
    return -1;
}

fn thread_slot(group: const ThreadGroup&, id: u64) -> i64 {
    if id >= (THREAD_ID_LIMIT as u64) || id == 0 { return -1; }
    for slot in THREAD_LIMIT {
        if group.entries[slot].id == (id as i32) { return slot; }
    }
    return -1;
}

fn remove_thread(group: ThreadGroup&, slot: i64, status: i64) {
    group.entries[slot] = GuestThread {};
    group.active -= 1;
    group.last_status = status;
}

fn park_futex(group: ThreadGroup&, slot: i64, key: FutexKey, bitset: u32, expires: i64, lease: u64 = 0) {
    group.entries[slot].wait = FutexWait { key, bitset, expires, group.next_wait, lease };
    group.next_wait += 1;
}

fn ready_futex(group: ThreadGroup&, slot: i64, status: i64) {
    group.entries[slot].wait = FutexWait {};
    group.entries[slot].reply_pending = true;
    group.entries[slot].reply = status;
}

fn move_futex(group: ThreadGroup&, slot: i64, destination: FutexLocation) {
    let wait: FutexWait& = group.entries[slot].wait;
    wait.key = destination.key;
    wait.lease = destination.lease;
}

fn expire_futex(group: ThreadGroup&, now: i64, status: i64) {
    for slot in THREAD_LIMIT {
        let wait = group.entries[slot].wait;
        if wait.order != 0 && wait.expires >= 0 && wait.expires <= now {
            ready_futex(group, slot, status);
        }
    }
}

fn first_futex_waiter(group: const ThreadGroup&, key: FutexKey, bitset: u32, minimum_order: u64 = 1) -> i64, u64 {
    var selected: i64 = -1;
    var oldest: u64 = 0;
    for slot in THREAD_LIMIT {
        let wait = group.entries[slot].wait;
        if wait.order >= minimum_order && wait.key == key && (wait.bitset & bitset) != 0 &&
           (selected < 0 || wait.order < oldest) {
            oldest = wait.order;
            selected = slot;
        }
    }
    return selected, oldest;
}

fn requeue_futex(group: ThreadGroup&, source: FutexKey, destination: FutexLocation, limit: i64) -> i64 {
    var moved: i64 = 0;
    var minimum_order: u64 = 1;
    while moved < limit {
        let slot, order = first_futex_waiter(group, source, 0xffffffff, minimum_order);
        if slot < 0 { break; }
        move_futex(group, slot, destination);
        minimum_order = order + 1;
        moved += 1;
    }
    return moved;
}

fn wake_futex(group: ThreadGroup&, key: FutexKey, bitset: u32, limit: i64) -> i64 {
    var count = 0;
    while count < limit {
        let selected, _ = first_futex_waiter(group, key, bitset);
        if selected < 0 { break; }
        ready_futex(group, selected, 0);
        count += 1;
    }
    return count;
}
