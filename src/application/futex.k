import os;
import application.clock_calls;
import application.guest_memory;
import domain.execution.address_space;
import domain.execution.futex_priority;
import domain.execution.page_arena;
import domain.execution.thread_group;
import platform.linux_ptrace;
import platform.native;
import shim.elf64;
import shim.linux_clock;
import shim.linux_x86_64.syscall;

namespace knix_futex;

let WAIT: u64 = 0;
let WAKE: u64 = 1;
let REQUEUE: u64 = 3;
let CMP_REQUEUE: u64 = 4;
let WAKE_OP: u64 = 5;
let LOCK_PI: u64 = 6;
let UNLOCK_PI: u64 = 7;
let TRYLOCK_PI: u64 = 8;
let WAIT_BITSET: u64 = 9;
let WAKE_BITSET: u64 = 10;
let WAIT_REQUEUE_PI: u64 = 11;
let CMP_REQUEUE_PI: u64 = 12;
let LOCK_PI2: u64 = 13;
let PRIVATE: u64 = 128;
let REALTIME: u64 = 256;
let FUTEX2_SIZE32: u64 = 2;
let WAIT_ENTRY_BYTES: i64 = 24;
let PI_TID: u32 = 0x3fffffff;
let PI_OWNER_DIED: u32 = 0x40000000;
let PI_WAITERS: u32 = 0x80000000;

struct WaitEntry {
    address: u64 = 0,
    value: u32 = 0,
    private: bool = false,
}

fn is_futex_call(number: u64) -> bool {
    return number == knix_abi::SYS_FUTEX || number == knix_abi::SYS_FUTEX_WAITV ||
           (number >= knix_abi::SYS_FUTEX_WAKE && number <= knix_abi::SYS_FUTEX_REQUEUE);
}

fn restart_call(kind: knix_execution::FutexWaitKind) -> u64 {
    if kind == .Wait { return knix_abi::SYS_FUTEX_WAIT; }
    if kind == .WaitVector { return knix_abi::SYS_FUTEX_WAITV; }
    return knix_abi::SYS_FUTEX;
}

fn priority_command(flags: u64) -> bool {
    let command = (flags & 0xffffffff) & ~(PRIVATE | REALTIME);
    return command == LOCK_PI || command == UNLOCK_PI || command == TRYLOCK_PI || command == LOCK_PI2 ||
           command == WAIT_REQUEUE_PI || command == CMP_REQUEUE_PI;
}

fn priority_requeue_command(flags: u64) -> bool {
    return ((flags & 0xffffffff) & ~(PRIVATE | REALTIME)) == CMP_REQUEUE_PI;
}

fn interrupted_wait(kind: knix_execution::FutexWaitKind, restart: bool) -> i64 {
    if kind == .RequeuedPriorityLock { return knix_abi::ERR_AGAIN; }
    if kind == .PriorityLock || kind == .PriorityCondition { return knix_abi::RESTART_UNCONDITIONALLY; }
    return if restart && kind != .TimedLegacy { knix_abi::RESTART_SYSCALL } else { knix_abi::ERR_INTR };
}

fn write_word(pid: i32, address: u64, word: u32) -> bool {
    var data: u8[4] = [0; 4];
    for i in 4 { data[i] = ((word >> (i * 8)) & 255) as u8; }
    return knix_memory::write(pid, address, data[..]) == 4;
}

fn peek_word(pid: i32, address: u64) -> u32, i64 {
    // The controller can read the naturally aligned host word in a write-only mapping.
    let word, status = knix_ptrace::peek_word(pid, address & ~7);
    return ((word >> ((address & 4) * 8)) & 0xffffffff) as u32, status;
}

fn dispatch(group: knix_execution::ThreadGroup&, slot: i64, storage: knix_execution::FutexVectorStorage&,
            memory: const knix_execution::GuestMemory&,
            frame: const u64[:], deadline: i64) -> i64, bool {
    let pid = group.entries[slot].kernel_id;
    let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
    let now = fn() -> i64 { return knix_platform::knix_monotonic_ms(); };
    let locate = fn(address: u64, private: bool) -> knix_execution::FutexLocation {
        return knix_execution::FutexLocation { key: knix_execution::FutexKey { address, private } };
    };
    let wake = fn(threads: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, bitset: u32, limit: i64) -> i64 {
        if limit > 0 && knix_execution::has_priority_waiter(threads, key) { return knix_abi::ERR_INVAL; }
        return knix_execution::wake_futex(threads, key, bitset, limit);
    };
    let requeue = fn(threads: knix_execution::ThreadGroup&, source: knix_execution::FutexKey,
                     destination: knix_execution::FutexLocation, limit: i64) -> i64 {
        if limit > 0 && knix_execution::has_priority_waiter(threads, source) { return knix_abi::ERR_INVAL; }
        return knix_execution::requeue_futex(threads, source, destination, limit);
    };
    if frame[0] != knix_abi::SYS_FUTEX {
        let read_word = fn[pid: i32](address: u64) -> u32, i64 { return peek_word(pid, address); };
        return dispatch_futex2(group, slot, storage, slot, knix_execution::THREAD_LIMIT, memory, frame, read, locate,
                               read_word, fn(wall: bool) -> i64 { return if wall { time_ns() } else { clock_ns() }; },
                               wake, requeue);
    }
    if priority_command(frame[2]) {
        var tasks: knix_execution::PriorityThread[knix_execution::THREAD_LIMIT] =
            [knix_execution::PriorityThread {}; knix_execution::THREAD_LIMIT];
        knix_execution::snapshot_priority(group, tasks[..], clock_ns());
        let word = fn[pid: i32](address: u64) -> u32, i64 { return peek_word(pid, address); };
        let replace = fn[pid: i32](address: u64, expected: u32, desired: u32) -> bool {
            // No guest thread runs while the controller writes the futex word.
            return write_word(pid, address, desired);
        };
        let first = fn(threads: const knix_execution::ThreadGroup&, key: knix_execution::FutexKey) -> knix_execution::FutexMatch {
            return knix_execution::first_futex_waiter(threads, key, 0xffffffff, knix_execution::FutexMatch {}, true);
        };
        let handoff = fn(threads: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, successor: i32) {
            knix_execution::handoff_priority_wait(threads, key, successor);
        };
        let move = fn(threads: knix_execution::ThreadGroup&, selected: i64, owner: i32) {
            knix_execution::requeue_priority_wait(threads, selected, owner, threads.next_wait);
            if owner != 0 { threads.next_wait += 1; }
        };
        return dispatch_priority(group, slot, memory, frame, tasks[..], read, locate, word, replace,
                                 fn(wall: bool) -> i64 { return if wall { time_ns() } else { clock_ns() }; },
                                 first, handoff, move);
    }
    let update = fn[pid: i32](address: u64, operation: knix_execution::FutexWordUpdate) -> u32, i64 {
        // The native controller stops guest threads while accessing their private mappings.
        let previous, status = peek_word(pid, address);
        if status != 0 { return 0, knix_abi::ERR_FAULT; }
        let next = knix_execution::updated_futex_word(operation, previous);
        return previous, if write_word(pid, address, next) { 0 } else { knix_abi::ERR_FAULT };
    };
    return dispatch_with_keys(group, slot, memory, frame, deadline, read, now, locate, wake, requeue, update);
}

fn dispatch_priority<Read, Locate, Word, Replace, Clock, First, Handoff, Move>(
                     group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
                     frame: const u64[:], tasks: knix_execution::PriorityThread[:], read: Read, locate: Locate,
                     word: Word, replace: Replace, clock: Clock, first: First, handoff: Handoff, move: Move) -> i64, bool {
    let flags = frame[2] & 0xffffffff;
    let operation = flags & ~(PRIVATE | REALTIME);
    if (flags & REALTIME) != 0 && operation != LOCK_PI2 && operation != WAIT_REQUEUE_PI { return knix_abi::ERR_NOSYS, false; }
    let wall = operation == LOCK_PI || (flags & REALTIME) != 0;
    if operation == WAIT_REQUEUE_PI {
        return wait_priority_condition(group, slot, memory, frame, wall, read, locate, word, clock);
    }
    if operation == CMP_REQUEUE_PI {
        return requeue_priority_condition(group, memory, frame, tasks, locate, word, replace, first, move), false;
    }
    var expires: i64 = -1;
    if operation == LOCK_PI || operation == LOCK_PI2 {
        let time, status = absolute_timeout(memory, frame[4], if wall { 0 } else { 1 }, read);
        if status < 0 { return status, false; }
        expires = time;
    }
    let address = frame[1];
    let private = (flags & PRIVATE) != 0;
    let location, status = resolve_futex_key(memory, address, private, locate);
    if status < 0 { return status, false; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT, false;
    }
    let actual, read_status = word(address);
    if read_status != 0 { return knix_abi::ERR_FAULT, false; }
    let tid = group.entries[slot].id;
    let owner = (actual & PI_TID) as i32;
    let head = first(group, location.key);
    if operation == UNLOCK_PI {
        if owner != tid { return knix_abi::ERR_PERM, false; }
        if head.thread >= 0 && !knix_execution::is_priority_lock(head.kind) { return knix_abi::ERR_INVAL, false; }
        knix_execution::inherit_priorities(tasks);
        let waiter = knix_execution::priority_waiter(tasks, location.key);
        if waiter < 0 {
            return if replace(address, actual, 0) { 0 } else { knix_abi::ERR_AGAIN }, false;
        }
        if tasks[waiter].owner != tid { return knix_abi::ERR_INVAL, false; }
        let successor = tasks[waiter].id;
        if !replace(address, actual, PI_WAITERS | (successor as u32)) { return knix_abi::ERR_AGAIN, false; }
        handoff(group, location.key, successor);
        return 0, false;
    }
    if owner == tid { return knix_abi::ERR_DEADLK, false; }
    if head.thread >= 0 && !knix_execution::is_priority_lock(head.kind) { return knix_abi::ERR_INVAL, false; }
    let waiter = knix_execution::priority_waiter(tasks, location.key);
    if waiter >= 0 && (tasks[waiter].owner != owner || (actual & PI_WAITERS) == 0) { return knix_abi::ERR_INVAL, false; }
    if owner == 0 {
        let next = (actual & PI_OWNER_DIED) | (tid as u32);
        return if replace(address, actual, next) { 0 } else { knix_abi::ERR_AGAIN }, false;
    }
    if (actual & PI_WAITERS) == 0 && !replace(address, actual, actual | PI_WAITERS) { return knix_abi::ERR_AGAIN, false; }
    let owner_slot = knix_execution::priority_thread(tasks, owner);
    if owner_slot < 0 { return knix_abi::ERR_SRCH, false; }
    if operation == TRYLOCK_PI { return knix_abi::ERR_AGAIN, false; }
    if knix_execution::priority_cycle(tasks, tid, owner_slot) { return knix_abi::ERR_DEADLK, false; }
    if expires >= 0 && expires <= clock(wall) { return knix_abi::ERR_TIMEDOUT, false; }
    let due = if expires < 0 { -1 } else { knix_linux_clock::ceil_milliseconds(expires) };
    knix_execution::park_futex(group, slot, location.key, 0xffffffff, due, location.lease, .PriorityLock, wall);
    group.entries[slot].wait.pi_owner = owner;
    group.entries[slot].wait.pi_address = address;
    return 0, true;
}

fn priority_target<Locate>(memory: const knix_execution::GuestMemory&, address: u64, private: bool,
                          locate: Locate) -> knix_execution::FutexLocation, i64 {
    let location, status = resolve_futex_key(memory, address, private, locate);
    if status < 0 { return location, status; }
    if !private && knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 4 {
        return location, knix_abi::ERR_FAULT;
    }
    return location, 0;
}

fn wait_priority_condition<Read, Locate, Word, Clock>(group: knix_execution::ThreadGroup&, slot: i64,
                           memory: const knix_execution::GuestMemory&, frame: const u64[:], wall: bool,
                           read: Read, locate: Locate, word: Word, clock: Clock) -> i64, bool {
    let expires, timeout_status = absolute_timeout(memory, frame[4], if wall { 0 } else { 1 }, read);
    if timeout_status < 0 { return timeout_status, false; }
    if frame[1] == frame[5] { return knix_abi::ERR_INVAL, false; }
    let private = (frame[2] & PRIVATE) != 0;
    let target, target_status = priority_target(memory, frame[5], private, locate);
    if target_status < 0 { return target_status, false; }
    let source, source_status = resolve_futex_key(memory, frame[1], private, locate);
    if source_status < 0 { return source_status, false; }
    if source.key == target.key { return knix_abi::ERR_INVAL, false; }
    let compared = compare_futex_word(memory, frame[1], (frame[3] & 0xffffffff) as u32, word);
    if compared < 0 { return compared, false; }
    if expires >= 0 && expires <= clock(wall) { return knix_abi::ERR_TIMEDOUT, false; }
    let due = if expires < 0 { -1 } else { knix_linux_clock::ceil_milliseconds(expires) };
    knix_execution::park_futex(group, slot, source.key, 0xffffffff, due, source.lease, .PriorityCondition, wall);
    group.entries[slot].wait.pi_address = frame[5];
    group.entries[slot].wait.pi_target = target;
    return 0, true;
}

fn condition_matches(waiter: knix_execution::FutexMatch, target: knix_execution::FutexKey) -> bool {
    return waiter.kind == .PriorityCondition && waiter.target == target;
}

fn requeue_priority_condition<Locate, Word, Replace, First, Move>(group: knix_execution::ThreadGroup&,
                              memory: const knix_execution::GuestMemory&, frame: const u64[:],
                              tasks: knix_execution::PriorityThread[:], locate: Locate, word: Word,
                              replace: Replace, first: First, move: Move) -> i64 {
    let more = frame[4] & 0xffffffff;
    let address = frame[5];
    if (frame[3] & 0xffffffff) != 1 || more > 2147483647 || frame[1] == address { return knix_abi::ERR_INVAL; }
    let private = (frame[2] & PRIVATE) != 0;
    let source, source_status = resolve_futex_key(memory, frame[1], private, locate);
    if source_status < 0 { return source_status; }
    let target, target_status = priority_target(memory, address, private, locate);
    if target_status < 0 { return target_status; }
    if source.key == target.key { return knix_abi::ERR_INVAL; }
    let compared = compare_futex_word(memory, frame[1], (frame[6] & 0xffffffff) as u32, word);
    if compared < 0 { return compared; }
    var waiter = first(group, source.key);
    if waiter.thread < 0 { return 0; }
    if !condition_matches(waiter, target.key) { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT;
    }
    let actual, read_status = word(address);
    if read_status != 0 { return knix_abi::ERR_FAULT; }
    var owner = (actual & PI_TID) as i32;
    if owner == tasks[waiter.thread].id { return knix_abi::ERR_DEADLK; }
    let target_head = first(group, target.key);
    if target_head.thread >= 0 &&
       (!knix_execution::is_priority_lock(target_head.kind) || tasks[target_head.thread].owner != owner ||
        (actual & PI_WAITERS) == 0) { return knix_abi::ERR_INVAL; }

    var count: i64 = 0;
    if owner == 0 {
        owner = tasks[waiter.thread].id;
        let waiting: u32 = if more == 0 { 0 } else { PI_WAITERS };
        let desired = (actual & PI_OWNER_DIED) | waiting | (owner as u32);
        if !replace(address, actual, desired) { return knix_abi::ERR_AGAIN; }
        move(group, waiter.thread, 0);
        count = 1;
        waiter = first(group, source.key);
    } else if (actual & PI_WAITERS) == 0 && !replace(address, actual, actual | PI_WAITERS) {
        return knix_abi::ERR_AGAIN;
    }
    let owner_index = knix_execution::priority_thread(tasks, owner);
    if owner_index < 0 { return knix_abi::ERR_SRCH; }
    while count <= (more as i64) && waiter.thread >= 0 {
        if !condition_matches(waiter, target.key) { return knix_abi::ERR_INVAL; }
        if knix_execution::priority_cycle(tasks, tasks[waiter.thread].id, owner_index) { return knix_abi::ERR_DEADLK; }
        move(group, waiter.thread, owner);
        tasks[waiter.thread].owner = owner;
        count += 1;
        waiter = first(group, source.key);
    }
    return count;
}

fn release_priority_owner<Address, Word, Replace, Finish>(group: knix_execution::ThreadGroup&,
                          owner: i32, tasks: knix_execution::PriorityThread[:],
                          address_of: Address, word: Word, replace: Replace, finish: Finish) {
    for i in tasks.len {
        if tasks[i].owner != owner { continue; }
        knix_execution::inherit_priorities(tasks);
        let key = tasks[i].wait_key;
        let index = knix_execution::priority_waiter(tasks, key);
        let next = tasks[index];
        var status = knix_abi::ERR_FAULT;
        let address = address_of(next);
        if address != 0 {
            let actual, read_status = word(address);
            if read_status == 0 {
                let tid = (actual & PI_TID) as i32;
                status = knix_abi::ERR_INVAL;
                if tid == owner || (tid == 0 && (actual & PI_OWNER_DIED) != 0) {
                    let desired = PI_OWNER_DIED | PI_WAITERS | (next.id as u32);
                    status = if replace(address, actual, desired) { 0 } else { knix_abi::ERR_AGAIN };
                }
            }
        }
        finish(group, key, next.id, status);
        for j in tasks.len {
            let task: knix_execution::PriorityThread& = tasks[j];
            if task.wait_order == 0 || task.wait_key != key { continue; }
            if task.id == next.id || status < 0 {
                task.owner = 0;
                task.wait_order = 0;
            } else { task.owner = next.id; }
        }
    }
}

fn cleanup_priority(group: knix_execution::ThreadGroup&, owner: i32, memory: const knix_execution::GuestMemory&, pid: i32) {
    if !knix_execution::has_priority_dependants(group, owner) { return; }
    var tasks: knix_execution::PriorityThread[knix_execution::THREAD_LIMIT] =
        [knix_execution::PriorityThread {}; knix_execution::THREAD_LIMIT];
    knix_execution::snapshot_priority(group, tasks[..], clock_ns());
    let address_of = fn[memory: const knix_execution::GuestMemory&](task: knix_execution::PriorityThread) -> u64 {
        return if knix_execution::accessible(memory, knix_execution::GuestAddress { task.address }, knix_execution::CAN_WRITE) >= 4 {
            task.address
        } else { 0 };
    };
    let word = fn[pid: i32](address: u64) -> u32, i64 { return peek_word(pid, address); };
    let replace = fn[pid: i32](address: u64, expected: u32, desired: u32) -> bool { return write_word(pid, address, desired); };
    let finish = fn(threads: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, successor: i32, status: i64) {
        knix_execution::handoff_priority_wait(threads, key, successor, status);
    };
    release_priority_owner(group, owner, tasks[..], address_of, word, replace, finish);
}

fn dispatch_futex2<Read, Locate, ReadWord, Clock, Wake, Requeue>(group: knix_execution::ThreadGroup&, slot: i64,
                   storage: knix_execution::FutexVectorStorage&, storage_slot: i64, storage_slots: i64,
                   memory: const knix_execution::GuestMemory&, frame: const u64[:], read: Read, locate: Locate,
                   read_word: ReadWord, now: Clock, wake: Wake, requeue: Requeue) -> i64, bool {
    let call = frame[0];
    if call == knix_abi::SYS_FUTEX_WAITV {
        return wait_vector(group, slot, storage, storage_slot, storage_slots, memory, frame, read, locate, read_word, now);
    }
    if call == knix_abi::SYS_FUTEX_REQUEUE {
        return requeue_words(group, memory, frame, read, locate, read_word, wake, requeue), false;
    }
    let address = frame[1];
    let flags = frame[4] & 0xffffffff;
    if !valid_futex2_flags(flags) { return knix_abi::ERR_INVAL, false; }
    let private = (flags & PRIVATE) != 0;
    if call == knix_abi::SYS_FUTEX_WAKE {
        let mask = frame[2];
        if mask == 0 || mask > 0xffffffff { return knix_abi::ERR_INVAL, false; }
        let location, status = resolve_futex_key(memory, address, private, locate);
        if status < 0 { return status, false; }
        let limit = (frame[3] & 0xffffffff) as u32;
        return wake(group, location.key, mask as u32, if limit == 0 { 0 } else { nonzero_wake_limit(limit) }), false;
    }

    let value = frame[2];
    let mask = frame[3];
    if value > 0xffffffff || mask > 0xffffffff { return knix_abi::ERR_INVAL, false; }
    let clock = frame[6] & 0xffffffff;
    let deadline, timeout_status = absolute_timeout(memory, frame[5], clock, read);
    if timeout_status < 0 { return timeout_status, false; }
    if mask == 0 { return knix_abi::ERR_INVAL, false; }
    let location, located = resolve_futex_key(memory, address, private, locate);
    if located < 0 { return located, false; }
    let compared = compare_futex_word(memory, address, value as u32, read_word);
    if compared < 0 { return compared, false; }
    let wall = clock == knix_linux_clock::REALTIME;
    if deadline >= 0 && deadline <= now(wall) { return knix_abi::ERR_TIMEDOUT, false; }
    let expires = if deadline >= 0 { knix_linux_clock::ceil_milliseconds(deadline) } else { -1 };
    knix_execution::park_futex(group, slot, location.key, mask as u32, expires, location.lease, .Wait, wall);
    return 0, true;
}

fn requeue_words<Read, Locate, ReadWord, Wake, Requeue>(group: knix_execution::ThreadGroup&,
                 memory: const knix_execution::GuestMemory&, frame: const u64[:], read: Read, locate: Locate,
                 read_word: ReadWord, wake: Wake, requeue: Requeue) -> i64 {
    let first = frame[1];
    if first == 0 || (frame[2] & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
    let source, source_status = read_wait_entry(memory, first, read);
    if source_status < 0 { return source_status; }
    let target, target_status = read_wait_entry(memory, first + (WAIT_ENTRY_BYTES as u64), read);
    if target_status < 0 { return target_status; }
    if source.private != target.private { return knix_abi::ERR_INVAL; }
    let wake_limit = frame[3] & 0xffffffff;
    let move_limit = frame[4] & 0xffffffff;
    if wake_limit > 2147483647 || move_limit > 2147483647 { return knix_abi::ERR_INVAL; }
    let from, from_status = resolve_futex_key(memory, source.address, source.private, locate);
    if from_status < 0 { return from_status; }
    let to, to_status = resolve_futex_key(memory, target.address, target.private, locate);
    if to_status < 0 { return to_status; }
    let compared = compare_futex_word(memory, source.address, source.value, read_word);
    if compared < 0 { return compared; }
    let woken = wake(group, from.key, 0xffffffff, wake_limit as i64);
    return woken + requeue(group, from.key, to, move_limit as i64);
}

fn valid_futex2_flags(flags: u64) -> bool { return (flags & ~PRIVATE) == FUTEX2_SIZE32; }

fn read_wait_entry<Read>(memory: const knix_execution::GuestMemory&, address: u64, read: Read) -> WaitEntry, i64 {
    var bytes: u8[WAIT_ENTRY_BYTES] = [0; WAIT_ENTRY_BYTES];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < (WAIT_ENTRY_BYTES as u64) ||
       read(address, bytes[..]) != WAIT_ENTRY_BYTES { return WaitEntry {}, knix_abi::ERR_FAULT; }
    let flags = knix_elf::le32(bytes[..], 16) as u64;
    let value = knix_elf::le64(bytes[..], 0);
    if !valid_futex2_flags(flags) || knix_elf::le32(bytes[..], 20) != 0 || value > 0xffffffff {
        return WaitEntry {}, knix_abi::ERR_INVAL;
    }
    return WaitEntry { knix_elf::le64(bytes[..], 8), value as u32, (flags & PRIVATE) != 0 }, 0;
}

fn resolve_futex_key<Locate>(memory: const knix_execution::GuestMemory&, address: u64, private: bool,
                            locate: Locate) -> knix_execution::FutexLocation, i64 {
    let status = check_key(memory, address, false);
    if status < 0 { return knix_execution::FutexLocation {}, status; }
    let location = locate(address, private);
    if !private && !shared_key_accessible(memory, address, location) {
        return knix_execution::FutexLocation {}, knix_abi::ERR_FAULT;
    }
    return location, 0;
}

fn compare_futex_word<ReadWord>(memory: const knix_execution::GuestMemory&, address: u64, value: u32, read_word: ReadWord) -> i64 {
    let guest = knix_execution::GuestAddress { address };
    if knix_execution::accessible(memory, guest, knix_execution::CAN_READ) < 4 &&
       knix_execution::accessible(memory, guest, knix_execution::CAN_WRITE) < 4 { return knix_abi::ERR_FAULT; }
    let actual, status = read_word(address);
    if status != 0 { return knix_abi::ERR_FAULT; }
    return if actual == value { 0 } else { knix_abi::ERR_AGAIN };
}

fn absolute_timeout<Read>(memory: const knix_execution::GuestMemory&, address: u64, clock: u64, read: Read) -> i64, i64 {
    if address == 0 { return -1, 0; }
    if clock != knix_linux_clock::REALTIME && clock != knix_linux_clock::MONOTONIC { return -1, knix_abi::ERR_INVAL; }
    var record: u8[knix_linux_clock::TIME_BYTES] = [0; knix_linux_clock::TIME_BYTES];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < 16 ||
       read(address, record[..]) != 16 { return -1, knix_abi::ERR_FAULT; }
    let deadline = knix_linux_clock::decode_duration(record[..]);
    return deadline, if deadline < 0 { knix_abi::ERR_INVAL } else { 0 };
}

fn wait_vector<Read, Locate, ReadWord, Clock>(group: knix_execution::ThreadGroup&, slot: i64,
                                   storage: knix_execution::FutexVectorStorage&, storage_slot: i64, storage_slots: i64,
                                   memory: const knix_execution::GuestMemory&, frame: const u64[:],
                                   read: Read, locate: Locate, read_word: ReadWord, now: Clock) -> i64, bool {
    let first = frame[1];
    let count = (frame[2] & 0xffffffff) as i64;
    let clock = frame[5] & 0xffffffff;
    if first == 0 || count == 0 || count > knix_execution::FUTEX_VECTOR_LIMIT || (frame[3] & 0xffffffff) != 0 {
        return knix_abi::ERR_INVAL, false;
    }
    let deadline_ns, timeout_status = absolute_timeout(memory, frame[4], clock, read);
    if timeout_status < 0 { return timeout_status, false; }
    if !knix_execution::within(knix_execution::GuestAddress { first }, (count * WAIT_ENTRY_BYTES) as u64,
                              0, knix_execution::USER_END) { return knix_abi::ERR_FAULT, false; }
    var entries: WaitEntry[..knix_execution::FUTEX_VECTOR_LIMIT] = [];
    for index in count {
        let entry, status = read_wait_entry(memory, first + ((index * WAIT_ENTRY_BYTES) as u64), read);
        if status < 0 { return status, false; }
        entries.push(entry);
    }
    var keys: knix_execution::FutexLocation[..knix_execution::FUTEX_VECTOR_LIMIT] = [];
    for entry in entries {
        let location, status = resolve_futex_key(memory, entry.address, entry.private, locate);
        if status < 0 { return status, false; }
        keys.push(location);
    }
    for entry in entries {
        let status = compare_futex_word(memory, entry.address, entry.value, read_word);
        if status < 0 { return status, false; }
    }
    let wall = clock == knix_linux_clock::REALTIME;
    if deadline_ns >= 0 && deadline_ns <= now(wall) { return knix_abi::ERR_TIMEDOUT, false; }
    let expires = if deadline_ns >= 0 { knix_linux_clock::ceil_milliseconds(deadline_ns) } else { -1 };
    let reserved = knix_execution::futex_vector_slot(storage, storage_slot, storage_slots);
    knix_execution::park_futex_vector(group, slot, reserved, keys[..], expires, wall);
    return 0, true;
}

fn dispatch_with_keys<Read, Clock, Locate, Wake, Requeue, Update>(group: knix_execution::ThreadGroup&, slot: i64,
                       memory: const knix_execution::GuestMemory&, frame: const u64[:], deadline: i64,
                       read: Read, now: Clock, locate: Locate, wake: Wake, requeue: Requeue, update: Update) -> i64, bool {
    let flags = frame[2] & 0xffffffff;
    let command = flags & ~(PRIVATE | REALTIME);
    let moving = command == REQUEUE || command == CMP_REQUEUE;
    let waiting = command == WAIT || command == WAIT_BITSET;
    let waking = command == WAKE || command == WAKE_BITSET;
    let updating = command == WAKE_OP;
    if !moving && !waiting && !waking && !updating {
        return knix_abi::ERR_NOSYS, false;
    }
    let wall = (flags & REALTIME) != 0;
    if wall && command != WAIT_BITSET { return knix_abi::ERR_NOSYS, false; }

    let value = (frame[3] & 0xffffffff) as u32;
    let move_limit = frame[4] & 0xffffffff;
    if moving && (value > 2147483647 || move_limit > 2147483647) { return knix_abi::ERR_INVAL, false; }
    let address = frame[1];
    let private = (flags & PRIVATE) != 0;
    let address_error = check_key(memory, address, !updating && (!private || waiting));
    if address_error < 0 { return address_error, false; }
    let location = locate(address, private);

    if updating {
        if !private && !shared_key_accessible(memory, address, location) { return knix_abi::ERR_FAULT, false; }
        let target = frame[5];
        let target_error = check_key(memory, target, false);
        if target_error < 0 { return target_error, false; }
        let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { target }, knix_execution::CAN_WRITE) >= 4;
        if !private && !writable { return knix_abi::ERR_FAULT, false; }
        let encoded = (frame[6] & 0xffffffff) as u32;
        let operation, status = decode_word_update(encoded);
        if status < 0 { return status, false; }
        if !writable { return knix_abi::ERR_FAULT, false; }
        let destination = locate(target, private);
        let previous, updated = update(target, operation);
        if updated < 0 { return updated, false; }
        let comparison = wake_comparison(encoded, previous);
        if comparison < 0 { return comparison, false; }
        let first = wake(group, location.key, 0xffffffff, nonzero_wake_limit(value));
        if first < 0 { return first, false; }
        let second = if comparison == 0 { 0 } else { wake(group, destination.key, 0xffffffff, nonzero_wake_limit(move_limit as u32)) };
        if second < 0 { return second, false; }
        return first + second, false;
    }

    if moving {
        if !private && !shared_key_accessible(memory, address, location) { return knix_abi::ERR_FAULT, false; }
        let target = frame[5];
        let target_error = check_key(memory, target, !private);
        if target_error < 0 { return target_error, false; }
        let destination = locate(target, private);
        if !private && !shared_key_accessible(memory, target, destination) { return knix_abi::ERR_FAULT, false; }
        if command == CMP_REQUEUE {
            let expected = (frame[6] & 0xffffffff) as u32;
            let compared = compare_word(memory, address, expected, read);
            if compared < 0 { return compared, false; }
        }
        let woken = wake(group, location.key, 0xffffffff, value);
        if woken < 0 { return woken, false; }
        let moved = requeue(group, location.key, destination, move_limit as i64);
        return if moved < 0 { moved } else { woken + moved }, false;
    }

    var bitset: u32 = 0xffffffff;
    if command == WAIT_BITSET || command == WAKE_BITSET {
        bitset = (frame[6] & 0xffffffff) as u32;
        if bitset == 0 { return knix_abi::ERR_INVAL, false; }
    }
    if waking {
        return wake(group, location.key, bitset, nonzero_wake_limit(value)), false;
    }

    let expires, status = expiration(memory, frame[4], command == WAIT_BITSET, wall, deadline, read, now);
    if status < 0 { return status, false; }

    let compared = compare_word(memory, address, value, read);
    if compared < 0 { return compared, false; }
    if expires >= 0 && expires <= now() {
        return knix_abi::ERR_TIMEDOUT, false;
    }

    // Only the controller resumes workers. The compare and park are therefore
    // ordered with every write or wake performed by another guest thread.
    let kind = if frame[4] == 0 { knix_execution::FutexWaitKind.Legacy } else { knix_execution::FutexWaitKind.TimedLegacy };
    knix_execution::park_futex(group, slot, location.key, bitset, expires, location.lease, kind);
    return 0, true;
}

fn check_key(memory: const knix_execution::GuestMemory&, address: u64, mapped: bool) -> i64 {
    if (address & 3) != 0 { return knix_abi::ERR_INVAL; }
    let guest = knix_execution::GuestAddress { address };
    if !knix_execution::within(guest, 4, 0, knix_execution::USER_END) ||
       (mapped && knix_execution::accessible(memory, guest, knix_execution::CAN_READ) < 4) { return knix_abi::ERR_FAULT; }
    return 0;
}

fn shared_key_accessible(memory: const knix_execution::GuestMemory&, address: u64, location: knix_execution::FutexLocation) -> bool {
    // Shared backing keys can be resolved through read-only mappings.
    let guest = knix_execution::GuestAddress { address };
    return knix_execution::accessible(memory, guest, knix_execution::CAN_WRITE) >= 4 ||
           (location.key.backing != 0 && knix_execution::accessible(memory, guest, knix_execution::CAN_READ) >= 4);
}

fn signed_operand(encoded: u32) -> i32 {
    let field = (encoded & 0xfff) as i32;
    return if field >= 2048 { field - 4096 } else { field };
}

fn decode_word_update(encoded: u32) -> knix_execution::FutexWordUpdate, i64 {
    let operations: knix_execution::FutexOperation[5] = [.Set, .Add, .Or, .AndNot, .Xor];
    let index = (encoded >> 28) & 7;
    if index >= operations.len { return knix_execution::FutexWordUpdate {}, knix_abi::ERR_NOSYS; }
    let operand = signed_operand(encoded >> 12) as! u32;
    let value = if (encoded & 0x80000000) != 0 { (1 as u32) << (operand & 31) } else { operand };
    return knix_execution::FutexWordUpdate { operations[index], value }, 0;
}

fn wake_comparison(encoded: u32, previous: u32) -> i64 {
    let actual = previous as! i32;
    let expected = signed_operand(encoded);
    let compare = (encoded >> 24) & 15;
    if compare == 0 { return if actual == expected { 1 } else { 0 }; }
    if compare == 1 { return if actual != expected { 1 } else { 0 }; }
    if compare == 2 { return if actual < expected { 1 } else { 0 }; }
    if compare == 3 { return if actual <= expected { 1 } else { 0 }; }
    if compare == 4 { return if actual > expected { 1 } else { 0 }; }
    if compare == 5 { return if actual >= expected { 1 } else { 0 }; }
    return knix_abi::ERR_NOSYS;
}

fn nonzero_wake_limit(requested: u32) -> i64 {
    let count = requested as! i32;
    // Linux applies this limit after waking each match.
    return if count > 0 { count } else { 1 };
}

fn compare_word<Read>(memory: const knix_execution::GuestMemory&, address: u64, expected: u32, read: Read) -> i64 {
    var word: u8[4] = [0; 4];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < 4 ||
       read(address, word[..]) != 4 { return knix_abi::ERR_FAULT; }
    return if knix_elf::le32(word[..], 0) == expected { 0 } else { knix_abi::ERR_AGAIN };
}

fn expiration<Read, Clock>(memory: const knix_execution::GuestMemory&, address: u64,
                           absolute: bool, wall: bool, deadline: i64, read: Read, now: Clock) -> i64, i64 {
    if address == 0 { return -1, 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                  knix_execution::CAN_READ) < 16 { return -1, knix_abi::ERR_FAULT; }
    var data: u8[16] = [0; 16];
    if read(address, data[..]) != 16 { return -1, knix_abi::ERR_FAULT; }
    let sec = knix_elf::le64(data[..], 0);
    let ns = knix_elf::le64(data[..], 8);
    if sec > 0x7fffffffffffffff || ns >= 1000000000 { return -1, knix_abi::ERR_INVAL; }
    if sec > 9223372036854774 { return -1, 0; }
    let time = (sec as i64) * 1000 + (((ns + 999999) / 1000000) as i64);

    let current = now();
    var interval = time;
    if absolute {
        var origin = current;
        if wall { origin = time_ns() / 1000000; }
        if time <= origin { return current, 0; }
        interval = time - origin;
    }
    if interval == 0 { return current, 0; }
    if interval >= deadline - current { return -1, 0; }
    // Round up by an extra tick for the fractional part of the current clock.
    return current + interval + 1, 0;
}

fn clock_gettime(pid: i32, memory: const knix_execution::GuestMemory&, clock: u64, address: u64) -> i64 {
    let size = knix_clock_calls::TIMESPEC_SIZE;
    var data: u8[knix_clock_calls::TIMESPEC_SIZE] = [0; knix_clock_calls::TIMESPEC_SIZE];
    let status = knix_clock_calls::sample(clock, fn() -> i64 { return clock_ns(); }, data);
    if status != 0 { return status; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                  knix_execution::CAN_WRITE) < (size as u64) { return knix_abi::ERR_FAULT; }
    if knix_memory::write(pid, address, data[..]) != size { return knix_abi::ERR_FAULT; }
    return 0;
}

fn clock_getres(pid: i32, memory: const knix_execution::GuestMemory&, clock: u64, address: u64) -> i64 {
    let size = knix_clock_calls::TIMESPEC_SIZE;
    var data: u8[knix_clock_calls::TIMESPEC_SIZE] = [0; knix_clock_calls::TIMESPEC_SIZE];
    let status = knix_clock_calls::resolution(clock, data);
    if status != 0 { return status; }
    if address == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                  knix_execution::CAN_WRITE) < (size as u64) { return knix_abi::ERR_FAULT; }
    if knix_memory::write(pid, address, data[..]) != size { return knix_abi::ERR_FAULT; }
    return 0;
}
