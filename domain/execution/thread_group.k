import domain.execution.clock_wait;
import domain.execution.cpu_time;
import domain.execution.fair_scheduling;
import domain.execution.deadline_scheduling;
import domain.execution.scheduling;
import domain.execution.signal_mask;

namespace knix_execution;

let THREAD_LIMIT: i64 = 64;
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

let FUTEX_VECTOR_LIMIT: i64 = 128;

struct FutexRegistration {
    location: FutexLocation = FutexLocation {},
    woken: bool = false,
}

// The execution session owns a fixed region per thread slot. Parked groups only copy the slice.
struct FutexVectorStorage {
    entries: FutexRegistration[>..] = [],
}

fn futex_vector_slot(storage: FutexVectorStorage&, slot: i64, slots: i64) -> FutexRegistration[:] {
    if storage.entries.len == 0 {
        for _ in slots * FUTEX_VECTOR_LIMIT { storage.entries.push(FutexRegistration {}); }
    }
    let first = slot * FUTEX_VECTOR_LIMIT;
    return storage.entries[first..first + FUTEX_VECTOR_LIMIT];
}

enum FutexWaitKind { Legacy, Wait, WaitVector, TimedLegacy, PriorityLock, PriorityCondition, RequeuedPriorityLock }

struct FutexMatch {
    thread: i64 = -1,
    index: i64 = -1,
    order: u64 = 0,
    priority: i32 = 0,
    kind: FutexWaitKind = .Legacy,
    target: FutexKey = FutexKey {},
}

fn is_priority_lock(kind: FutexWaitKind) -> bool {
    return kind == .PriorityLock || kind == .RequeuedPriorityLock;
}

fn is_priority_wait(kind: FutexWaitKind) -> bool {
    return is_priority_lock(kind) || kind == .PriorityCondition;
}

fn earlier_futex_match(candidate: FutexMatch, selected: FutexMatch) -> bool {
    if candidate.thread < 0 { return false; }
    if selected.thread < 0 || candidate.priority > selected.priority { return true; }
    return candidate.priority == selected.priority && candidate.order < selected.order;
}

struct FutexWait {
    key: FutexKey = FutexKey {},
    bitset: u32 = 0,
    expires: i64 = -1,
    order: u64 = 0,
    lease: u64 = 0,
    vector: FutexRegistration[:] = default<FutexRegistration[:]>(),
    woken_index: i64 = -1,
    realtime: bool = false,
    kind: FutexWaitKind = .Legacy,
    queue_priority: i32 = 0,
    pi_owner: i32 = 0,
    pi_address: u64 = 0,
    pi_target: FutexLocation = FutexLocation {},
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
    reply_futex: FutexWaitKind = .Legacy,
    scheduling: SchedulingParameters = SchedulingParameters {},
    run_position: RunPosition = RunPosition {},
    fair_position: FairPosition = FairPosition {},
    deadline_position: DeadlinePosition = DeadlinePosition {},
    inherited_deadline: InheritedDeadline = InheritedDeadline {},
}

fn has_deadline_job(thread: const GuestThread&) -> bool {
    return thread.scheduling.policy == .Deadline || thread.inherited_deadline.donor != 0;
}

fn deadline_job(thread: GuestThread&) -> DeadlinePosition& {
    return if thread.inherited_deadline.donor != 0 { thread.inherited_deadline.position } else { thread.deadline_position };
}

fn running_deadline_parameters(thread: const GuestThread&) -> DeadlineParameters {
    if thread.inherited_deadline.donor != 0 {
        var parameters = thread.inherited_deadline.parameters;
        parameters.notify_overrun = false;
        return parameters;
    }
    return thread.scheduling.deadline;
}

struct ThreadGroup {
    entries: GuestThread[THREAD_LIMIT] = [GuestThread {}; THREAD_LIMIT],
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
    let entries = group.entries[..];
    let selected = choose_ready_thread(group, ready,
        fn[entries: const GuestThread[:]](slot: i64) -> i32 { return entries[slot].scheduling.priority; });
    if selected >= 0 { advance_thread_cursor(group, selected); }
    return selected;
}

fn choose_ready_thread<Ready, Priority>(group: const ThreadGroup&, ready: Ready, priority: Priority) -> i64 {
    var selected: i64 = -1;
    var highest: i32 = -1;
    var ticket: i64 = 0;
    for offset in THREAD_LIMIT {
        let slot = (group.cursor + offset) % THREAD_LIMIT;
        if group.entries[slot].id == 0 || group.entries[slot].wait.order != 0 || !ready(slot) { continue; }
        let rank = priority(slot);
        let order = group.entries[slot].run_position.ticket;
        if !runs_before(rank, order, highest, ticket) { continue; }
        selected = slot;
        highest = rank;
        ticket = order;
    }
    return selected;
}

fn collect_fair_threads<Priority>(group: ThreadGroup&, mask: u64, priority: Priority, floor_ns: i64, cohort: FairCohort&) {
    for slot in THREAD_LIMIT {
        let thread: GuestThread& = group.entries[slot];
        let ready = (mask & ((1 as u64) << slot)) != 0 && priority(slot) == 0;
        observe_fair(thread.fair_position, floor_ns, ready);
        if ready { include_fair(cohort, thread.fair_position, thread.scheduling, floor_ns); }
    }
}

fn reserved_deadline_bandwidth(group: const ThreadGroup&, except: i64) -> u64 {
    var total: u64 = 0;
    for slot in THREAD_LIMIT {
        let thread: const GuestThread& = group.entries[slot];
        if slot != except && thread.id != 0 && thread.scheduling.policy == .Deadline {
            total += deadline_bandwidth(thread.scheduling.deadline);
        }
    }
    return total;
}

struct DeadlineChoice {
    slot: i64 = -1,
    deadline_ns: i64 = DEADLINE_CLOCK_LIMIT,
    release_ns: i64 = DEADLINE_CLOCK_LIMIT,
    inactive_at_ns: i64 = DEADLINE_CLOCK_LIMIT,
    active_bandwidth: u64 = 0,
}

fn offer_deadline(choice: DeadlineChoice&, slot: i64, absolute: i64, current: i64) {
    if absolute < choice.deadline_ns || (absolute == choice.deadline_ns && slot == current) {
        choice.slot = slot;
        choice.deadline_ns = absolute;
    }
}

fn choose_deadline_thread(group: ThreadGroup&, mask: u64&, now: i64, current: i64, inherited: u64 = 0) -> DeadlineChoice {
    var choice = DeadlineChoice {};
    for offset in THREAD_LIMIT {
        let slot = (group.cursor + offset) % THREAD_LIMIT;
        let thread: GuestThread& = group.entries[slot];
        if thread.id == 0 || thread.scheduling.policy != .Deadline { continue; }
        let bit = (1 as u64) << slot;
        let ready = (mask & bit) != 0;
        mask &= ~bit;
        let position: DeadlinePosition& = thread.deadline_position;
        observe_deadline(position, thread.scheduling.deadline, now, ready);
        if ready || position.inactive_at_ns > now { choice.active_bandwidth += deadline_bandwidth(thread.scheduling.deadline); }
        if !ready && position.inactive_at_ns > now && position.inactive_at_ns < choice.inactive_at_ns {
            choice.inactive_at_ns = position.inactive_at_ns;
        }
        if !ready || (inherited & bit) != 0 { continue; }
        if position.remaining_ns <= 0 {
            if position.release_ns < choice.release_ns { choice.release_ns = position.release_ns; }
        } else { offer_deadline(choice, slot, position.deadline_ns, current); }
    }
    return choice;
}

fn protect_fair_thread(group: const ThreadGroup&, slot: i64) -> FairProtection {
    if slot < 0 { return FairProtection {}; }
    let thread: const GuestThread& = group.entries[slot];
    let running = thread.fair_position;
    if !running.runnable || running.remaining_ns == 0 { return FairProtection {}; }
    return FairProtection { thread.scheduling.policy, running.deadline_ns };
}

fn choose_fair_thread(group: const ThreadGroup&, eligible_until: i64, protected: FairProtection) -> i64, i64 {
    var selected: i64 = -1;
    var deadline = FAIR_TIME_LIMIT;
    for offset in THREAD_LIMIT {
        let slot = (group.cursor + offset) % THREAD_LIMIT;
        let thread: const GuestThread& = group.entries[slot];
        let position = thread.fair_position;
        let preempts_idle = protected.deadline_ns != 0 && protected.policy == .Idle && thread.scheduling.policy != .Idle;
        if !position.runnable || (position.service_ns > eligible_until && !preempts_idle) ||
           !can_preempt_fair(position, thread.scheduling, protected) { continue; }
        let next = fair_deadline(position, thread.scheduling);
        if next >= deadline { continue; }
        selected = slot;
        deadline = next;
    }
    return selected, deadline;
}

fn advance_thread_cursor(group: ThreadGroup&, slot: i64) {
    group.cursor = (slot + 1) % THREAD_LIMIT;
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

fn futex_queue_priority(scheduling: SchedulingParameters) -> i32 {
    return if scheduling.policy == .Deadline { (SCHEDULING_MAX_PRIORITY as i32) + 1 } else { scheduling.priority };
}

fn park_futex(group: ThreadGroup&, slot: i64, key: FutexKey, bitset: u32, expires: i64, lease: u64 = 0,
              kind: FutexWaitKind = .Legacy, realtime: bool = false) {
    group.entries[slot].wait = FutexWait { key: key, bitset: bitset, expires: expires, order: group.next_wait,
                                          lease: lease, realtime: realtime, kind: kind,
                                          queue_priority: futex_queue_priority(group.entries[slot].scheduling) };
    group.next_wait += 1;
}

fn park_futex_vector(group: ThreadGroup&, slot: i64, storage: FutexRegistration[:],
                     keys: const FutexLocation[:], expires: i64, realtime: bool) {
    for key, index in keys { storage[index] = FutexRegistration { key }; }
    group.entries[slot].wait = FutexWait { bitset: 0xffffffff, expires: expires, order: group.next_wait,
                                          vector: storage[..keys.len], realtime: realtime, kind: .WaitVector,
                                          queue_priority: futex_queue_priority(group.entries[slot].scheduling) };
    group.next_wait += keys.len as u64;
}

fn ready_futex(group: ThreadGroup&, slot: i64, status: i64) {
    let thread: GuestThread& = group.entries[slot];
    let woken = thread.wait.woken_index;
    thread.reply_futex = thread.wait.kind;
    thread.wait = FutexWait {};
    thread.reply_pending = true;
    thread.reply = if woken >= 0 { woken } else { status };
}

fn wake_futex_match(group: ThreadGroup&, selected: FutexMatch) {
    if selected.index < 0 { ready_futex(group, selected.thread, 0); }
    else {
        let wait: FutexWait& = group.entries[selected.thread].wait;
        wait.vector[selected.index].woken = true;
        if selected.index > wait.woken_index { wait.woken_index = selected.index; }
    }
}

fn move_futex(group: ThreadGroup&, selected: FutexMatch, destination: FutexLocation) {
    let wait: FutexWait& = group.entries[selected.thread].wait;
    if selected.index >= 0 { wait.vector[selected.index].location = destination; }
    else {
        wait.key = destination.key;
        wait.lease = destination.lease;
    }
}

fn expire_futex(group: ThreadGroup&, now: i64, status: i64, realtime_now: i64 = -1) {
    for slot in THREAD_LIMIT {
        let wait = group.entries[slot].wait;
        let time = if wait.realtime { realtime_now } else { now };
        if wait.woken_index >= 0 || (wait.order != 0 && wait.expires >= 0 && wait.expires <= time) {
            ready_futex(group, slot, status);
        }
    }
}

fn first_futex_waiter(group: const ThreadGroup&, key: FutexKey, bitset: u32, after: FutexMatch = FutexMatch {},
                      include_pi: bool = false) -> FutexMatch {
    var selected = FutexMatch {};
    for slot in THREAD_LIMIT {
        let wait = group.entries[slot].wait;
        if wait.order == 0 || (is_priority_wait(wait.kind) && !include_pi) || (wait.bitset & bitset) == 0 { continue; }
        var candidate = FutexMatch { thread: slot, order: wait.order, priority: wait.queue_priority,
                                     kind: wait.kind, target: wait.pi_target.key };
        if !earlier_futex_match(candidate, selected) { continue; }
        if wait.vector.len == 0 {
            if wait.key == key && (after.thread < 0 || earlier_futex_match(after, candidate)) {
                selected = candidate;
            }
        } else {
            for entry, index in wait.vector {
                candidate.index = index;
                candidate.order = wait.order + (index as u64);
                if !earlier_futex_match(candidate, selected) { break; }
                if !entry.woken && entry.location.key == key && (after.thread < 0 || earlier_futex_match(after, candidate)) {
                    selected = candidate;
                    break;
                }
            }
        }
    }
    return selected;
}

fn requeue_futex(group: ThreadGroup&, source: FutexKey, destination: FutexLocation, limit: i64) -> i64 {
    var moved: i64 = 0;
    var after = FutexMatch {};
    while moved < limit {
        let selected = first_futex_waiter(group, source, 0xffffffff, after);
        if selected.thread < 0 { break; }
        move_futex(group, selected, destination);
        after = selected;
        moved += 1;
    }
    return moved;
}

fn wake_futex(group: ThreadGroup&, key: FutexKey, bitset: u32, limit: i64) -> i64 {
    var count = 0;
    while count < limit {
        let selected = first_futex_waiter(group, key, bitset);
        if selected.thread < 0 { break; }
        wake_futex_match(group, selected);
        count += 1;
    }
    return count;
}
