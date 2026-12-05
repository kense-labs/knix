import domain.execution.thread_group;

namespace knix_execution;

struct PriorityThread {
    id: i32 = 0,
    owner: i32 = 0,
    base: i32 = 0,
    effective: i32 = 0,
    deadline_ns: i64 = 0,
    reservation: DeadlineParameters = DeadlineParameters {},
    deadline_source: i64 = -1,
    ready: bool = false,
    bandwidth_active: bool = false,
    wait_key: FutexKey = FutexKey {},
    wait_order: u64 = 0,
    address: u64 = 0,
    lease: u64 = 0,
}

fn snapshot_priority(group: const ThreadGroup&, entries: PriorityThread[:], now: i64) {
    for slot in THREAD_LIMIT {
        let entry: const GuestThread& = group.entries[slot];
        entries[slot] = PriorityThread { id: entry.id, base: entry.scheduling.priority };
        if entry.id == 0 { continue; }
        let task: PriorityThread& = entries[slot];
        if entry.scheduling.policy == .Deadline {
            task.reservation = entry.scheduling.deadline;
            task.deadline_ns = if entry.deadline_position.deadline_ns == 0 { now + task.reservation.deadline_ns }
                               else { entry.deadline_position.deadline_ns };
        }
        if is_priority_lock(entry.wait.kind) {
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
    for index in entries.len {
        let entry: PriorityThread& = entries[index];
        entry.effective = entry.base;
        entry.deadline_source = if entry.deadline_ns != 0 { index } else { -1 };
    }
    // Each base scheduling rank follows the dependency chain.
    for entry, source in entries {
        if (entry.base == 0 && entry.deadline_ns == 0) || entry.owner == 0 { continue; }
        var owner = priority_thread(entries, entry.owner);
        while owner >= 0 {
            let task: PriorityThread& = entries[owner];
            let previous = task.deadline_source;
            let deadline_boost = entry.deadline_ns != 0 && (previous < 0 || entry.deadline_ns < entries[previous].deadline_ns);
            let priority_boost = entry.base > task.effective;
            if !deadline_boost && !priority_boost { break; }
            if deadline_boost { task.deadline_source = source; }
            if priority_boost { task.effective = entry.base; }
            owner = priority_thread(entries, entries[owner].owner);
        }
    }
}

fn priority_precedes(entries: const PriorityThread[:], left: PriorityThread, right: PriorityThread) -> bool {
    let l = left.deadline_source;
    let r = right.deadline_source;
    if l >= 0 && r >= 0 {
        let first = entries[l].deadline_ns;
        let second = entries[r].deadline_ns;
        return first < second || (first == second && left.wait_order < right.wait_order);
    }
    if l >= 0 || r >= 0 { return l >= 0; }
    return left.effective > right.effective || (left.effective == right.effective && left.wait_order < right.wait_order);
}

fn priority_waiter(entries: const PriorityThread[:], key: FutexKey) -> i64 {
    var selected: i64 = -1;
    for entry, index in entries {
        if entry.wait_order == 0 || entry.wait_key != key { continue; }
        if selected < 0 || priority_precedes(entries, entry, entries[selected]) {
            selected = index;
        }
    }
    return selected;
}

fn schedule_deadline_threads(group: ThreadGroup&, mask: u64&, now: i64, current: i64,
                             ranks: PriorityThread[:], start: i64 = 0) -> DeadlineChoice {
    var boosted: u64 = 0;
    for slot in THREAD_LIMIT {
        let rank: PriorityThread& = ranks[start + slot];
        let bit = (1 as u64) << slot;
        rank.ready = (mask & bit) != 0;
        let inherited: InheritedDeadline& = group.entries[slot].inherited_deadline;
        let source = rank.deadline_source;
        if source < 0 || source == start + slot {
            if inherited.donor != 0 { inherited = InheritedDeadline {}; }
            continue;
        }
        boosted |= bit;
        let donor: const PriorityThread& = ranks[source];
        observe_inherited_deadline(inherited, donor.id, donor.deadline_ns, donor.reservation, now, rank.ready);
    }
    var choice = choose_deadline_thread(group, mask, now, current, boosted);
    mask &= ~boosted;
    for offset in THREAD_LIMIT {
        let slot = (group.cursor + offset) % THREAD_LIMIT;
        let rank: PriorityThread& = ranks[start + slot];
        let thread: const GuestThread& = group.entries[slot];
        rank.bandwidth_active = rank.deadline_ns != 0 && (rank.ready || thread.deadline_position.inactive_at_ns > now);
        if rank.ready && thread.inherited_deadline.donor != 0 {
            offer_deadline(choice, slot, thread.inherited_deadline.position.deadline_ns, current);
        }
    }
    return choice;
}

fn inherited_deadline_bandwidth(ranks: PriorityThread[:]) -> u64 {
    var extra: u64 = 0;
    for rank, index in ranks {
        let source = rank.deadline_source;
        if !rank.ready || source < 0 || source == index || ranks[source].bandwidth_active { continue; }
        // A runnable owner keeps the donor's reservation active after its zero-lag point.
        extra += deadline_bandwidth(ranks[source].reservation);
        ranks[source].bandwidth_active = true;
    }
    return extra;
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
    wait.queue_priority = futex_queue_priority(thread.scheduling);
}
