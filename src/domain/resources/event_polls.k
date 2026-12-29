import domain.resources.descriptor_table;

namespace knix_event_polls;

let WATCH_LIMIT: i64 = 512;
let MAX_LINKS: i64 = 4;

struct Registration {
    owner: i64,
    owner_identity: u64,
    descriptor: i64,
    target: i64,
    target_identity: u64,
    nested: bool,
    interest: u32,
    edge: bool,
    oneshot: bool,
    enabled: bool = true,
    data: u64,
    current: u32 = 0,
    order: u64 = 0,
    seen_reads: u64 = 0,
    seen_writes: u64 = 0,
    signal_group: i32 = 0,
    exclusive: bool = false,
    last_grant: u64 = 0,
}

struct EventPolls {
    registrations: Registration[..WATCH_LIMIT] = [],
    notifications: u64[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
    sequence: u64 = 0,
}

fn find(polls: const EventPolls&, owner: i64, descriptor: i64, target: i64) -> i64 {
    for watch, index in polls.registrations {
        if watch.owner == owner && watch.descriptor == descriptor && watch.target == target { return index; }
    }
    return -1;
}

fn purge(polls: EventPolls&, table: const knix_resources::DescriptorTable&) {
    var index = polls.registrations.len;
    while index > 0 {
        index -= 1;
        let watch = polls.registrations[index];
        if table.descriptions[watch.owner].identity != watch.owner_identity ||
           table.descriptions[watch.target].identity != watch.target_identity { remove(polls, index); }
    }
}

fn remove(polls: EventPolls&, index: i64) {
    let last = polls.registrations.len - 1;
    if index != last { polls.registrations[index] = polls.registrations[last]; }
    polls.registrations.pop();
}

fn pending(polls: const EventPolls&, owner: i64) -> bool {
    for watch in polls.registrations {
        if watch.owner == owner && watch.order != 0 { return true; }
    }
    return false;
}

fn link_targets(polls: const EventPolls&, nodes: knix_resources::DescriptorBits, reverse: bool) -> knix_resources::DescriptorBits {
    var next = knix_resources::DescriptorBits {};
    for watch in polls.registrations {
        if !watch.nested { continue; }
        let from = if reverse { watch.target } else { watch.owner };
        let to = if reverse { watch.owner } else { watch.target };
        if knix_resources::bits_has(nodes, from) { knix_resources::bits_set(next, to); }
    }
    return next;
}

fn permits_nesting(polls: const EventPolls&, owner: i64, target: i64) -> bool {
    var owner_bits = knix_resources::DescriptorBits {};
    knix_resources::bits_set(owner_bits, owner);
    var descendants = knix_resources::DescriptorBits {};
    knix_resources::bits_set(descendants, target);
    var below: i64 = 0;
    while knix_resources::bits_any(descendants) {
        if knix_resources::bits_has(descendants, owner) { return false; }
        descendants = link_targets(polls, descendants, false);
        if knix_resources::bits_any(descendants) { below += 1; }
    }
    var ancestors = link_targets(polls, owner_bits, true);
    var above: i64 = 0;
    while knix_resources::bits_any(ancestors) {
        above += 1;
        ancestors = link_targets(polls, ancestors, true);
    }
    return above + 1 + below <= MAX_LINKS;
}

// A shared listener may belong to several independent worker epolls.
// Keep the selected watch through a readiness interval, then prefer the
// least recently selected owner when the next connection arrives.
fn exclusive_owner(polls: const EventPolls&, index: i64, events: u32) -> bool {
    let watch = polls.registrations[index];
    if !watch.exclusive || (events & watch.interest) == 0 { return true; }
    var chosen: i64 = -1;
    for other, i in polls.registrations {
        if !other.exclusive || !other.enabled || other.target != watch.target ||
           other.target_identity != watch.target_identity || (other.interest & events) == 0 { continue; }
        if (other.current & events) != 0 { return i == index; }
        if chosen < 0 || other.last_grant < polls.registrations[chosen].last_grant { chosen = i; }
    }
    return chosen == index;
}

fn refresh(polls: EventPolls&, index: i64, events: u32, readable: u32, writable: u32, reads: u64, writes: u64, wake: u32 = 0) {
    let watch: Registration& = polls.registrations[index];
    if !watch.enabled { return; }
    let reported = if exclusive_owner(polls, index, events) { events & watch.interest } else { 0 as u32 };
    let arrived = (reported & ~watch.current) != 0 ||
                  (wake & watch.interest) != 0 ||
                  ((reported & readable) != 0 && reads != watch.seen_reads) ||
                  ((reported & writable) != 0 && writes != watch.seen_writes);
    watch.current = reported;
    watch.seen_reads = reads;
    watch.seen_writes = writes;
    if reported == 0 {
        watch.order = 0;
        return;
    }
    if arrived { polls.notifications[watch.owner] += 1; }
    if !watch.edge || arrived { enqueue(polls, index); }
    if watch.exclusive && arrived { watch.last_grant = polls.sequence; }
}

fn enqueue(polls: EventPolls&, index: i64) {
    let watch: Registration& = polls.registrations[index];
    if watch.order != 0 { return; }
    polls.sequence += 1;
    watch.order = polls.sequence;
}

fn notify(polls: EventPolls&, index: i64, events: u32) {
    let watch: Registration& = polls.registrations[index];
    watch.current = events & watch.interest;
    if !watch.enabled || watch.current == 0 { return; }
    polls.notifications[watch.owner] += 1;
    enqueue(polls, index);
}

fn next(polls: const EventPolls&, owner: i64, through: u64) -> i64 {
    var oldest = through;
    var result: i64 = -1;
    for watch, index in polls.registrations {
        if watch.owner == owner && watch.order != 0 && watch.order <= oldest {
            oldest = watch.order;
            result = index;
        }
    }
    return result;
}

fn delivered(polls: EventPolls&, index: i64) {
    let watch: Registration& = polls.registrations[index];
    if watch.oneshot {
        watch.order = 0;
        watch.enabled = false;
    } else if watch.edge {
        watch.order = 0;
    } else {
        polls.sequence += 1;
        watch.order = polls.sequence;
    }
}
