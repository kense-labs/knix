namespace knix_event_counters;

let INVALID_VALUE: u64 = 0xffffffffffffffff;
let MAX_COUNT: u64 = INVALID_VALUE - 1;

struct Counter {
    count: u64 = 0,
    semaphore: bool = false,
    reads: u64 = 0,
    writes: u64 = 0,
}

fn has_room(counter: const Counter&, value: u64) -> bool {
    return value <= MAX_COUNT - counter.count;
}

fn try_add(counter: Counter&, value: u64) -> bool {
    if !has_room(counter, value) { return false; }
    counter.count += value;
    counter.writes += 1;
    return true;
}

fn take(counter: Counter&) -> u64 {
    if counter.count == 0 { return 0; }
    let value = if counter.semaphore { 1 } else { counter.count };
    counter.count -= value;
    counter.reads += 1;
    return value;
}
