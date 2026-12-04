import domain.execution.clock_wait;

namespace knix_timers;

let LIMIT: i64 = 32;
let MAX_INTERVAL: i64 = 0x7fffffffffffffff;
let MAX_OVERRUN: u32 = 0x7fffffff;

struct Schedule {
    clock: knix_execution::GuestClock = .Monotonic,
    deadline: i64 = -1,
    interval: i64 = 0,
}

struct Notification {
    number: i32 = 0,
    tid: i32 = 0,
    value: u64 = 0,
}

struct Timer {
    id: i32 = -1,
    clock: knix_execution::GuestClock = .Monotonic,
    notify: Notification = Notification {},
    schedule: Schedule = Schedule {},
    overrun: u32 = 0,
}

struct Timers {
    entries: Timer[LIMIT] = [Timer {}; LIMIT],
    next_id: i64 = 0,
    real: Schedule = Schedule {},
    real_waiting: bool = false,
}

fn timer_slot(timers: const Timers&, id: i32) -> i64 {
    if id < 0 { return -1; }
    for entry, slot in timers.entries {
        if entry.id == id { return slot; }
    }
    return -1;
}

fn free_slot(timers: const Timers&) -> i64 {
    if timers.next_id > 0x7fffffff { return -1; }
    for entry, slot in timers.entries {
        if entry.id < 0 { return slot; }
    }
    return -1;
}

fn set(schedule: Schedule&, clock: knix_execution::GuestClock, now: i64,
       value: i64, interval: i64, absolute: bool) {
    let deadline = if value == 0 { -1 } else if absolute { value }
                   else if value > MAX_INTERVAL - now { MAX_INTERVAL } else { now + value };
    schedule = Schedule { clock, deadline, interval };
}

fn remaining(schedule: const Schedule&, now: i64) -> i64 {
    if schedule.deadline < 0 { return 0; }
    if now < schedule.deadline { return schedule.deadline - now; }
    if schedule.interval == 0 { return 0; }
    return schedule.interval - (now - schedule.deadline) % schedule.interval;
}

fn expire(schedule: Schedule&, now: i64) -> i64 {
    if schedule.deadline < 0 || now < schedule.deadline { return 0; }
    if schedule.interval == 0 {
        schedule.deadline = -1;
        return 1;
    }
    let late = now - schedule.deadline;
    let delay = schedule.interval - late % schedule.interval;
    schedule.deadline = if now == MAX_INTERVAL { -1 }
                        else if delay > MAX_INTERVAL - now { MAX_INTERVAL } else { now + delay };
    return late / schedule.interval + 1;
}

fn add_overruns(current: u32, count: i64) -> u32 {
    return if count >= MAX_OVERRUN - current { MAX_OVERRUN } else { current + (count as u32) };
}
