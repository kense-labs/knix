import domain.execution.clock_wait;
import domain.execution.timers;

namespace knix_timer_descriptors;

struct ClockStamp {
    boot_time: u64 = 0,
    suspended: u64 = 0,
}

struct Timer {
    clock: knix_execution::GuestClock = .Monotonic,
    schedule: knix_timers::Schedule = knix_timers::Schedule {},
    ticks: u64 = 0,
    expired: bool = false,
    notifications: u64 = 0,
    cancel_on_set: bool = false,
    clock_stamp: ClockStamp = ClockStamp {},
    canceled: bool = false,
}

fn configure(timer: Timer&, clock: knix_execution::GuestClock, now: i64, value: i64, interval: i64,
             absolute: bool, cancel_on_set: bool, stamp: ClockStamp) -> bool {
    if !cancel_on_set { timer.canceled = false; }
    timer.cancel_on_set = cancel_on_set;
    timer.clock_stamp = stamp;
    knix_timers::set(timer.schedule, clock, now, value, interval, absolute);
    timer.ticks = 0;
    timer.expired = false;
    return value != 0 && consume_cancellation(timer);
}

fn check_clock(timer: Timer&, stamp: ClockStamp) -> bool {
    if !timer.cancel_on_set ||
       (timer.clock_stamp.boot_time == stamp.boot_time && timer.clock_stamp.suspended == stamp.suspended) { return false; }
    timer.clock_stamp = stamp;
    timer.canceled = true;
    if timer.ticks == 0 { timer.ticks = 1; }
    timer.notifications += 1;
    return true;
}

fn consume_cancellation(timer: Timer&) -> bool {
    let canceled = timer.canceled;
    timer.canceled = false;
    return canceled;
}

fn expire(timer: Timer&, now: i64) -> bool {
    if timer.expired || timer.schedule.deadline < 0 || now < timer.schedule.deadline { return false; }
    timer.expired = true;
    timer.ticks += 1;
    timer.notifications += 1;
    if timer.schedule.interval == 0 { timer.schedule.deadline = -1; }
    return true;
}

fn rearm(timer: Timer&, now: i64) -> bool {
    if !timer.expired || timer.schedule.interval == 0 { return false; }
    let periods = knix_timers::expire(timer.schedule, now);
    if periods > 0 { timer.ticks += (periods - 1) as u64; }
    else if timer.ticks > 0 { timer.ticks -= 1; }
    timer.expired = false;
    return true;
}

fn restore_ticks(timer: Timer&, ticks: u64) {
    timer.ticks = ticks;
    timer.notifications += 1;
}
