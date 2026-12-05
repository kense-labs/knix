namespace knix_execution;

let DEADLINE_RUNTIME_MIN_NS: u64 = 1024;
let DEADLINE_PERIOD_MIN_NS: u64 = 100_000;
let DEADLINE_PERIOD_MAX_NS: u64 = 4_194_304_000;
let DEADLINE_CLOCK_LIMIT: i64 = 0x7fffffffffffffff;
let DEADLINE_BANDWIDTH_SCALE: u64 = (1 as u64) << 20;
let DEADLINE_BANDWIDTH_LIMIT: u64 = DEADLINE_BANDWIDTH_SCALE * 95 / 100;

struct DeadlineParameters {
    runtime_ns: i64 = 0,
    deadline_ns: i64 = 0,
    period_ns: i64 = 0,
    notify_overrun: bool = false,
}

fn deadline_parameters(runtime: u64, deadline: u64, period: u64, notify: bool) -> DeadlineParameters, bool {
    let interval = if period == 0 { deadline } else { period };
    if runtime < DEADLINE_RUNTIME_MIN_NS || runtime > deadline || deadline > interval ||
       interval < DEADLINE_PERIOD_MIN_NS || interval > DEADLINE_PERIOD_MAX_NS { return DeadlineParameters {}, false; }
    return DeadlineParameters { runtime as i64, deadline as i64, interval as i64, notify }, true;
}

fn deadline_bandwidth(parameters: DeadlineParameters) -> u64 {
    if parameters.period_ns == 0 { return 0; }
    return ((parameters.runtime_ns as u64) * DEADLINE_BANDWIDTH_SCALE) / (parameters.period_ns as u64);
}

fn deadline_admitted(parameters: DeadlineParameters, reserved: u64) -> bool {
    return reserved + deadline_bandwidth(parameters) <= DEADLINE_BANDWIDTH_LIMIT;
}

struct DeadlinePosition {
    remaining_ns: i64 = 0,
    budget_ns: i64 = 0,
    deadline_ns: i64 = 0,
    release_ns: i64 = 0,
    runnable: bool = false,
}

fn start_deadline(position: DeadlinePosition&, parameters: DeadlineParameters, now: i64) {
    position.remaining_ns = parameters.runtime_ns;
    position.budget_ns = parameters.runtime_ns;
    position.deadline_ns = now + parameters.deadline_ns;
    position.release_ns = now + parameters.period_ns;
}

fn replenish_deadline(position: DeadlinePosition&, parameters: DeadlineParameters, now: i64) {
    // Charge delayed checkpoint overruns against subsequent reservations.
    let missed = -position.remaining_ns / parameters.runtime_ns;
    let due = position.release_ns + missed * parameters.period_ns;
    if due > now {
        position.release_ns = due;
        position.remaining_ns += missed * parameters.runtime_ns;
        return;
    }
    if due + parameters.deadline_ns <= now {
        start_deadline(position, parameters, now);
        return;
    }
    position.remaining_ns += (missed + 1) * parameters.runtime_ns;
    position.budget_ns = parameters.runtime_ns;
    position.deadline_ns = due + parameters.deadline_ns;
    position.release_ns = due + parameters.period_ns;
}

fn revise_deadline(position: DeadlinePosition&, parameters: DeadlineParameters) {
    if position.deadline_ns == 0 { return; }
    // A parameter update keeps the current job and cannot refund consumed service.
    if parameters.runtime_ns < position.budget_ns {
        position.remaining_ns -= position.budget_ns - parameters.runtime_ns;
        position.budget_ns = parameters.runtime_ns;
    }
    let release = position.deadline_ns + parameters.period_ns - parameters.deadline_ns;
    if release > position.release_ns { position.release_ns = release; }
}

fn observe_deadline(position: DeadlinePosition&, parameters: DeadlineParameters, now: i64, ready: bool) {
    let waking = ready && !position.runnable;
    position.runnable = ready;
    if !ready { return; }
    if position.deadline_ns == 0 {
        start_deadline(position, parameters, now);
    } else if position.remaining_ns <= 0 {
        if now >= position.release_ns { replenish_deadline(position, parameters, now); }
    } else if waking {
        if now >= position.deadline_ns {
            if now >= position.release_ns { start_deadline(position, parameters, now); }
            else { position.remaining_ns = 0; }
        } else {
            let available = (position.deadline_ns - now) as u64;
            let reserved = (position.remaining_ns as u64) * (parameters.period_ns as u64);
            let service = available * (parameters.runtime_ns as u64);
            if reserved > service {
                if parameters.deadline_ns == parameters.period_ns { start_deadline(position, parameters, now); }
                else {
                    let capacity = (available * (parameters.runtime_ns as u64)) / (parameters.deadline_ns as u64);
                    if capacity < (position.remaining_ns as u64) { position.remaining_ns = capacity as i64; }
                }
            }
        }
    }
}

fn consume_deadline(position: DeadlinePosition&, elapsed: i64) -> bool {
    position.remaining_ns -= elapsed;
    return position.remaining_ns <= 0;
}

fn yield_deadline(position: DeadlinePosition&) {
    if position.remaining_ns > 0 { position.remaining_ns = 0; }
}
