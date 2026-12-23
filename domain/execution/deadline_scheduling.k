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
    reclaim: bool = false,
}

fn deadline_parameters(runtime: u64, deadline: u64, period: u64, notify: bool, reclaim: bool = false) -> DeadlineParameters, bool {
    let interval = if period == 0 { deadline } else { period };
    if runtime < DEADLINE_RUNTIME_MIN_NS || runtime > deadline || deadline > interval ||
       interval < DEADLINE_PERIOD_MIN_NS || interval > DEADLINE_PERIOD_MAX_NS { return DeadlineParameters {}, false; }
    return DeadlineParameters { runtime as i64, deadline as i64, interval as i64, notify, reclaim }, true;
}

fn deadline_bandwidth(parameters: DeadlineParameters) -> u64 {
    if parameters.period_ns == 0 { return 0; }
    let bandwidth = ((parameters.runtime_ns as u64) * DEADLINE_BANDWIDTH_SCALE) / (parameters.period_ns as u64);
    return if bandwidth == 0 { 1 } else { bandwidth };
}

fn deadline_admitted(parameters: DeadlineParameters, reserved: u64) -> bool {
    return reserved + deadline_bandwidth(parameters) <= DEADLINE_BANDWIDTH_LIMIT;
}

struct DeadlinePosition {
    remaining_ns: i64 = 0,
    budget_ns: i64 = 0,
    deadline_ns: i64 = 0,
    release_ns: i64 = 0,
    inactive_at_ns: i64 = 0,
    charge_remainder: u64 = 0,
    runnable: bool = false,
}

struct InheritedDeadline {
    donor: i32 = 0,
    donor_deadline_ns: i64 = 0,
    parameters: DeadlineParameters = DeadlineParameters {},
    position: DeadlinePosition = DeadlinePosition {},
}

fn start_deadline(position: DeadlinePosition&, parameters: DeadlineParameters, now: i64) {
    position.remaining_ns = parameters.runtime_ns;
    position.budget_ns = parameters.runtime_ns;
    position.deadline_ns = now + parameters.deadline_ns;
    position.release_ns = now + parameters.period_ns;
}

fn block_deadline(position: DeadlinePosition&, parameters: DeadlineParameters) {
    if !position.runnable { return; }
    position.runnable = false;
    let runtime = parameters.runtime_ns as u64;
    let period = parameters.period_ns as u64;
    if position.remaining_ns >= 0 {
        let remaining = if position.charge_remainder != 0 && position.remaining_ns > 0 { position.remaining_ns - 1 }
                        else { position.remaining_ns };
        let reserved = ((remaining as u64) * period) / runtime;
        position.inactive_at_ns = position.deadline_ns - (reserved as i64);
        return;
    }
    let debt = 0 - (position.remaining_ns as! u64);
    let window = (DEADLINE_CLOCK_LIMIT - position.deadline_ns) as u64;
    let periods = debt / runtime;
    let fractional = ((debt % runtime) * period) / runtime;
    if periods > window / period || fractional > window - periods * period { position.inactive_at_ns = DEADLINE_CLOCK_LIMIT; }
    else { position.inactive_at_ns = position.deadline_ns + ((periods * period + fractional) as i64); }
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

fn observe_inherited_deadline(inherited: InheritedDeadline&, donor: i32, absolute: i64,
                              parameters: DeadlineParameters, now: i64, ready: bool) {
    let position: DeadlinePosition& = inherited.position;
    if inherited.donor != donor || inherited.donor_deadline_ns != absolute {
        inherited.donor = donor;
        inherited.donor_deadline_ns = absolute;
        position = DeadlinePosition {};
        start_deadline(position, parameters, absolute - parameters.deadline_ns);
    } else { revise_deadline(position, parameters); }
    inherited.parameters = parameters;
    if !ready || position.remaining_ns > 0 { return; }

    // A lock owner advances its own job immediately so it can release the lock.
    let debt = -position.remaining_ns;
    let periods = debt / parameters.runtime_ns + 1;
    if periods > (DEADLINE_CLOCK_LIMIT - position.deadline_ns) / parameters.period_ns {
        start_deadline(position, parameters, now);
        return;
    }
    position.deadline_ns += periods * parameters.period_ns;
    if position.deadline_ns <= now {
        start_deadline(position, parameters, now);
        return;
    }
    position.release_ns = position.deadline_ns + parameters.period_ns - parameters.deadline_ns;
    position.budget_ns = parameters.runtime_ns;
    position.remaining_ns = parameters.runtime_ns - debt % parameters.runtime_ns;
}

fn observe_deadline(position: DeadlinePosition&, parameters: DeadlineParameters, now: i64, ready: bool) {
    if !ready { block_deadline(position, parameters); return; }
    let waking = ready && !position.runnable;
    position.runnable = true;
    position.inactive_at_ns = 0;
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
            let period = parameters.period_ns as u64;
            let service = available * (parameters.runtime_ns as u64);
            let whole = service / period;
            let remaining = position.remaining_ns as u64;
            // Compare the fractional debit too when the two budgets are less than a nanosecond apart.
            let exceeds = remaining > whole && (remaining - whole > 1 ||
                          position.charge_remainder * period < (period - service % period) * DEADLINE_BANDWIDTH_LIMIT);
            if exceeds {
                if parameters.deadline_ns == parameters.period_ns { start_deadline(position, parameters, now); }
                else {
                    let capacity = (available * (parameters.runtime_ns as u64)) / (parameters.deadline_ns as u64);
                    if capacity < (position.remaining_ns as u64) { position.remaining_ns = capacity as i64; }
                }
            }
        }
    }
}

fn deadline_charge_rate(parameters: DeadlineParameters, active_bandwidth: u64) -> u64 {
    if !parameters.reclaim { return DEADLINE_BANDWIDTH_LIMIT; }
    // With one virtual CPU, admission slack plus inactive reservations leaves
    // the active reservations as the GRUB debit numerator.
    let own = deadline_bandwidth(parameters);
    return if active_bandwidth < own { own } else { active_bandwidth };
}

fn deadline_slice(position: DeadlinePosition, charge_rate: u64) -> i64 {
    let remaining = (position.remaining_ns as u64) * DEADLINE_BANDWIDTH_LIMIT - position.charge_remainder;
    return ((remaining + charge_rate - 1) / charge_rate) as i64;
}

fn consume_deadline(position: DeadlinePosition&, elapsed: i64, charge_rate: u64 = DEADLINE_BANDWIDTH_LIMIT) -> bool {
    let time = elapsed as u64;
    let numerator = (time % DEADLINE_BANDWIDTH_LIMIT) * charge_rate + position.charge_remainder;
    let charged = (time / DEADLINE_BANDWIDTH_LIMIT) * charge_rate + numerator / DEADLINE_BANDWIDTH_LIMIT;
    position.charge_remainder = numerator % DEADLINE_BANDWIDTH_LIMIT;
    position.remaining_ns -= charged as i64;
    return position.remaining_ns <= 0;
}

fn yield_deadline(position: DeadlinePosition&) {
    if position.remaining_ns > 0 {
        position.remaining_ns = 0;
        position.charge_remainder = 0;
    }
}
