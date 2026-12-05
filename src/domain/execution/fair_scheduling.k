import domain.execution.scheduling;

namespace knix_execution;

let NICE_MIN: i32 = -20;
let NICE_MAX: i32 = 19;
let NORMAL_INTERVAL_NS: i64 = NORMAL_QUANTUM_MS * 1_000_000;
let FAIR_SLICE_MIN_NS: i64 = 100_000;
let FAIR_SLICE_MAX_NS: i64 = 100_000_000;
let FAIR_TIME_LIMIT: i64 = 0x7fffffffffffffff;

let NICE_WEIGHTS: i64[40] = [88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916,
                            9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277,
                            1024, 820, 655, 526, 423, 335, 272, 215, 172, 137,
                            110, 87, 70, 56, 45, 36, 29, 23, 18, 15];

fn clamp_nice(value: i32) -> i32 {
    if value < NICE_MIN { return NICE_MIN; }
    return if value > NICE_MAX { NICE_MAX } else { value };
}

fn custom_fair_slice(runtime: u64) -> i64 {
    if runtime == 0 { return 0; }
    if runtime < FAIR_SLICE_MIN_NS { return FAIR_SLICE_MIN_NS; }
    return if runtime > FAIR_SLICE_MAX_NS { FAIR_SLICE_MAX_NS } else { runtime as i64 };
}

fn fair_slice(parameters: SchedulingParameters) -> i64 {
    return if parameters.slice_ns == 0 { NORMAL_INTERVAL_NS } else { parameters.slice_ns };
}

fn fair_weight(parameters: SchedulingParameters) -> i64 {
    return if parameters.policy == .Idle { 3 } else { NICE_WEIGHTS[parameters.nice - NICE_MIN] };
}

struct FairPosition {
    service_ns: i64 = 0,
    deadline_ns: i64 = 0,
    remaining_ns: i64 = 0,
    runnable: bool = false,
}

struct FairCohort {
    minimum_ns: i64 = FAIR_TIME_LIMIT,
    weighted_service_us: i64 = 0,
    total_weight: i64 = 0,
}

fn observe_fair(position: FairPosition&, floor_ns: i64, runnable: bool) {
    let newly_ready = runnable && !position.runnable;
    if !runnable { position.remaining_ns = 0; }
    else if newly_ready && position.service_ns < floor_ns { position.service_ns = floor_ns; }
    position.runnable = runnable;
}

fn include_fair(cohort: FairCohort&, position: FairPosition, parameters: SchedulingParameters, floor_ns: i64) {
    if position.service_ns < cohort.minimum_ns { cohort.minimum_ns = position.service_ns; }
    let weight = fair_weight(parameters);
    cohort.total_weight += weight;
    // Use microseconds for the weighted sum of service above the shared floor.
    cohort.weighted_service_us += ((position.service_ns - floor_ns) / 1000) * weight;
}

fn fair_eligible_until(cohort: FairCohort, floor_ns: i64) -> i64 {
    if cohort.total_weight == 0 { return floor_ns; }
    let average = floor_ns + (cohort.weighted_service_us / cohort.total_weight) * 1000;
    return if average < cohort.minimum_ns { cohort.minimum_ns } else { average };
}

fn fair_service(elapsed_ns: i64, parameters: SchedulingParameters) -> i64 {
    let weighted = (elapsed_ns * UTILIZATION_SCALE) / fair_weight(parameters);
    return if elapsed_ns > 0 && weighted == 0 { 1 } else { weighted };
}

fn fair_deadline(position: FairPosition, parameters: SchedulingParameters) -> i64 {
    return if position.remaining_ns > 0 { position.deadline_ns }
           else { position.service_ns + fair_service(fair_slice(parameters), parameters) };
}

fn start_fair(position: FairPosition&, parameters: SchedulingParameters) {
    if position.remaining_ns > 0 { return; }
    position.remaining_ns = fair_slice(parameters);
    position.deadline_ns = position.service_ns + fair_service(position.remaining_ns, parameters);
}

fn consume_fair(position: FairPosition&, parameters: SchedulingParameters, elapsed_ns: i64) -> bool {
    position.service_ns += fair_service(elapsed_ns, parameters);
    if elapsed_ns < position.remaining_ns {
        position.remaining_ns -= elapsed_ns;
        return false;
    }
    position.remaining_ns = 0;
    return true;
}

fn yield_fair(position: FairPosition&) {
    if position.remaining_ns > 0 && position.service_ns < position.deadline_ns {
        position.service_ns = position.deadline_ns;
    }
    position.remaining_ns = 0;
}

struct FairProtection {
    policy: SchedulingPolicy = .Other,
    deadline_ns: i64 = 0,
}

fn can_preempt_fair(position: FairPosition, parameters: SchedulingParameters, running: FairProtection) -> bool {
    if running.deadline_ns == 0 { return true; }
    if running.policy == .Idle && parameters.policy != .Idle { return true; }
    if parameters.policy != .Other { return false; }
    return fair_deadline(position, parameters) < running.deadline_ns;
}
