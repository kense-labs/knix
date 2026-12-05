import domain.execution.resource_limits;
import domain.execution.deadline_scheduling;

namespace knix_execution;

enum SchedulingPolicy { Other, Fifo, RoundRobin, Batch, Idle, Deadline }

let SCHEDULING_MAX_PRIORITY: u32 = 99;
let GUEST_CPU: u32 = 0;
let GUEST_NUMA_NODE: u32 = 0;
let GUEST_CPU_MASK: u64 = (1 as u64) << GUEST_CPU;
let NORMAL_QUANTUM_MS: i64 = 10;
let REALTIME_QUANTUM_NS: i64 = 100_000_000;
let UTILIZATION_SCALE: i32 = 1024;

struct UtilizationHints {
    minimum: i32 = 0,
    maximum: i32 = UTILIZATION_SCALE,
    minimum_explicit: bool = false,
}

struct UtilizationUpdate {
    minimum: i32 = 0,
    maximum: i32 = 0,
    set_minimum: bool = false,
    set_maximum: bool = false,
}

struct SchedulingParameters {
    policy: SchedulingPolicy = .Other,
    priority: i32 = 0,
    reset_on_fork: bool = false,
    utilization: UtilizationHints = UtilizationHints {},
    nice: i32 = 0,
    slice_ns: i64 = 0,
    deadline: DeadlineParameters = DeadlineParameters {},
}

fn realtime_policy(policy: SchedulingPolicy) -> bool {
    return policy == .Fifo || policy == .RoundRobin;
}

fn nice_within_limit(nice: i32, limit: u64) -> bool {
    return (20 - nice) as u64 <= limit;
}

fn permitted_schedule(current: SchedulingParameters, requested: SchedulingParameters, limits: const knix_limits::Limits&) -> bool {
    if requested.nice < current.nice && !nice_within_limit(requested.nice, limits.nice.soft) { return false; }
    if realtime_policy(requested.policy) {
        let limit = limits.realtime.soft;
        if requested.policy != current.policy && limit == 0 { return false; }
        if requested.priority > current.priority && (requested.priority as u64) > limit { return false; }
    }
    if current.policy == .Idle && requested.policy != .Idle && !nice_within_limit(current.nice, limits.nice.soft) { return false; }
    return !current.reset_on_fork || requested.reset_on_fork;
}

fn weighted_scheduling(parameters: SchedulingParameters) -> bool {
    return parameters.policy == .Batch || parameters.policy == .Idle ||
           parameters.nice != 0 || parameters.slice_ns != 0;
}

fn update_utilization(current: UtilizationHints, policy: SchedulingPolicy, changed: bool,
                      request: UtilizationUpdate) -> UtilizationHints, bool {
    let default_minimum = if realtime_policy(policy) { UTILIZATION_SCALE } else { 0 };
    var next = current;
    if !request.set_minimum && !request.set_maximum {
        if changed && !next.minimum_explicit { next.minimum = default_minimum; }
        return next, true;
    }

    let minimum = if request.set_minimum { request.minimum } else { current.minimum };
    let maximum = if request.set_maximum { request.maximum } else { current.maximum };
    if minimum < -1 || maximum < -1 || minimum > UTILIZATION_SCALE || maximum > UTILIZATION_SCALE ||
       (minimum >= 0 && maximum >= 0 && minimum > maximum) { return current, false; }
    if request.set_minimum {
        next.minimum_explicit = minimum >= 0;
        next.minimum = if minimum >= 0 { minimum } else { default_minimum };
    }
    if request.set_maximum {
        next.maximum = if maximum >= 0 { maximum } else { UTILIZATION_SCALE };
    }
    return next, true;
}

fn child_scheduling(parent: SchedulingParameters) -> SchedulingParameters {
    var child = parent;
    if parent.reset_on_fork {
        if realtime_policy(parent.policy) || parent.policy == .Deadline {
            child.policy = .Other;
            child.priority = 0;
            child.nice = 0;
        }
        if parent.nice < 0 { child.nice = 0; }
        child.slice_ns = 0;
        child.deadline = DeadlineParameters {};
        child.reset_on_fork = false;
        child.utilization = UtilizationHints {};
    }
    return child;
}

fn scheduling_can_clone(parameters: SchedulingParameters) -> bool {
    return parameters.policy != .Deadline || parameters.reset_on_fork;
}

struct RunQueue {
    front: i64 = 0,
    tail: i64 = 0,
}

struct RunPosition {
    ticket: i64 = 0,
    priority: i32 = 0,
    remaining_ns: i64 = REALTIME_QUANTUM_NS,
}

fn remove_runnable(position: RunPosition&) {
    position.ticket = 0;
    position.priority = 0;
}

fn append_runnable(queue: RunQueue&, position: RunPosition&) {
    queue.tail += 1;
    position.ticket = queue.tail;
}

fn observe_runnable(queue: RunQueue&, position: RunPosition&, priority: i32, runnable: bool) {
    if !runnable || priority == 0 { remove_runnable(position); }
    else if priority != position.priority {
        if position.ticket != 0 && priority < position.priority {
            queue.front -= 1;
            position.ticket = queue.front;
        } else { append_runnable(queue, position); }
        position.priority = priority;
    }
}

fn runs_before(priority: i32, ticket: i64, selected_priority: i32, selected_ticket: i64) -> bool {
    return priority > selected_priority ||
           (priority > 0 && priority == selected_priority && ticket < selected_ticket);
}

fn consume_round_robin(position: RunPosition&, elapsed_ns: i64) -> bool {
    if elapsed_ns < position.remaining_ns {
        position.remaining_ns -= elapsed_ns;
        return false;
    }
    position.remaining_ns = REALTIME_QUANTUM_NS;
    return true;
}
