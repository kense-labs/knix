import domain.execution.address_space;

namespace knix_limits;

let INFINITY: u64 = 0xffffffffffffffff;

enum Resource { FileSize, Stack, Core, OpenFiles, Nice, RealtimePriority }
enum LimitError { None, Invalid, Permission }

struct Limit {
    soft: u64 = INFINITY,
    hard: u64 = INFINITY,
}

struct Limits {
    file_size: Limit = Limit {},
    stack: Limit = Limit { knix_execution::STACK_SIZE, knix_execution::STACK_SIZE },
    core: Limit = Limit { 0, 0 },
    open_files: Limit = Limit {},
    nice: Limit = Limit { 0, 0 },
    realtime: Limit = Limit { 0, 0 },
}

fn scheduling_resource(resource: Resource) -> bool {
    return resource == .Nice || resource == .RealtimePriority;
}

fn current(limits: const Limits&, resource: Resource) -> Limit {
    if resource == .FileSize { return limits.file_size; }
    if resource == .Stack { return limits.stack; }
    if resource == .Core { return limits.core; }
    if resource == .Nice { return limits.nice; }
    if resource == .RealtimePriority { return limits.realtime; }
    return limits.open_files;
}

fn change(limits: Limits&, resource: Resource, requested: Limit) -> LimitError {
    if requested.soft > requested.hard { return .Invalid; }
    if requested.hard > current(limits, resource).hard { return .Permission; }
    if resource == .FileSize { limits.file_size = requested; }
    else if resource == .Stack { limits.stack = requested; }
    else if resource == .Core { limits.core = requested; }
    else if resource == .Nice { limits.nice = requested; }
    else if resource == .RealtimePriority { limits.realtime = requested; }
    else { limits.open_files = requested; }
    return .None;
}
