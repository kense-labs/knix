import domain.execution.address_space;

namespace knix_limits;

let INFINITY: u64 = 0xffffffffffffffff;

enum Resource { Cpu, FileSize, Data, Stack, Core, Processes, OpenFiles, MemoryLock, AddressSpace, Nice, RealtimePriority }
enum LimitError { None, Invalid, Permission }

struct Limit {
    soft: u64 = INFINITY,
    hard: u64 = INFINITY,
}

struct Limits {
    cpu: Limit = Limit {},
    file_size: Limit = Limit {},
    data: Limit = Limit {},
    stack: Limit = Limit { knix_execution::STACK_SIZE, knix_execution::STACK_SIZE },
    core: Limit = Limit { 0, 0 },
    processes: Limit = Limit { 16, 16 },
    open_files: Limit = Limit {},
    memory_lock: Limit = Limit { 65536, 65536 },
    address_space: Limit = Limit {},
    nice: Limit = Limit { 0, 0 },
    realtime: Limit = Limit { 0, 0 },
}

fn scheduling_resource(resource: Resource) -> bool {
    return resource == .Nice || resource == .RealtimePriority;
}

fn current(limits: const Limits&, resource: Resource) -> Limit {
    if resource == .Cpu { return limits.cpu; }
    if resource == .FileSize { return limits.file_size; }
    if resource == .Data { return limits.data; }
    if resource == .Stack { return limits.stack; }
    if resource == .Core { return limits.core; }
    if resource == .Processes { return limits.processes; }
    if resource == .MemoryLock { return limits.memory_lock; }
    if resource == .AddressSpace { return limits.address_space; }
    if resource == .Nice { return limits.nice; }
    if resource == .RealtimePriority { return limits.realtime; }
    return limits.open_files;
}

fn change(limits: Limits&, resource: Resource, requested: Limit) -> LimitError {
    if requested.soft > requested.hard { return .Invalid; }
    if requested.hard > current(limits, resource).hard { return .Permission; }
    if resource == .Cpu { limits.cpu = requested; }
    else if resource == .FileSize { limits.file_size = requested; }
    else if resource == .Data { limits.data = requested; }
    else if resource == .Stack { limits.stack = requested; }
    else if resource == .Core { limits.core = requested; }
    else if resource == .Processes { limits.processes = requested; }
    else if resource == .MemoryLock { limits.memory_lock = requested; }
    else if resource == .AddressSpace { limits.address_space = requested; }
    else if resource == .Nice { limits.nice = requested; }
    else if resource == .RealtimePriority { limits.realtime = requested; }
    else { limits.open_files = requested; }
    return .None;
}
