import domain.resources.event_counters;

namespace knix_resources;

let DEFAULT_FD_LIMIT: i64 = 64;
let FD_LIMIT: i64 = 256;
let FD_WORDS: i64 = 4;
let INVALID_FD: i64 = -1;
let TABLE_FULL: i64 = -2;

struct DescriptorBits {
    words: u64[FD_WORDS] = [0; FD_WORDS],
}

fn bits_set(bits: DescriptorBits&, index: i64) {
    if index >= 0 && index < FD_LIMIT {
        bits.words[index >> 6] |= (1 as u64) << (index & 63);
    }
}

fn bits_has(bits: const DescriptorBits&, index: i64) -> bool {
    return index >= 0 && index < FD_LIMIT && (bits.words[index >> 6] & ((1 as u64) << (index & 63))) != 0;
}

fn bits_any(bits: const DescriptorBits&) -> bool {
    for word in bits.words { if word != 0 { return true; } }
    return false;
}

enum ResourceKind {
    File, Stream, Directory, Input, PipeRead, PipeWrite, TerminalMaster, TerminalSlave,
    EventPoll, WorkspaceFile, WorkspaceDirectory, DeviceDirectory, Character, SignalFd, EventCounter, TimerFd, PidFd,
    HostRoFile, HostRoDir, UnixSocket, MemFd, NetSocket, SshAgentProxy
}

fn is_pipe(kind: ResourceKind) -> bool { return kind == .PipeRead || kind == .PipeWrite; }

fn is_socket(kind: ResourceKind) -> bool { return kind == .UnixSocket || kind == .NetSocket || kind == .SshAgentProxy; }

fn is_terminal(kind: ResourceKind) -> bool { return kind == .TerminalMaster || kind == .TerminalSlave; }

fn is_anonymous(kind: ResourceKind) -> bool {
    return kind == .EventPoll || kind == .SignalFd || kind == .EventCounter || kind == .TimerFd || kind == .PidFd;
}

enum PidFdState { Running, Exited, Reaped }

struct GuestFd {
    value: i64 = -1,
}

struct OpenFileDescription {
    kind: ResourceKind = ResourceKind.File,
    resource: i64 = 0,
    offset: u64 = 0,
    references: i64 = 0,
    status_flags: u64 = 0,
    identity: u64 = 0,
    signal_mask: u64 = 0,
    event_counter: knix_event_counters::Counter = knix_event_counters::Counter {},
    timer_ready: bool = false,
    timer_notifications: u64 = 0,
    pid_state: PidFdState = .Running,
    async_pid: i32 = 0,
    async_ready: u32 = 0,
}

struct DescriptorTable {
    entries: i64[FD_LIMIT] = [-1; FD_LIMIT],
    descriptions: OpenFileDescription[FD_LIMIT] = [OpenFileDescription {}; FD_LIMIT],
    close_on_exec: bool[FD_LIMIT] = [false; FD_LIMIT],
    next_identity: u64 = 1,
    allocation_limit: i64 = DEFAULT_FD_LIMIT,
}

struct DescriptorBindings {
    entries: i64[FD_LIMIT] = [-1; FD_LIMIT],
    close_on_exec: bool[FD_LIMIT] = [false; FD_LIMIT],
}

fn bindings(table: const DescriptorTable&) -> DescriptorBindings {
    return DescriptorBindings { table.entries, table.close_on_exec };
}

fn set_pidfd_state(table: DescriptorTable&, pid: i32, state: PidFdState) {
    for index in FD_LIMIT {
        let file: OpenFileDescription& = table.descriptions[index];
        if file.kind == .PidFd && file.resource == pid { file.pid_state = state; }
    }
}

fn activate_bindings(table: DescriptorTable&, active: const DescriptorBindings&) {
    table.entries = active.entries;
    table.close_on_exec = active.close_on_exec;
}

fn inherit_bindings(table: DescriptorTable&, excluded: i64 = INVALID_FD) -> DescriptorBindings {
    var inherited = bindings(table);
    if excluded >= 0 {
        inherited.entries[excluded] = INVALID_FD;
        inherited.close_on_exec[excluded] = false;
    }
    for index in inherited.entries {
        if index != INVALID_FD { retain_description(table, index); }
    }
    return inherited;
}

fn close_descriptors(table: DescriptorTable&) {
    for index in FD_LIMIT { close_descriptor(table, GuestFd { index }); }
}

fn slot(table: const DescriptorTable&, fd: GuestFd) -> i64 {
    return binding_slot(table.entries, fd);
}

fn slot(bindings: const DescriptorBindings&, fd: GuestFd) -> i64 {
    return binding_slot(bindings.entries, fd);
}

fn binding_slot(entries: const i64[FD_LIMIT]&, fd: GuestFd) -> i64 {
    if fd.value < 0 || fd.value >= FD_LIMIT { return INVALID_FD; }
    return entries[fd.value];
}

fn next_fd(table: const DescriptorTable&, minimum: i64 = 0) -> i64 {
    if minimum < 0 || minimum >= table.allocation_limit { return TABLE_FULL; }
    for i in minimum..table.allocation_limit {
        if table.entries[i] == INVALID_FD { return i; }
    }
    return TABLE_FULL;
}

fn allocate_description(table: DescriptorTable&, kind: ResourceKind, resource: i64, status_flags: u64) -> i64 {
    for i in FD_LIMIT {
        if table.descriptions[i].references == 0 {
            table.descriptions[i] = OpenFileDescription { kind, resource, 0, 1, status_flags, table.next_identity };
            table.next_identity += 1;
            return i;
        }
    }
    return TABLE_FULL;
}

fn install_at(table: DescriptorTable&, fd: GuestFd, kind: ResourceKind, resource: i64,
              close_on_exec: bool = false, status_flags: u64 = 0) -> bool {
    if fd.value < 0 || fd.value >= table.allocation_limit || slot(table, fd) != INVALID_FD { return false; }
    let index = allocate_description(table, kind, resource, status_flags);
    if index < 0 { return false; }
    table.entries[fd.value] = index;
    table.close_on_exec[fd.value] = close_on_exec;
    return true;
}

fn open_resource(table: DescriptorTable&, kind: ResourceKind, resource: i64,
                 close_on_exec: bool = false, status_flags: u64 = 0) -> i64 {
    let number = next_fd(table);
    if number < 0 || !install_at(table, GuestFd { number }, kind, resource, close_on_exec, status_flags) { return TABLE_FULL; }
    return number;
}

fn duplicate(table: DescriptorTable&, fd: GuestFd, minimum: i64 = 0, close_on_exec: bool = false) -> i64 {
    let index = slot(table, fd);
    return duplicate_description(table, index, minimum, close_on_exec);
}

fn duplicate_description(table: DescriptorTable&, index: i64, minimum: i64 = 0, close_on_exec: bool = false) -> i64 {
    if index < 0 || index >= FD_LIMIT || table.descriptions[index].references == 0 ||
       minimum < 0 || minimum >= FD_LIMIT { return INVALID_FD; }
    let number = next_fd(table, minimum);
    if number < 0 { return TABLE_FULL; }
    table.entries[number] = index;
    table.close_on_exec[number] = close_on_exec;
    retain_description(table, index);
    return number;
}

fn duplicate_to_and_release(table: DescriptorTable&, source: GuestFd, target: GuestFd, close_on_exec: bool) -> i64, OpenFileDescription {
    let index = slot(table, source);
    if index == INVALID_FD || target.value < 0 || target.value >= FD_LIMIT { return INVALID_FD, OpenFileDescription {}; }
    if source.value == target.value { return target.value, OpenFileDescription {}; }
    if target.value >= table.allocation_limit { return INVALID_FD, OpenFileDescription {}; }
    let _, released = close_and_release(table, target);
    table.entries[target.value] = index;
    table.close_on_exec[target.value] = close_on_exec;
    retain_description(table, index);
    return target.value, released;
}

fn duplicate_to(table: DescriptorTable&, source: GuestFd, target: GuestFd, close_on_exec: bool) -> i64 {
    let result, _ = duplicate_to_and_release(table, source, target, close_on_exec);
    return result;
}

fn get_close_on_exec(table: const DescriptorTable&, fd: GuestFd) -> bool {
    return slot(table, fd) != INVALID_FD && table.close_on_exec[fd.value];
}

fn set_close_on_exec(table: DescriptorTable&, fd: GuestFd, value: bool) {
    if slot(table, fd) != INVALID_FD { table.close_on_exec[fd.value] = value; }
}

fn close_exec_descriptors(table: DescriptorTable&) {
    for index in FD_LIMIT {
        if table.close_on_exec[index] { close_descriptor(table, GuestFd { index }); }
    }
}

fn describe(table: const DescriptorTable&, fd: GuestFd) -> OpenFileDescription, bool {
    let index = slot(table, fd);
    if index == INVALID_FD { return OpenFileDescription {}, false; }
    return table.descriptions[index], true;
}

fn set_status_flags(table: DescriptorTable&, fd: GuestFd, flags: u64) {
    let index = slot(table, fd);
    if index != INVALID_FD { table.descriptions[index].status_flags = flags; }
}

fn seek(table: DescriptorTable&, fd: GuestFd, offset: u64) -> bool {
    let index = slot(table, fd);
    if index == INVALID_FD || table.descriptions[index].kind == ResourceKind.Stream { return false; }
    table.descriptions[index].offset = offset;
    return true;
}

fn close_and_release(table: DescriptorTable&, fd: GuestFd) -> bool, OpenFileDescription {
    let index = slot(table, fd);
    if index == INVALID_FD { return false, OpenFileDescription {}; }
    let previous = table.descriptions[index];
    table.entries[fd.value] = INVALID_FD;
    table.close_on_exec[fd.value] = false;
    release_description(table, index);
    if previous.references == 1 { return true, previous; }
    return true, OpenFileDescription {};
}

fn close_descriptor(table: DescriptorTable&, fd: GuestFd) -> bool {
    let closed, _ = close_and_release(table, fd);
    return closed;
}

fn retain_description(table: DescriptorTable&, index: i64) {
    table.descriptions[index].references += 1;
}

fn release_description(table: DescriptorTable&, index: i64) {
    table.descriptions[index].references -= 1;
    if table.descriptions[index].references == 0 {
        table.descriptions[index] = OpenFileDescription {};
    }
}
