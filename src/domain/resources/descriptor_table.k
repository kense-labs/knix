namespace knix_resources;

let FD_LIMIT: i64 = 64;
let INVALID_FD: i64 = -1;
let TABLE_FULL: i64 = -2;

enum ResourceKind { File, Stream, Directory }

struct GuestFd {
    value: i64 = -1,
}

struct OpenFileDescription {
    kind: ResourceKind = ResourceKind.File,
    resource: i64 = 0,
    offset: u64 = 0,
    references: i64 = 0,
}

struct DescriptorTable {
    entries: i64[64] = [-1; 64],
    descriptions: OpenFileDescription[64] = [OpenFileDescription {}; 64],
}

fn slot(table: const DescriptorTable&, fd: GuestFd) -> i64 {
    if fd.value < 0 || fd.value >= FD_LIMIT { return INVALID_FD; }
    return table.entries[fd.value];
}

fn next_fd(table: const DescriptorTable&) -> i64 {
    for i in FD_LIMIT {
        if table.entries[i] == INVALID_FD { return i; }
    }
    return TABLE_FULL;
}

fn install_at(table: DescriptorTable&, fd: GuestFd, kind: ResourceKind, resource: i64) -> bool {
    if fd.value < 0 || fd.value >= FD_LIMIT || slot(table, fd) != INVALID_FD { return false; }
    for i in FD_LIMIT {
        if table.descriptions[i].references == 0 {
            table.descriptions[i] = OpenFileDescription { kind, resource, 0, 1 };
            table.entries[fd.value] = i;
            return true;
        }
    }
    return false;
}

fn open_resource(table: DescriptorTable&, kind: ResourceKind, resource: i64) -> i64 {
    let number = next_fd(table);
    if number < 0 || !install_at(table, GuestFd { number }, kind, resource) { return TABLE_FULL; }
    return number;
}

fn duplicate(table: DescriptorTable&, fd: GuestFd) -> i64 {
    let index = slot(table, fd);
    if index == INVALID_FD { return INVALID_FD; }
    let number = next_fd(table);
    if number < 0 { return TABLE_FULL; }
    table.entries[number] = index;
    table.descriptions[index].references += 1;
    return number;
}

fn describe(table: const DescriptorTable&, fd: GuestFd) -> OpenFileDescription, bool {
    let index = slot(table, fd);
    if index == INVALID_FD { return OpenFileDescription {}, false; }
    return table.descriptions[index], true;
}

fn seek(table: DescriptorTable&, fd: GuestFd, offset: u64) -> bool {
    let index = slot(table, fd);
    if index == INVALID_FD || table.descriptions[index].kind == ResourceKind.Stream { return false; }
    table.descriptions[index].offset = offset;
    return true;
}

fn close_descriptor(table: DescriptorTable&, fd: GuestFd) -> bool {
    let index = slot(table, fd);
    if index == INVALID_FD { return false; }
    table.entries[fd.value] = INVALID_FD;
    table.descriptions[index].references -= 1;
    if table.descriptions[index].references == 0 {
        table.descriptions[index] = OpenFileDescription {};
    }
    return true;
}
