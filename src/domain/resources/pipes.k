import domain.resources.descriptor_table;

namespace knix_pipes;

let CAPACITY: i64 = 65536;
let ATOMIC_BYTES: u64 = 4096;

struct PipeBuffer {
    head: i64 = 0,
    size: i64 = 0,
    writes: u64 = 0,
    space_reopened: u64 = 0,
    host_writer: bool = false,
}

root struct Pipes {
    buffers: PipeBuffer[knix_resources::FD_LIMIT] = [PipeBuffer {}; knix_resources::FD_LIMIT],
    storage: u8[>..] = [],
}

fn unused_slot(table: const knix_resources::DescriptorTable&) -> i64 {
    var used: bool[knix_resources::FD_LIMIT] = [false; knix_resources::FD_LIMIT];
    for description in table.descriptions {
        if description.references != 0 && knix_resources::is_pipe(description.kind) {
            used[description.resource] = true;
        }
    }
    for busy, index in used { if !busy { return index; } }
    return -1;
}

fn has_end(table: const knix_resources::DescriptorTable&, pipe: i64, kind: knix_resources::ResourceKind) -> bool {
    for description in table.descriptions {
        if description.references != 0 && description.kind == kind && description.resource == pipe { return true; }
    }
    return false;
}

fn has_writer(pipes: const Pipes&, table: const knix_resources::DescriptorTable&, pipe: i64) -> bool {
    return pipes.buffers[pipe].host_writer || has_end(table, pipe, .PipeWrite);
}

fn reset(pipes: Pipes&, pipe: i64) {
    pipes.buffers[pipe] = PipeBuffer {};
}

fn available(pipes: const Pipes&, pipe: i64) -> i64 { return pipes.buffers[pipe].size; }

fn append(pipes: Pipes&, pipe: i64, bytes: const u8[:]) -> bool {
    if bytes.len > CAPACITY - available(pipes, pipe) { return false; }
    if bytes.len == 0 { return true; }
    let base = pipe * CAPACITY;
    if pipes.storage.len < base + CAPACITY { pipes.storage.resize(base + CAPACITY, 0); }
    let tail = pipes.buffers[pipe].head + pipes.buffers[pipe].size;
    for byte, index in bytes { pipes.storage[base + ((tail + index) % CAPACITY)] = byte; }
    pipes.buffers[pipe].size += bytes.len;
    pipes.buffers[pipe].writes += 1;
    return true;
}

fn take(pipes: Pipes&, pipe: i64, bytes: u8[:]) -> bool {
    if bytes.len > available(pipes, pipe) { return false; }
    let base = pipe * CAPACITY;
    let head = pipes.buffers[pipe].head;
    for index in bytes.len { bytes[index] = pipes.storage[base + ((head + index) % CAPACITY)]; }
    pipes.buffers[pipe].head = (head + bytes.len) % CAPACITY;
    if pipes.buffers[pipe].size == CAPACITY && bytes.len != 0 { pipes.buffers[pipe].space_reopened += 1; }
    pipes.buffers[pipe].size -= bytes.len;
    return true;
}
