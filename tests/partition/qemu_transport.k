import knix_core from "../../src";
import knix_core.platform.linux_kernel;

let START: u64 = 1;
let NEXT: u64 = 2;
let REPLY: u64 = 3;
let SET_FS: u64 = 4;
let GET_CONTEXT: u64 = 5;
let ENTER_CONTEXT: u64 = 6;
let GUEST: i32 = 1;
let ERR_IO: i32 = -5;
let ERR_PROTO: i32 = -71;
let ERR_TIMEOUT: i32 = -110;
let CONTEXT_WORDS: i64 = 20;
let FXSAVE_BYTES: u64 = 512;
let CONTEXT_MAILBOX: u64 = 768;

struct Guest {
    mapping: u64 = 0,
    length: i64 = 0,
    deadline: i64 = 0,
    stop: i32 = 0,
    pages_changed: bool = false,
    snapshot_ready: bool = false,
    context: u64 = 0,
}

struct ChannelPoll {
    descriptor: i32 = 0,
    events: i16 = 1,
    ready: i16 = 0,
}

var guest: Guest = Guest {};
var backing: i32 = -1;
var channel: i32 = -1;
var clock_id: i32 = 0;

extern fn knix_test_map(address: u64, length: u64, protection: i32, flags: i32, fd: i32, offset: u64) -> u64;
extern fn knix_test_unmap(address: u64, length: u64) -> i32;
extern fn knix_test_copy(target: u64, source: u64, length: u64);
extern fn knix_test_read(fd: i32, out: u64, length: u64) -> i64;
extern fn knix_test_write(fd: i32, input: const u8&, length: u64) -> i64;
extern fn knix_test_poll(event: ChannelPoll&, count: u32, timeout: i32) -> i32;
extern fn knix_test_errno() -> i32;
extern fn knix_test_clock(id: i32, time: i64&) -> i32;

export fn knix_partition_configure(ram: i32, controller: i32, monotonic: i32) {
    backing = ram;
    channel = controller;
    clock_id = monotonic;
}

export fn knix_native_machine() -> i32 { return 62; }
export fn knix_native_partition() -> i32 { return 1; }

fn monotonic_ms() -> i64 {
    var time: i64[2] = [0; 2];
    if knix_test_clock(clock_id, time[0]) != 0 { return ERR_IO; }
    return time[0] * 1000 + time[1] / 1000000;
}

export fn knix_partition_monotonic_ms() -> i64 { return monotonic_ms(); }

fn exchange(operation: u64, arguments: const u64[:], response: u64[8]&) -> i32 {
    var packet: u64[13] = [0; 13];
    packet[0] = operation;
    for i in arguments.len { packet[i + 1] = arguments[i]; }
    let request = bytes_of(packet);
    if monotonic_ms() >= guest.deadline { return ERR_TIMEOUT; }
    var sent: i64 = 0;
    while sent < request.len {
        let written = knix_test_write(channel, request[sent], (request.len - sent) as u64);
        if written < 0 && knix_test_errno() == 4 { continue; }
        if written <= 0 { return ERR_IO; }
        sent += written;
    }

    let result = bytes_of(response);
    let address = knix_linux_kernel::buffer_address(result);
    var received: i64 = 0;
    while received < result.len {
        let remaining = guest.deadline - monotonic_ms();
        if remaining <= 0 { return ERR_TIMEOUT; }
        var event = ChannelPoll { descriptor: channel };
        let timeout = if remaining > 0x7fffffff { 0x7fffffff } else { remaining as i32 };
        let ready = knix_test_poll(event, 1, timeout);
        if ready < 0 && knix_test_errno() == 4 { continue; }
        if ready == 0 { return ERR_TIMEOUT; }
        if ready < 0 || (event.ready & 1) == 0 { return ERR_IO; }
        let count = knix_test_read(channel, address + (received as u64), (result.len - received) as u64);
        if count < 0 && knix_test_errno() == 4 { continue; }
        if count <= 0 { return ERR_IO; }
        received += count;
    }
    return response[0] as! i32;
}

fn stop(pid: i32) {
    if pid != GUEST || guest.mapping == 0 { return; }
    knix_test_unmap(guest.mapping, guest.length as u64);
    guest = Guest {};
}

export fn knix_native_stop(pid: i32) { stop(pid); }

export fn knix_partition_start(ram: const u8[:], size: i64, registers: const u64[:], deadline: i64) -> i64 {
    if backing < 0 || channel < 0 || registers.len != 12 || size < ram.len || guest.mapping != 0 { return ERR_PROTO; }
    let offset = registers[11];
    let context_bytes = CONTEXT_MAILBOX + (CONTEXT_WORDS as u64) * 8;
    if size < (context_bytes as i64) || offset > (size as u64) - context_bytes { return ERR_PROTO; }
    let mapping = knix_test_map(0, size as u64, 3, 1, backing, registers[0]);
    if mapping == 0xffffffffffffffff { return ERR_IO; }
    knix_test_copy(mapping, knix_linux_kernel::buffer_address(ram), ram.len as u64);
    guest = Guest { mapping: mapping, length: size, deadline: deadline, context: mapping + offset };
    var response: u64[8] = [0; 8];
    let status = exchange(START, registers, response);
    if status < 0 { stop(GUEST); }
    return if status < 0 { status } else { GUEST };
}

export fn knix_native_next(group: i32, pid: i32, deadline: i64, frame: u64[:], delivery: i32, quantum: i32) -> i32 {
    if group != GUEST || pid != GUEST || guest.stop != 0 || frame.len != 7 || delivery != 0 || quantum < 0 {
        return ERR_PROTO;
    }
    guest.deadline = deadline;
    let request: u64[1] = [quantum as u64];
    var response: u64[8] = [0; 8];
    let status = exchange(NEXT, request[..], response);
    if status == 1 || status == 3 || status == 5 {
        for i in frame.len { frame[i] = response[i + 1]; }
        guest.stop = status;
    }
    return status;
}

export fn knix_native_reply(pid: i32, result: i64) -> i32 {
    if pid != GUEST || guest.stop != 1 { return ERR_PROTO; }
    let request: u64[2] = [result as! u64, if guest.pages_changed { 1 } else { 0 }];
    var response: u64[8] = [0; 8];
    let status = exchange(REPLY, request[..], response);
    if status == 0 {
        guest.stop = 0;
        guest.pages_changed = false;
    }
    return status;
}

export fn knix_native_set_fs(pid: i32, address: u64) -> i32 {
    if pid != GUEST || guest.stop != 1 { return ERR_PROTO; }
    let request: u64[1] = [address];
    var response: u64[8] = [0; 8];
    return exchange(SET_FS, request[..], response);
}

export fn knix_partition_memory(pid: i32, change_pages: i32) -> i64 {
    if pid != GUEST || guest.stop == 0 || (change_pages != 0 && guest.stop != 1) { return ERR_PROTO; }
    if change_pages != 0 { guest.pages_changed = true; }
    return guest.length;
}

export fn knix_partition_transfer(pid: i32, offset: i64, out: u8[:], input: const u8[:], writing: i32) -> i32 {
    let length = if writing != 0 { input.len } else { out.len };
    if pid != GUEST || guest.stop == 0 || (writing != 0 && guest.stop != 1 && !guest.snapshot_ready) ||
       offset < 0 || offset > guest.length || length < 0 || length > guest.length - offset { return ERR_PROTO; }
    if length == 0 { return 0; }
    let ram = guest.mapping + (offset as u64);
    if writing != 0 { knix_test_copy(ram, knix_linux_kernel::buffer_address(input), length as u64); }
    else { knix_test_copy(knix_linux_kernel::buffer_address(out), ram, length as u64); }
    return 0;
}

export fn knix_partition_get_context(pid: i32, registers: u64[:], floats: u8[:]) -> i32 {
    if pid != GUEST || guest.stop == 0 || registers.len != CONTEXT_WORDS || (floats.len as u64) != FXSAVE_BYTES {
        return ERR_PROTO;
    }
    var response: u64[8] = [0; 8];
    let status = exchange(GET_CONTEXT, [], response);
    if status < 0 { return status; }
    if guest.stop == 3 || guest.stop == 5 { guest.snapshot_ready = true; }
    knix_test_copy(knix_linux_kernel::buffer_address(bytes_of(registers)), guest.context + CONTEXT_MAILBOX, (CONTEXT_WORDS as u64) * 8);
    knix_test_copy(knix_linux_kernel::buffer_address(floats), guest.context, FXSAVE_BYTES);
    return 0;
}

export fn knix_partition_enter_context(pid: i32, registers: const u64[:], floats: const u8[:]) -> i32 {
    if pid != GUEST || (guest.stop != 1 && !guest.snapshot_ready) || registers.len != CONTEXT_WORDS ||
       (floats.len as u64) != FXSAVE_BYTES { return ERR_PROTO; }
    let frame: u64[5] = [registers[16], 0x23, registers[17], registers[15], 0x1b];
    knix_test_copy(guest.context, knix_linux_kernel::buffer_address(floats), FXSAVE_BYTES);
    knix_test_copy(guest.context + FXSAVE_BYTES, knix_linux_kernel::buffer_address(bytes_of(frame)), 40);
    knix_test_copy(guest.context + CONTEXT_MAILBOX, knix_linux_kernel::buffer_address(bytes_of(registers)), (CONTEXT_WORDS as u64) * 8);
    var response: u64[8] = [0; 8];
    let status = exchange(ENTER_CONTEXT, [], response);
    if status == 0 {
        guest.stop = 0;
        guest.snapshot_ready = false;
        guest.pages_changed = false;
    }
    return status;
}

export fn knix_native_stream(fd: i32, data: const u8[:], deadline: i64) -> i64 {
    if monotonic_ms() >= deadline { return ERR_TIMEOUT; }
    if data.len == 0 { return 0; }
    let count = knix_test_write(fd, data[0], data.len as u64);
    return if count < 0 { ERR_IO } else { count };
}
