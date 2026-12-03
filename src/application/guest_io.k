import std;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.grants;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import shim.linux_x86_64.syscall;
import platform.native;

namespace knix_io;

let MAX_IO: u64 = 65536;

fn install_streams(table: knix_resources::DescriptorTable&, grants: knix_policy::GrantSet) {
    for i in 2 {
        let fd = i + 1;
        if knix_policy::permits_stream(grants, fd as u64) {
            knix_resources::install_at(table, knix_resources::GuestFd { fd }, .Stream, fd);
        }
    }
}

fn dispatch(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            table: knix_resources::DescriptorTable&, frame: const u64[:], buffer: u8[:],
            output_left: u64&, deadline: i64) -> i64 {
    let fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
    if frame[0] == knix_abi::SYS_OPENAT {
        return open_at(pid, memory, files, table, frame[1], frame[2], frame[3] & 0xffffffff, buffer);
    }
    if frame[0] == knix_abi::SYS_NEWFSTATAT {
        return stat_at(pid, memory, files, table, frame, buffer);
    }
    if frame[0] == knix_abi::SYS_DUP { return fd_result(knix_resources::duplicate(table, fd)); }
    if frame[0] == knix_abi::SYS_CLOSE {
        if knix_resources::close_descriptor(table, fd) { return 0; }
        return knix_abi::ERR_BADF;
    }
    if frame[0] != knix_abi::SYS_WRITE && frame[0] != knix_abi::SYS_READ &&
       frame[0] != knix_abi::SYS_PREAD64 &&
       frame[0] != knix_abi::SYS_LSEEK && frame[0] != knix_abi::SYS_FSTAT {
        return knix_abi::ERR_NOSYS;
    }

    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if frame[0] == knix_abi::SYS_WRITE {
        if description.kind != .Stream { return knix_abi::ERR_BADF; }
        if frame[3] == 0 { return 0; }
        if output_left == 0 { return knix_abi::ERR_FBIG; }
        let count = min(frame[3], output_left);
        let result = write_stream(pid, memory, description.resource as i32, frame[2], count, buffer, deadline);
        if result > 0 { output_left -= result as u64; }
        return result;
    }
    if frame[0] == knix_abi::SYS_FSTAT {
        return stat_file(pid, memory, files, description, frame[2], buffer);
    }
    if description.kind != .File {
        if frame[0] == knix_abi::SYS_LSEEK || frame[0] == knix_abi::SYS_PREAD64 {
            return knix_abi::ERR_SPIPE;
        }
        return knix_abi::ERR_BADF;
    }
    let id = knix_resources::FileId { description.resource };
    if frame[0] == knix_abi::SYS_LSEEK {
        return seek_file(table, fd, description.offset, knix_resources::file_size(files, id),
                         frame[2], frame[3] & 0xffffffff);
    }
    let count = min(frame[3], MAX_IO) as i64;
    var offset = description.offset;
    if frame[0] == knix_abi::SYS_PREAD64 {
        offset = frame[4];
        if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    let data = knix_resources::file_bytes(files, id, offset, count);
    let transferred = write_memory(pid, memory, frame[2], data);
    if transferred > 0 && frame[0] == knix_abi::SYS_READ {
        knix_resources::seek(table, fd, description.offset + (transferred as u64));
    }
    return transferred;
}

fn fd_result(result: i64) -> i64 {
    if result == knix_resources::INVALID_FD { return knix_abi::ERR_BADF; }
    if result == knix_resources::TABLE_FULL { return knix_abi::ERR_MFILE; }
    return result;
}

fn open_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           table: knix_resources::DescriptorTable&, directory: u64, address: u64, flags: u64, buffer: u8[:]) -> i64 {
    if (flags & 0x243) != 0 { return knix_abi::ERR_ROFS; }
    if (flags & ~0x88000) != 0 { return knix_abi::ERR_INVAL; }

    let length = read_path(pid, memory, address, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let file = find_path(files, directory, buffer[..length]);
    if file < 0 { return file; }
    return fd_result(knix_resources::open_resource(table, .File, file));
}

fn find_path(files: const knix_resources::VirtualFiles&, directory: u64, path: const u8[:]) -> i64 {
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    if path[0] != 47 && (directory & 0xffffffff) != 0xffffff9c {
        return knix_abi::ERR_BADF;
    }
    var key: u8[>..] = [];
    if !knix_resources::path_key(path, key) { return knix_abi::ERR_NOENT; }
    let id = knix_resources::find_file(files, key);
    if id.value < 0 { return knix_abi::ERR_NOENT; }
    return id.value;
}

fn read_path(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, buffer: u8[:]) -> i64 {
    var length: i64 = 0;
    while length < buffer.len {
        let current = address + (length as u64);
        if current < address { return knix_abi::ERR_FAULT; }
        let page_remaining = knix_execution::PAGE_SIZE - current % knix_execution::PAGE_SIZE;
        let span = knix_execution::accessible(memory, knix_execution::GuestAddress { current },
                                                     knix_execution::CAN_READ);
        let chunk = min(min(span, page_remaining), (buffer.len - length) as u64) as i64;
        if chunk == 0 { return knix_abi::ERR_FAULT; }
        let copied = knix_platform::knix_native_read(pid, current, buffer[length..length + chunk]);
        if copied <= 0 { return knix_abi::ERR_FAULT; }
        for i in copied {
            if buffer[length + i] == 0 { return length + i; }
        }
        length += copied;
    }
    return knix_abi::ERR_NAMETOOLONG;
}

fn seek_file(table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
             current: u64, size: i64, delta: u64, origin: u64) -> i64 {
    var base: u64 = 0;
    if origin == 1 { base = current; }
    else if origin == 2 { base = size as u64; }
    else if origin != 0 { return knix_abi::ERR_INVAL; }
    let maximum: u64 = 0x7fffffffffffffff;
    if delta > maximum {
        let magnitude = (~delta) + 1;
        if magnitude > base { return knix_abi::ERR_INVAL; }
        base -= magnitude;
    } else {
        if delta > maximum - base { return knix_abi::ERR_OVERFLOW; }
        base += delta;
    }
    knix_resources::seek(table, fd, base);
    return base as i64;
}

fn put_field(out: u8[:], at: i64, value: u64, width: i64) {
    for i in width { out[at + i] = ((value >> (i * 8)) & 255) as u8; }
}

fn stat_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           table: const knix_resources::DescriptorTable&, frame: const u64[:], buffer: u8[:]) -> i64 {
    let flags = frame[4] & 0xffffffff;
    if (flags & ~0x1900) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, frame[2], buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    if length == 0 && (flags & 0x1000) != 0 {
        let id = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
        let description, found = knix_resources::describe(table, id);
        if !found { return knix_abi::ERR_BADF; }
        return stat_file(pid, memory, files, description, frame[3], buffer);
    }
    let file = find_path(files, frame[1], buffer[..length]);
    if file < 0 { return file; }
    let description = knix_resources::OpenFileDescription { kind: .File, resource: file };
    return stat_file(pid, memory, files, description, frame[3], buffer);
}

fn stat_file(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             description: knix_resources::OpenFileDescription, address: u64, buffer: u8[:]) -> i64 {
    let data = buffer[..144];
    for i in data.len { data[i] = 0; }
    let regular = description.kind == .File;
    var size: u64 = 0;
    if regular {
        size = knix_resources::file_size(files, knix_resources::FileId { description.resource }) as u64;
    }
    put_field(data, 8, (description.resource + 1) as u64, 8);
    put_field(data, 16, 1, 8);
    var mode: u64 = 0x2180;
    if regular { mode = 0x8124; }
    put_field(data, 24, mode, 4);
    put_field(data, 48, size, 8);
    put_field(data, 56, 4096, 8);
    put_field(data, 64, (size + 511) / 512, 8);
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                   knix_execution::CAN_WRITE) < (data.len as u64) {
        return knix_abi::ERR_FAULT;
    }
    if write_memory(pid, memory, address, data) != data.len { return knix_abi::ERR_FAULT; }
    return 0;
}

fn write_memory(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, bytes: const u8[:]) -> i64 {
    if bytes.len == 0 { return 0; }
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                                 knix_execution::CAN_WRITE);
    if span == 0 { return knix_abi::ERR_FAULT; }
    let size = min(span, bytes.len as u64) as i64;
    let count = knix_platform::knix_native_write(pid, address, bytes[..size]);
    if count <= 0 { return knix_abi::ERR_FAULT; }
    return count;
}

fn write_stream(pid: i32, memory: const knix_execution::GuestMemory&, fd: i32,
                address: u64, length: u64, buffer: u8[:], deadline: i64) -> i64 {
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                                 knix_execution::CAN_READ);
    let count = min(length, MAX_IO);
    if count > span { return knix_abi::ERR_FAULT; }
    let transferred = knix_platform::knix_native_read(pid, address, buffer[..(count as i64)]);
    if transferred <= 0 { return knix_abi::ERR_FAULT; }
    return knix_platform::knix_native_stream(fd, buffer[..transferred], deadline);
}
