import std;
import application.file_calls;
import application.guest_memory;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import platform.native;

namespace knix_io;

let MAX_IO: u64 = 65536;

fn dispatch(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            table: knix_resources::DescriptorTable&, frame: const u64[:], buffer: u8[:],
            output_left: u64&, deadline: i64, machine: u16) -> i64 {
    let fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
    if frame[0] == knix_abi::SYS_OPEN {
        return open_at(pid, memory, files, table, AT_FDCWD, frame[1], frame[2] & 0xffffffff, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_OPENAT {
        return open_at(pid, memory, files, table, frame[1], frame[2], frame[3] & 0xffffffff, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_NEWFSTATAT {
        return stat_at(pid, memory, files, table, frame, buffer, machine);
    }
    if frame[0] == knix_abi::SYS_DUP { return fd_result(knix_resources::duplicate(table, fd)); }
    if frame[0] == knix_abi::SYS_CLOSE {
        if knix_resources::close_descriptor(table, fd) { return 0; }
        return knix_abi::ERR_BADF;
    }
    if frame[0] != knix_abi::SYS_WRITE && frame[0] != knix_abi::SYS_READ &&
       frame[0] != knix_abi::SYS_PREAD64 && frame[0] != knix_abi::SYS_GETDENTS64 &&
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
        return stat_file(pid, memory, files, description, frame[2], buffer, machine);
    }
    if frame[0] == knix_abi::SYS_GETDENTS64 {
        if description.kind != .Directory { return knix_abi::ERR_NOTDIR; }
        return read_directory(pid, memory, files, table, fd, description, frame[2], frame[3] & 0xffffffff, buffer);
    }
    if description.kind == .Directory {
        if frame[0] == knix_abi::SYS_LSEEK {
            return seek_file(table, fd, description.offset, knix_resources::directory_end(files),
                             frame[2], frame[3] & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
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

fn open_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           table: knix_resources::DescriptorTable&, directory: u64, address: u64, flags: u64, buffer: u8[:],
           machine: u16) -> i64 {
    let require_directory = directory_flag(machine);
    let access = readonly_flags(flags & ~(require_directory | O_NONBLOCK), machine);
    if access < 0 { return access; }

    let length = read_path(pid, memory, address, buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    let entry, status = find_path(files, table, directory, buffer[..length]);
    if status < 0 { return status; }
    if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    return fd_result(knix_resources::open_resource(table, entry.kind, entry.resource));
}

fn find_path(files: const knix_resources::VirtualFiles&, table: const knix_resources::DescriptorTable&,
             directory: u64, path: const u8[:]) -> knix_resources::PathEntry, i64 {
    if path.len == 0 { return knix_resources::PathEntry {}, knix_abi::ERR_NOENT; }
    var base = knix_resources::DirectoryId {};
    if path[0] != 47 && (directory & 0xffffffff) != AT_FDCWD {
        let fd = knix_resources::GuestFd { (directory & 0xffffffff) as i64 };
        let description, found = knix_resources::describe(table, fd);
        if !found { return knix_resources::PathEntry {}, knix_abi::ERR_BADF; }
        if description.kind != .Directory { return knix_resources::PathEntry {}, knix_abi::ERR_NOTDIR; }
        base.value = description.resource;
    }
    let entry, status = knix_resources::resolve_path(files, base, path);
    if status == .Missing { return entry, knix_abi::ERR_NOENT; }
    if status == .NotDirectory { return entry, knix_abi::ERR_NOTDIR; }
    return entry, 0;
}

fn read_directory(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                   table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                   description: knix_resources::OpenFileDescription, address: u64, length: u64, buffer: u8[:]) -> i64 {
    let limit = min(length, buffer.len as u64) as i64;
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let directory = knix_resources::DirectoryId { description.resource };
    var offset = description.offset;
    var used: i64 = 0;
    while true {
        let entry, name, next = knix_resources::next_entry(files, directory, offset);
        if entry.resource < 0 { break; }
        let size = knix_stat::directory_record_size(name);
        if size > limit - used {
            if used == 0 { return knix_abi::ERR_INVAL; }
            break;
        }
        if ((used + size) as u64) > writable {
            if used == 0 { return knix_abi::ERR_FAULT; }
            break;
        }
        let inode = knix_resources::inode(entry.kind, entry.resource);
        knix_stat::encode_dirent64(buffer[used..used + size], inode, next, entry.kind == .Directory, name);
        used += size;
        offset = next;
    }
    if used == 0 { return 0; }
    if knix_memory::write(pid, address, buffer[..used]) != used { return knix_abi::ERR_FAULT; }
    knix_resources::seek(table, fd, offset);
    return used;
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
        let copied = knix_memory::read(pid, current, buffer[length..length + chunk]);
        if copied <= 0 { return knix_abi::ERR_FAULT; }
        for i in copied {
            if buffer[length + i] == 0 { return length + i; }
        }
        length += copied;
    }
    return knix_abi::ERR_NAMETOOLONG;
}

fn stat_at(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           table: const knix_resources::DescriptorTable&, frame: const u64[:], buffer: u8[:], machine: u16) -> i64 {
    let flags = frame[4] & 0xffffffff;
    if (flags & ~0x1900) != 0 { return knix_abi::ERR_INVAL; }
    let length = read_path(pid, memory, frame[2], buffer[..knix_resources::MAX_PATH]);
    if length < 0 { return length; }
    if length == 0 && (flags & 0x1000) != 0 {
        if (frame[1] & 0xffffffff) == AT_FDCWD {
            return stat_file(pid, memory, files, knix_resources::OpenFileDescription { kind: .Directory },
                             frame[3], buffer, machine);
        }
        let id = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
        let description, found = knix_resources::describe(table, id);
        if !found { return knix_abi::ERR_BADF; }
        return stat_file(pid, memory, files, description, frame[3], buffer, machine);
    }
    let entry, status = find_path(files, table, frame[1], buffer[..length]);
    if status < 0 { return status; }
    let description = knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource };
    return stat_file(pid, memory, files, description, frame[3], buffer, machine);
}

fn stat_file(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             description: knix_resources::OpenFileDescription, address: u64, buffer: u8[:], machine: u16) -> i64 {
    let regular = description.kind == .File;
    var size: u64 = 0;
    if regular {
        size = knix_resources::file_size(files, knix_resources::FileId { description.resource }) as u64;
    }
    var mode: u64 = 0x2180;
    if regular { mode = 0x8124; }
    else if description.kind == .Directory { mode = 0x416d; }
    let inode = knix_resources::inode(description.kind, description.resource);
    let count = knix_stat::encode(buffer, machine, inode, mode, size);
    let data = buffer[..count];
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
    let count = knix_memory::write(pid, address, bytes[..size]);
    if count <= 0 { return knix_abi::ERR_FAULT; }
    return count;
}

fn write_stream(pid: i32, memory: const knix_execution::GuestMemory&, fd: i32,
                address: u64, length: u64, buffer: u8[:], deadline: i64) -> i64 {
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                                 knix_execution::CAN_READ);
    let count = min(length, MAX_IO);
    if count > span { return knix_abi::ERR_FAULT; }
    let transferred = knix_memory::read(pid, address, buffer[..(count as i64)]);
    if transferred <= 0 { return knix_abi::ERR_FAULT; }
    return knix_platform::knix_native_stream(fd, buffer[..transferred], deadline);
}
