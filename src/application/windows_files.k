import std;
import application.file_calls;
import application.windows_code;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.windows_api;
import shim.elf64;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_files;

let MAX_IO: u64 = 65536;

fn read_path(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, address: u64, buffer: u8[:]) -> i64 {
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ);
    let length = min(span, buffer.len as u64);
    if length == 0 { return knix_abi::ERR_FAULT; }
    knix_windows_code::read(code, address, buffer[..(length as i64)]);
    for i in length as i64 {
        if buffer[i] == 0 { return i; }
    }
    return if length == (buffer.len as u64) { knix_abi::ERR_NAMETOOLONG } else { knix_abi::ERR_FAULT };
}

fn open_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
           table: knix_resources::DescriptorTable&, directory: u64, address: u64, flags: u64) -> i64 {
    let require_directory = knix_io::directory_flag(knix_elf::X86_64);
    let access = knix_io::readonly_flags((flags & 0xffffffff) & ~(require_directory | knix_io::O_NONBLOCK), knix_elf::X86_64);
    if access < 0 { return access; }
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = read_path(memory, code, address, buffer[..]);
    if length < 0 { return length; }
    let entry, status = knix_io::find_path(files, table, directory, buffer[..length]);
    if status < 0 { return status; }
    if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    return knix_io::fd_result(knix_resources::open_resource(table, entry.kind, entry.resource));
}

fn stat_file(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
             description: knix_resources::OpenFileDescription, address: u64) -> i64 {
    var buffer: u8[144] = [0; 144];
    let count = knix_io::encode_stat(files, description, buffer[..], knix_elf::X86_64) as u64;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < count {
        return knix_abi::ERR_FAULT;
    }
    knix_win::copy_native_bytes(address, buffer[0], count);
    return 0;
}

fn stat_at(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
           table: const knix_resources::DescriptorTable&, directory: u64, path: u64, address: u64, flags: u64) -> i64 {
    let mode = flags & 0xffffffff;
    if (mode & ~knix_io::FSTATAT_FLAGS) != 0 { return knix_abi::ERR_INVAL; }
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let count = read_path(memory, code, path, buffer[..]);
    if count < 0 { return count; }
    let description, status = knix_io::stat_description(files, table, directory, buffer[..count], mode);
    if status < 0 { return status; }
    return stat_file(memory, files, description, address);
}

fn read_file(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&, id: knix_resources::FileId,
             address: u64, length: u64, offset: u64) -> i64 {
    if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    let data = knix_resources::file_bytes(files, id, offset, min(length, MAX_IO) as i64);
    if data.len == 0 { return 0; }
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let copied = min(writable, data.len as u64);
    if copied == 0 { return knix_abi::ERR_FAULT; }
    knix_win::copy_native_bytes(address, data[0], copied);
    return copied as i64;
}

fn read_directory(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                  table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                  description: knix_resources::OpenFileDescription, address: u64, length: u64) -> i64 {
    var buffer: u8[MAX_IO] = [0; MAX_IO];
    let limit = min(length, MAX_IO) as i64;
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let write = fn[address: u64](bytes: const u8[:]) -> i64 {
        knix_win::copy_native_bytes(address, bytes[0], bytes.len as u64);
        return bytes.len;
    };
    return knix_io::read_directory(files, table, fd, description, buffer[..limit], writable, write);
}

fn dispatch(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
             table: knix_resources::DescriptorTable&, operation: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    if operation == knix_abi::SYS_OPEN { return open_at(memory, code, files, table, knix_io::AT_FDCWD, arg0, arg1); }
    if operation == knix_abi::SYS_OPENAT { return open_at(memory, code, files, table, arg0, arg1, arg2); }
    if operation == knix_abi::SYS_NEWFSTATAT { return stat_at(memory, code, files, table, arg0, arg1, arg2, arg3); }
    if operation == knix_abi::SYS_GETCWD {
        // Relative paths in this profile always resolve from the snapshot root.
        let root = "/\0";
        let length = root.len as u64;
        if arg1 < length { return knix_abi::ERR_RANGE; }
        if knix_execution::accessible(memory, knix_execution::GuestAddress { arg0 }, knix_execution::CAN_WRITE) < length {
            return knix_abi::ERR_FAULT;
        }
        knix_win::copy_native_bytes(arg0, root[0], length);
        return root.len;
    }

    let fd = knix_resources::GuestFd { (arg0 & 0xffffffff) as i64 };
    if operation == knix_abi::SYS_CLOSE {
        return if knix_resources::close_descriptor(table, fd) { 0 } else { knix_abi::ERR_BADF };
    }
    if operation == knix_abi::SYS_DUP { return knix_io::fd_result(knix_resources::duplicate(table, fd)); }
    if operation != knix_abi::SYS_FSTAT && operation != knix_abi::SYS_LSEEK &&
       operation != knix_abi::SYS_READ && operation != knix_abi::SYS_PREAD64 &&
       operation != knix_abi::SYS_GETDENTS64 { return knix_abi::ERR_NOSYS; }

    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if operation == knix_abi::SYS_FSTAT { return stat_file(memory, files, description, arg1); }
    if operation == knix_abi::SYS_GETDENTS64 {
        return read_directory(memory, files, table, fd, description, arg1, arg2 & 0xffffffff);
    }
    if description.kind == .Stream {
        return if operation == knix_abi::SYS_READ { knix_abi::ERR_BADF } else { knix_abi::ERR_SPIPE };
    }
    if description.kind == .Directory {
        if operation == knix_abi::SYS_LSEEK {
            return knix_io::seek_file(table, fd, description.offset, knix_resources::directory_end(files), arg1, arg2 & 0xffffffff);
        }
        return knix_abi::ERR_ISDIR;
    }
    let id = knix_resources::FileId { description.resource };
    if operation == knix_abi::SYS_LSEEK {
        return knix_io::seek_file(table, fd, description.offset, knix_resources::file_size(files, id), arg1, arg2 & 0xffffffff);
    }
    let offset = if operation == knix_abi::SYS_READ { description.offset } else { arg3 };
    let result = read_file(memory, files, id, arg1, arg2, offset);
    if operation == knix_abi::SYS_READ && result > 0 { knix_resources::seek(table, fd, offset + (result as u64)); }
    return result;
}
