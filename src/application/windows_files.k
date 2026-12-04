import std;
import application.file_calls;
import application.windows_code;
import application.windows_io;
import application.windows_terminals;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.resources.descriptor_table;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.virtual_files;
import platform.windows_api;
import shim.elf64;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.terminal;
import shim.x86_64.code_map;

namespace knix_windows_files;

let MAX_IO: u64 = 65536;
let F_DUPFD: u64 = 0;
let F_GETFD: u64 = 1;
let F_SETFD: u64 = 2;
let F_GETFL: u64 = 3;
let F_SETFL: u64 = 4;
let F_DUPFD_CLOEXEC: u64 = 1030;
let F_GETPIPE_SZ: u64 = 1032;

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
           table: knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
           caller: knix_execution::ProcessEntry&, directory: u64, address: u64, flags: u64) -> i64 {
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = read_path(memory, code, address, buffer[..]);
    if length < 0 { return length; }
    let device = knix_windows_terminals::path_device(directory, buffer[..length]);
    if device != knix_tty_abi::OTHER {
        return knix_windows_terminals::open_device(terminals, table, caller, device, flags & 0xffffffff);
    }
    let require_directory = knix_io::directory_flag(knix_elf::X86_64);
    let access = knix_io::readonly_flags((flags & 0xffffffff) & ~(require_directory | knix_io::O_NONBLOCK), knix_elf::X86_64);
    if access < 0 { return access; }
    let entry, status = knix_io::find_path(files, table, directory, buffer[..length]);
    if status < 0 { return status; }
    if (flags & require_directory) != 0 && entry.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    let status_flags = (flags & 0xffffffff) & ~knix_io::O_CLOEXEC;
    return knix_io::fd_result(knix_resources::open_resource(table, entry.kind, entry.resource,
                                                            (flags & knix_io::O_CLOEXEC) != 0, status_flags));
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
           table: const knix_resources::DescriptorTable&, terminals: const knix_terminals::Terminals&,
           directory: u64, path: u64, address: u64, flags: u64) -> i64 {
    let mode = flags & 0xffffffff;
    if (mode & ~knix_io::FSTATAT_FLAGS) != 0 { return knix_abi::ERR_INVAL; }
    var buffer: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let count = read_path(memory, code, path, buffer[..]);
    if count < 0 { return count; }
    let device = knix_windows_terminals::path_device(directory, buffer[..count]);
    if device != knix_tty_abi::OTHER {
        let description, status = knix_windows_terminals::stat_device(terminals, device);
        return if status < 0 { status } else { stat_file(memory, files, description, address) };
    }
    let description, status = knix_io::stat_description(files, table, directory, buffer[..count], mode);
    if status < 0 { return status; }
    return stat_file(memory, files, description, address);
}

fn copy_read(memory: const knix_execution::GuestMemory&, address: u64, data: const u8[:]) -> i64 {
    if data.len == 0 { return 0; }
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let copied = min(writable, data.len as u64);
    if copied == 0 { return knix_abi::ERR_FAULT; }
    knix_win::copy_native_bytes(address, data[0], copied);
    return copied as i64;
}

fn descriptor_control(table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
                      description: knix_resources::OpenFileDescription, command: u64, argument: u64) -> i64 {
    if command == F_GETFD { return if knix_resources::get_close_on_exec(table, fd) { 1 } else { 0 }; }
    if command == F_SETFD {
        knix_resources::set_close_on_exec(table, fd, (argument & 1) != 0);
        return 0;
    }
    if command == F_GETFL { return description.status_flags as i64; }
    if knix_resources::is_pipe(description.kind) || knix_resources::is_terminal(description.kind) {
        if command == F_GETPIPE_SZ && knix_resources::is_pipe(description.kind) { return knix_pipes::CAPACITY; }
        if command == F_SETFL {
            if (argument & ~(knix_io::O_NONBLOCK | 3)) != 0 { return knix_abi::ERR_INVAL; }
            let flags = (description.status_flags & ~knix_io::O_NONBLOCK) | (argument & knix_io::O_NONBLOCK);
            knix_resources::set_status_flags(table, fd, flags);
            return 0;
        }
    }
    if command == F_DUPFD || command == F_DUPFD_CLOEXEC {
        let minimum = (argument & 0xffffffff) as i64;
        if minimum >= knix_resources::FD_LIMIT { return knix_abi::ERR_INVAL; }
        return knix_io::fd_result(knix_resources::duplicate(table, fd, minimum, command == F_DUPFD_CLOEXEC));
    }
    return knix_abi::ERR_INVAL;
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
             input: const u8[:], table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
             terminals: knix_terminals::Terminals&, caller: knix_execution::ProcessEntry&, operation: u64,
             arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    if operation == knix_abi::SYS_OPEN { return open_at(memory, code, files, table, terminals, caller, knix_io::AT_FDCWD, arg0, arg1); }
    if operation == knix_abi::SYS_OPENAT { return open_at(memory, code, files, table, terminals, caller, arg0, arg1, arg2); }
    if operation == knix_abi::SYS_NEWFSTATAT { return stat_at(memory, code, files, table, terminals, arg0, arg1, arg2, arg3); }
    if operation == knix_abi::SYS_PIPE || operation == knix_abi::SYS_PIPE2 {
        let flags = if operation == knix_abi::SYS_PIPE2 { arg1 & 0xffffffff } else { 0 };
        return knix_windows_io::create(memory, table, pipes, arg0, flags);
    }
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
    if operation == knix_abi::SYS_DUP2 || operation == knix_abi::SYS_DUP3 {
        let target = knix_resources::GuestFd { (arg1 & 0xffffffff) as i64 };
        let flags = if operation == knix_abi::SYS_DUP3 { arg2 & 0xffffffff } else { 0 };
        if operation == knix_abi::SYS_DUP3 && (fd.value == target.value || (flags & ~knix_io::O_CLOEXEC) != 0) {
            return knix_abi::ERR_INVAL;
        }
        return knix_io::fd_result(knix_resources::duplicate_to(table, fd, target, flags != 0));
    }
    if operation != knix_abi::SYS_FSTAT && operation != knix_abi::SYS_LSEEK &&
       operation != knix_abi::SYS_READ && operation != knix_abi::SYS_PREAD64 &&
       operation != knix_abi::SYS_GETDENTS64 && operation != knix_abi::SYS_FCNTL { return knix_abi::ERR_NOSYS; }

    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }
    if operation == knix_abi::SYS_FCNTL { return descriptor_control(table, fd, description, arg1 & 0xffffffff, arg2); }
    if operation == knix_abi::SYS_FSTAT { return stat_file(memory, files, description, arg1); }
    if operation == knix_abi::SYS_GETDENTS64 {
        return read_directory(memory, files, table, fd, description, arg1, arg2 & 0xffffffff);
    }
    if description.kind == .EventPoll { return knix_abi::ERR_INVAL; }
    if knix_resources::is_pipe(description.kind) || knix_resources::is_terminal(description.kind) {
        return if operation == knix_abi::SYS_READ { knix_abi::ERR_BADF } else { knix_abi::ERR_SPIPE };
    }
    if description.kind == .Stream {
        return if operation == knix_abi::SYS_READ { knix_abi::ERR_BADF } else { knix_abi::ERR_SPIPE };
    }
    if description.kind == .Input {
        if operation != knix_abi::SYS_READ { return knix_abi::ERR_SPIPE; }
        let start = min(description.offset, input.len as u64) as i64;
        let length = min(min(arg2, MAX_IO), (input.len - start) as u64) as i64;
        let copied = copy_read(memory, arg1, input[start..start + length]);
        if copied > 0 { knix_resources::seek(table, fd, description.offset + (copied as u64)); }
        return copied;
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
    if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    let result = copy_read(memory, arg1, knix_resources::file_bytes(files, id, offset, min(arg2, MAX_IO) as i64));
    if operation == knix_abi::SYS_READ && result > 0 { knix_resources::seek(table, fd, offset + (result as u64)); }
    return result;
}
