import std;
import application.file_calls;
import domain.execution.address_space;
import domain.policy.grants;
import domain.resources.descriptor_table;
import domain.resources.virtual_files;
import platform.optee_memory;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_optee_io;

let IO_LIMIT: i64 = 16 * 1024;
let PATH_BYTES: u64 = 4096;

fn accepts_buffer(size: u64, present: bool) -> bool {
    return size <= (IO_LIMIT as u64) && (size == 0 || present);
}

// The secure service serializes invocations. K initializes this state for each run.
var table: knix_resources::DescriptorTable = knix_resources::DescriptorTable {};
var enabled = false;
var input_granted = false;
var written = 0;

fn configure(input: bool, output: bool) {
    if input { knix_resources::install_at(table, knix_resources::GuestFd { 0 }, .File, 0); }
    knix_io::install_streams(table, knix_policy::GrantSet { stdout: output });
    input_granted = input;
    enabled = true;
}

fn output_size() -> i64 { return written; }

fn read_path(address: u64, buffer: u8[:]) -> i64 {
    var offset: i64 = 0;
    while offset < buffer.len {
        let current = address + (offset as u64);
        if current < address { return knix_abi::ERR_FAULT; }
        let remaining = knix_execution::PAGE_SIZE - current % knix_execution::PAGE_SIZE;
        let count = min(remaining as i64, buffer.len - offset);
        if knix_tee_platform::knix_tee_copy_from_guest(current, buffer[offset..offset + count]) != 0 {
            return knix_abi::ERR_FAULT;
        }
        for i in count {
            if buffer[offset + i] == 0 { return offset + i; }
        }
        offset += count;
    }
    return knix_abi::ERR_NAMETOOLONG;
}

fn open_at(directory: u64, address: u64, flags: u64, scratch: u8[:]) -> i64 {
    let access = knix_io::readonly_flags(flags & 0xffffffff, knix_elf::AARCH64);
    if access < 0 { return access; }
    let length = read_path(address, scratch);
    if length < 0 { return length; }
    let path = scratch[..length];
    let rooted = knix_io::rooted_path(directory, path);
    if rooted < 0 { return rooted; }
    var path_key: u8[6] = [0; 6];
    let key_size = knix_resources::path_key_into(path, path_key[..]);
    if !input_granted || path_key[..key_size] != "/input" { return knix_abi::ERR_NOENT; }
    return knix_io::fd_result(knix_resources::open_resource(table, .File, 0));
}

fn stat(description: knix_resources::OpenFileDescription, address: u64, input_size: i64) -> i64 {
    var data: u8[144] = [0; 144];
    let regular = description.kind == .File;
    var mode: u64 = 0x2180;
    var size: u64 = 0;
    if regular {
        mode = 0x8124;
        size = input_size as u64;
    }
    let length = knix_stat::encode(data[..], knix_elf::AARCH64, (description.resource + 1) as u64, mode, size);
    if knix_tee_platform::knix_tee_copy_to_guest(address, data[..length]) != 0 { return knix_abi::ERR_FAULT; }
    return 0;
}

fn dispatch(operation: u64, args: const u64[:], input: const u8[:], output: u8[:], scratch: u8[:]) -> i64 {
    if !enabled { return knix_abi::ERR_NOSYS; }
    if operation == knix_abi::SYS_OPENAT { return open_at(args[0], args[1], args[2], scratch); }
    let fd = knix_resources::GuestFd { (args[0] & 0xffffffff) as i64 };
    if operation == knix_abi::SYS_DUP { return knix_io::fd_result(knix_resources::duplicate(table, fd)); }
    if operation == knix_abi::SYS_CLOSE {
        if knix_resources::close_descriptor(table, fd) { return 0; }
        return knix_abi::ERR_BADF;
    }
    if operation != knix_abi::SYS_READ && operation != knix_abi::SYS_PREAD64 && operation != knix_abi::SYS_LSEEK &&
       operation != knix_abi::SYS_WRITE && operation != knix_abi::SYS_FSTAT { return knix_abi::ERR_NOSYS; }
    let description, found = knix_resources::describe(table, fd);
    if !found { return knix_abi::ERR_BADF; }

    if operation == knix_abi::SYS_FSTAT { return stat(description, args[1], input.len); }
    if operation == knix_abi::SYS_WRITE {
        if description.kind != .Stream { return knix_abi::ERR_BADF; }
        if args[2] == 0 { return 0; }
        let count = min(args[2], (output.len - written) as u64) as i64;
        if count == 0 { return knix_abi::ERR_FBIG; }
        if knix_tee_platform::knix_tee_copy_from_guest(args[1], output[written..written + count]) != 0 {
            return knix_abi::ERR_FAULT;
        }
        written += count;
        return count;
    }
    if description.kind != .File {
        if operation == knix_abi::SYS_LSEEK || operation == knix_abi::SYS_PREAD64 { return knix_abi::ERR_SPIPE; }
        return knix_abi::ERR_BADF;
    }
    if operation == knix_abi::SYS_LSEEK {
        return knix_io::seek_file(table, fd, description.offset, input.len, args[1], args[2] & 0xffffffff);
    }
    var offset = description.offset;
    if operation == knix_abi::SYS_PREAD64 {
        offset = args[3];
        if offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    }
    if offset >= (input.len as u64) || args[2] == 0 { return 0; }
    let start = offset as i64;
    let count = min(args[2], (input.len - start) as u64) as i64;
    if knix_tee_platform::knix_tee_copy_to_guest(args[1], input[start..start + count]) != 0 {
        return knix_abi::ERR_FAULT;
    }
    if operation == knix_abi::SYS_READ { knix_resources::seek(table, fd, offset + (count as u64)); }
    return count;
}
