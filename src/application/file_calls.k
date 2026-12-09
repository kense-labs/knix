import domain.execution.address_space;
import domain.policy.grants;
import domain.resources.descriptor_table;
import domain.resources.file_metadata;
import domain.resources.virtual_files;
import shim.elf64;
import shim.linux_stat;
import shim.linux_statfs;
import shim.linux_x86_64.syscall;

namespace knix_io;

let AT_FDCWD: u64 = 0xffffff9c;
let O_NOCTTY: u64 = 0x100;
let O_NONBLOCK: u64 = 0x800;
let O_CLOEXEC: u64 = 0x80000;
let FSTATAT_FLAGS: u64 = 0x1900;

fn snapshot_filesystem(files: const knix_resources::VirtualFiles&) -> knix_statfs::Statistics {
    let bytes = knix_resources::snapshot_bytes(files).len as u64;
    return knix_statfs::Statistics {
        block_size: knix_execution::PAGE_SIZE,
        blocks: (bytes + knix_execution::PAGE_SIZE - 1) / knix_execution::PAGE_SIZE,
        name_limit: (knix_resources::MAX_PATH - 2) as u64,
        flags: knix_statfs::VALID | knix_statfs::READ_ONLY | knix_statfs::NO_SUID | knix_statfs::NO_DEV,
    };
}

fn install_streams(table: knix_resources::DescriptorTable&, grants: knix_policy::GrantSet) {
    for i in 2 {
        let fd = i + 1;
        if knix_policy::permits_stream(grants, fd as u64) {
            knix_resources::install_at(table, knix_resources::GuestFd { fd }, .Stream, fd, false, 1);
        }
    }
}

fn fd_result(result: i64) -> i64 {
    if result == knix_resources::INVALID_FD { return knix_abi::ERR_BADF; }
    if result == knix_resources::TABLE_FULL { return knix_abi::ERR_MFILE; }
    return result;
}

fn readonly_flags(flags: u64, machine: u16) -> i64 {
    if (flags & 0x243) != 0 { return knix_abi::ERR_ROFS; }
    var largefile: u64 = 0x8000;
    if machine == knix_elf::AARCH64 { largefile = 0x20000; }
    if (flags & ~(O_CLOEXEC | largefile)) != 0 { return knix_abi::ERR_INVAL; }
    return 0;
}

fn rooted_path(directory: u64, path: const u8[:]) -> i64 {
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    if path[0] != 47 && (directory & 0xffffffff) != AT_FDCWD { return knix_abi::ERR_BADF; }
    return 0;
}

fn directory_flag(machine: u16) -> u64 { return if machine == knix_elf::AARCH64 { 0x4000 } else { 0x10000 }; }

fn nofollow_flag(machine: u16) -> u64 { return if machine == knix_elf::AARCH64 { 0x8000 } else { 0x20000 }; }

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

fn stat_description(files: const knix_resources::VirtualFiles&, table: const knix_resources::DescriptorTable&,
                    directory: u64, path: const u8[:], flags: u64) -> knix_resources::OpenFileDescription, i64 {
    if path.len == 0 && (flags & 0x1000) != 0 {
        let fd = directory & 0xffffffff;
        if fd == AT_FDCWD { return knix_resources::OpenFileDescription { kind: .Directory }, 0; }
        let description, found = knix_resources::describe(table, knix_resources::GuestFd { fd as i64 });
        return description, if found { 0 } else { knix_abi::ERR_BADF };
    }
    let entry, status = find_path(files, table, directory, path);
    return knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource }, status;
}

fn metadata(files: const knix_resources::VirtualFiles&, description: knix_resources::OpenFileDescription) -> knix_resources::FileMetadata {
    var file = knix_resources::FileMetadata { inode: knix_resources::inode(description.kind, description.resource), mode: 0x2180 };
    if description.kind == .File {
        file.size = knix_resources::file_size(files, knix_resources::FileId { description.resource }) as u64;
        file.blocks = (file.size + 511) / 512;
        file.mode = 0x8124;
    } else if description.kind == .Directory || description.kind == .DeviceDirectory || description.kind == .HostRoDir { file.mode = 0x416d; }
    else if description.kind == .Character { file.mode = 0x21b6; }
    else if description.kind == .Input { file.mode = 0x1100; }
    else if knix_resources::is_pipe(description.kind) { file.mode = 0x1180; }
    else if description.kind == .UnixSocket { file.mode = 0xc1ff; }
    else if description.kind == .PidFd { file.mode = 0x1c0; }
    else if knix_resources::is_anonymous(description.kind) { file.mode = 0x180; }
    if knix_resources::is_terminal(description.kind) {
        file.special_device = if description.kind == .TerminalMaster { 0x502 }
                              else if description.resource < 0 { 0x500 }
                              else { 0x8800 | (description.resource as u64) };
    }
    if description.kind == .Character { file.special_device = 0x100 | (description.resource as u64); }
    return file;
}

fn encode_stat(files: const knix_resources::VirtualFiles&, description: knix_resources::OpenFileDescription,
               buffer: u8[:], machine: u16) -> i64 {
    return knix_stat::encode_metadata(buffer, machine, metadata(files, description));
}

fn read_directory<Write>(files: const knix_resources::VirtualFiles&, table: knix_resources::DescriptorTable&,
                         fd: knix_resources::GuestFd, description: knix_resources::OpenFileDescription,
                         buffer: u8[:], writable: u64, write: Write) -> i64 {
    if description.kind != .Directory { return knix_abi::ERR_NOTDIR; }
    let directory = knix_resources::DirectoryId { description.resource };
    var offset = description.offset;
    var used: i64 = 0;
    while true {
        let entry, name, next = knix_resources::next_entry(files, directory, offset);
        if entry.resource < 0 { break; }
        let size = knix_stat::directory_record_size(name);
        if size > buffer.len - used {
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
    if write(buffer[..used]) != used { return knix_abi::ERR_FAULT; }
    knix_resources::seek(table, fd, offset);
    return used;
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
