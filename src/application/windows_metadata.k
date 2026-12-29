import application.file_calls;
import application.windows_code;
import application.windows_mounts;
import application.windows_parity;
import application.windows_paths;
import application.windows_sockets;
import application.windows_terminals;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.identity;
import domain.resources.descriptor_table;
import domain.resources.file_metadata;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.windows_api;
import platform.windows_workspace_transport;
import platform.windows_workspace_metadata;
import shim.elf64;
import shim.linux_stat;
import shim.linux_statfs;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_file_status;
namespace paths = knix_windows_paths;
namespace workspace = knix_workspace_files;
namespace protocol = knix_workspace_transport;

let UTIME_NOW: u64 = 0x3fffffff;
let UTIME_OMIT: u64 = 0x3ffffffe;
let OWNER_AT_FLAGS = knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW;

struct Query {
    operation: u64 = protocol::STAT,
    directory: u64 = knix_io::AT_FDCWD,
    address: u64 = 0,
    flags: u64 = 0,
    argument: u64 = 0,
    output: u64 = 0,
    descriptor: bool = false,
    extended: bool = false,
    extra: u64 = 0,
}

fn changes_owner(operation: u64) -> bool {
    return operation == knix_abi::SYS_CHOWN || operation == knix_abi::SYS_LCHOWN ||
           operation == knix_abi::SYS_FCHOWN || operation == knix_abi::SYS_FCHOWNAT;
}

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_STAT || operation == knix_abi::SYS_LSTAT || operation == knix_abi::SYS_FSTAT ||
           operation == knix_abi::SYS_STATFS || operation == knix_abi::SYS_FSTATFS ||
           operation == knix_abi::SYS_NEWFSTATAT || operation == knix_abi::SYS_STATX || operation == knix_abi::SYS_ACCESS ||
           operation == knix_abi::SYS_FACCESSAT || operation == knix_abi::SYS_FACCESSAT2 || operation == knix_abi::SYS_CHMOD ||
           operation == knix_abi::SYS_FCHMOD || operation == knix_abi::SYS_FCHMODAT || operation == knix_abi::SYS_FCHMODAT2 ||
           operation == knix_abi::SYS_UTIMENSAT || operation == knix_abi::SYS_UTIME || operation == knix_abi::SYS_UTIMES ||
           operation == knix_abi::SYS_FUTIMESAT || changes_owner(operation);
}

fn decode(operation: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> Query, i64 {
    var query = Query {};
    if operation == knix_abi::SYS_STATFS || operation == knix_abi::SYS_FSTATFS {
        query.operation = protocol::STAT_FILESYSTEM;
        query.address = a;
        query.directory = if operation == knix_abi::SYS_FSTATFS { a } else { knix_io::AT_FDCWD };
        query.descriptor = operation == knix_abi::SYS_FSTATFS;
        query.output = b;
    } else if operation == knix_abi::SYS_STAT || operation == knix_abi::SYS_LSTAT {
        query.address = a;
        query.output = b;
        if operation == knix_abi::SYS_LSTAT { query.flags = knix_stat::AT_SYMLINK_NOFOLLOW; }
    } else if operation == knix_abi::SYS_FSTAT || operation == knix_abi::SYS_FCHMOD {
        query.directory = a;
        query.descriptor = true;
        if operation == knix_abi::SYS_FSTAT { query.output = b; }
        else {
            query.operation = protocol::SET_MODE;
            query.argument = b & 0xfff;
        }
    } else if operation == knix_abi::SYS_NEWFSTATAT {
        query.directory = a;
        query.address = b;
        query.flags = d & 0xffffffff;
        query.output = c;
        if (query.flags & ~knix_io::FSTATAT_FLAGS) != 0 { return query, knix_abi::ERR_INVAL; }
    } else if operation == knix_abi::SYS_STATX {
        query.directory = a;
        query.address = b;
        query.flags = c & 0xffffffff;
        query.output = e;
        query.extended = true;
        query.extra = d & knix_stat::STATX_MNT_ID;
        if (query.flags & ~(knix_io::FSTATAT_FLAGS | knix_stat::AT_STATX_SYNC)) != 0 ||
           (query.flags & knix_stat::AT_STATX_SYNC) == knix_stat::AT_STATX_SYNC || (d & knix_stat::STATX_RESERVED) != 0 {
            return query, knix_abi::ERR_INVAL;
        }
    } else if operation == knix_abi::SYS_ACCESS || operation == knix_abi::SYS_FACCESSAT || operation == knix_abi::SYS_FACCESSAT2 {
        query.operation = protocol::ACCESS;
        let at = operation != knix_abi::SYS_ACCESS;
        query.directory = if at { a } else { knix_io::AT_FDCWD };
        query.address = if at { b } else { a };
        query.argument = (if at { c } else { b }) & 0xffffffff;
        query.flags = if operation == knix_abi::SYS_FACCESSAT2 { d & 0xffffffff } else { 0 };
        if query.argument > 7 || (query.flags & ~(knix_stat::AT_EACCESS | knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW)) != 0 {
            return query, knix_abi::ERR_INVAL;
        }
    } else if changes_owner(operation) {
        query.operation = protocol::SET_OWNER;
        let at = operation == knix_abi::SYS_FCHOWNAT;
        query.descriptor = operation == knix_abi::SYS_FCHOWN;
        query.directory = if at || query.descriptor { a } else { knix_io::AT_FDCWD };
        query.address = if at { b } else { a };
        query.flags = if at { e & 0xffffffff }
                      else if operation == knix_abi::SYS_LCHOWN { knix_stat::AT_SYMLINK_NOFOLLOW } else { 0 };
        if (query.flags & ~OWNER_AT_FLAGS) != 0 { return query, knix_abi::ERR_INVAL; }
        let uid = (if at { c } else { b }) & 0xffffffff;
        let gid = (if at { d } else { c }) & 0xffffffff;
        query.argument = protocol::owners(uid as u32, gid as u32);
    } else if operation == knix_abi::SYS_UTIMENSAT || operation == knix_abi::SYS_FUTIMESAT ||
              operation == knix_abi::SYS_UTIME || operation == knix_abi::SYS_UTIMES {
        query.operation = protocol::SET_TIMES;
        let at = operation == knix_abi::SYS_UTIMENSAT || operation == knix_abi::SYS_FUTIMESAT;
        query.directory = if at { a } else { knix_io::AT_FDCWD };
        query.address = if at { b } else { a };
        query.argument = if at { c } else { b };
        query.flags = if operation == knix_abi::SYS_UTIMENSAT { d & 0xffffffff } else { 0 };
        query.descriptor = query.address == 0 && (query.directory & 0xffffffff) != knix_io::AT_FDCWD;
    } else {
        query.operation = protocol::SET_MODE;
        let at = operation != knix_abi::SYS_CHMOD;
        query.directory = if at { a } else { knix_io::AT_FDCWD };
        query.address = if at { b } else { a };
        query.argument = (if at { c } else { b }) & 0xfff;
        query.flags = if operation == knix_abi::SYS_FCHMODAT2 { d & 0xffffffff } else { 0 };
        if (query.flags & ~(knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW)) != 0 {
            return query, knix_abi::ERR_INVAL;
        }
    }
    return query, 0;
}

fn timestamp(seconds: u64, fraction: u64, nanosecond_input: bool) -> u64, i64 {
    if nanosecond_input {
        if fraction == UTIME_NOW { return protocol::TIME_NOW, 0; }
        if fraction == UTIME_OMIT { return protocol::TIME_UNCHANGED, 0; }
    }
    let limit: u64 = if nanosecond_input { 1000000000 } else { 1000000 };
    if fraction >= limit { return 0, knix_abi::ERR_INVAL; }
    let nanos = if nanosecond_input { fraction } else { fraction * 1000 };
    let ticks = knix_windows_metadata::unix_to_filetime(seconds as! i64, nanos);
    return ticks, if ticks == 0 { knix_abi::ERR_OVERFLOW } else { 0 };
}

fn timestamps(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, operation: u64,
              address: u64) -> u64, u64, i64 {
    if address == 0 { return protocol::TIME_NOW, protocol::TIME_NOW, 0; }
    let split = if operation == knix_abi::SYS_UTIME { 8 } else { 16 };
    var bytes: u8[32] = [0; 32];
    let size = split * 2;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < (size as u64) {
        return 0, 0, knix_abi::ERR_FAULT;
    }
    knix_windows_code::read(code, address, bytes[..size]);
    let nanosecond_input = operation == knix_abi::SYS_UTIMENSAT;
    let first_fraction = if split == 8 { 0 } else { knix_elf::le64(bytes[..], 8) };
    let second_fraction = if split == 8 { 0 } else { knix_elf::le64(bytes[..], 24) };
    let accessed, access_status = timestamp(knix_elf::le64(bytes[..], 0), first_fraction, nanosecond_input);
    if access_status < 0 { return 0, 0, access_status; }
    let modified, modified_status = timestamp(knix_elf::le64(bytes[..], split), second_fraction, nanosecond_input);
    return accessed, modified, modified_status;
}

fn virtual_metadata(files: const knix_resources::VirtualFiles&, entry: knix_resources::PathEntry) -> knix_resources::FileMetadata {
    var result = knix_io::metadata(files, knix_resources::OpenFileDescription { kind: entry.kind, resource: entry.resource });
    result.device = knix_windows_mounts::device(files, entry);
    if paths::is_directory(entry.kind) || entry.kind == .File || entry.kind == .Character || knix_resources::is_terminal(entry.kind) {
        result.mount_id = result.device + 1;
    }
    if entry.kind == .File {
        let image = knix_resources::file_bytes(files, knix_resources::FileId { entry.resource }, 0, result.size as i64);
        if image.len < knix_elf::ELF_HEADER_SIZE || image[..4] != "\x7fELF" { return result; }
        var plan = knix_execution::LoadPlan {};
        if knix_elf::plan_load(image, plan) == 0 && knix_elf::le16(image, 18) == knix_elf::X86_64 {
            result.mode |= 0x49;
        }
    } else if !paths::is_directory(entry.kind) && entry.kind != .Character && !knix_resources::is_anonymous(entry.kind) {
        result.uid = knix_policy::GUEST_UID;
        result.gid = knix_policy::GUEST_GID;
    }
    return result;
}

fn virtual_filesystem(files: const knix_resources::VirtualFiles&, entry: knix_resources::PathEntry) -> knix_statfs::Statistics {
    let device = knix_windows_mounts::device(files, entry);
    let virtual_flags = knix_statfs::VALID | knix_statfs::READ_ONLY | knix_statfs::NO_SUID | knix_statfs::NO_EXEC;
    if device == knix_windows_mounts::PROC_DEVICE {
        return knix_statfs::Statistics { magic: knix_statfs::PROC, flags: virtual_flags | knix_statfs::NO_DEV };
    }
    if entry.kind == .File || entry.kind == .Directory || entry.kind == .HostRoDir { return knix_io::snapshot_filesystem(files); }
    if device == knix_windows_mounts::PTS_DEVICE { return knix_statfs::Statistics { magic: knix_statfs::DEVPTS, flags: virtual_flags }; }
    if device == knix_windows_mounts::DEV_DEVICE { return knix_statfs::Statistics { magic: knix_statfs::TMPFS, flags: virtual_flags }; }
    if entry.kind == .PidFd { return knix_statfs::Statistics { magic: knix_statfs::PIDFS }; }
    if entry.kind == .UnixSocket { return knix_statfs::Statistics { magic: knix_statfs::SOCKFS }; }
    let magic = if knix_resources::is_anonymous(entry.kind) { knix_statfs::ANON_INODE_FS } else { knix_statfs::PIPEFS };
    return knix_statfs::Statistics { magic: magic };
}

fn filesystem_status(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
                     terminals: const knix_terminals::Terminals&, sockets: const knix_unix_sockets::UnixSockets&,
                     mount: const workspace::Mount&,
                     location: paths::Location, path: const u8[:], by_path: bool, output: u64) -> i64 {
    let entry = location.entry;
    var stats = knix_statfs::Statistics {};
    if entry.kind == .MemFd {
        stats = knix_windows_parity::memfd_statfs();
    } else if workspace::mounted(entry.kind) {
        var volume, status = workspace::volume(mount, entry.resource as u64, path, by_path, location.require_directory);
        if status == knix_abi::ERR_NOENT && by_path && !location.require_directory && sockets.bound_pathname_count > 0 {
            var canon: u8[>..] = [];
            if knix_windows_sockets::canonical_workspace_path(mount, entry.resource as u64, path, canon) &&
               knix_unix_sockets::find_bound_pathname(sockets, canon[..]) >= 0 {
                let pvol, pst = workspace::volume(mount, entry.resource as u64, "", true, true);
                volume = pvol;
                status = pst;
            }
        }
        if status < 0 { return status; }
        let magic = if volume.kind == protocol::VOLUME_NTFS { knix_statfs::NTFS }
                    else if volume.kind == protocol::VOLUME_FAT { knix_statfs::MSDOS }
                    else if volume.kind == protocol::VOLUME_EXFAT { knix_statfs::EXFAT } else { 0 };
        let ro_mount = workspace::is_ro_token(mount, entry.resource as u64);
        let flags = knix_statfs::VALID | knix_statfs::NO_SUID | knix_statfs::NO_DEV |
                    (if ro_mount { knix_statfs::READ_ONLY } else { knix_statfs::NO_EXEC });
        stats = knix_statfs::Statistics {
            magic: magic, block_size: volume.allocation_unit, blocks: volume.blocks, free: volume.free,
            available: volume.available, identity: volume.identity, name_limit: volume.name_limit,
            flags: flags | (if volume.read_only { knix_statfs::READ_ONLY } else { 0 }),
        };
    } else {
        if entry.kind == .File && entry.resource < 0 { return knix_abi::ERR_NOENT; }
        if by_path && knix_resources::is_terminal(entry.kind) {
            let _, status = knix_windows_terminals::stat_device(terminals, entry.resource);
            if status < 0 { return status; }
        }
        stats = virtual_filesystem(files, entry);
    }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { output }, knix_execution::CAN_WRITE) < (knix_statfs::BYTES as u64) {
        return knix_abi::ERR_FAULT;
    }
    var data: u8[knix_statfs::BYTES] = [0; knix_statfs::BYTES];
    knix_statfs::encode(data[..], stats);
    knix_win::copy_native_bytes(output, data[0], data.len);
    return 0;
}

fn operate(memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
           terminals: const knix_terminals::Terminals&, sockets: const knix_unix_sockets::UnixSockets&,
           mount: const workspace::Mount&, memfds: const knix_windows_parity::MemFds&, query: Query,
           location: paths::Location, path: const u8[:], by_path: bool) -> i64 {
    if query.operation == protocol::STAT_FILESYSTEM {
        return filesystem_status(memory, files, terminals, sockets, mount, location, path, by_path, query.output);
    }
    let entry = location.entry;
    var file = knix_resources::FileMetadata {};
    if entry.kind == .MemFd {
        if query.operation == protocol::SET_MODE || query.operation == protocol::SET_TIMES ||
           query.operation == protocol::SET_OWNER { return 0; }
        file = knix_windows_parity::memfd_metadata(memfds, entry.resource, mount.identity.uid, mount.identity.gid);
    } else if workspace::mounted(entry.kind) {
        // A colon is valid in a Linux name but cannot name a projected
        // directory entry. Never pass it to NT as an alternate data stream.
        if by_path && (query.operation == protocol::STAT || query.operation == protocol::ACCESS) {
            for byte in path { if byte == 58 { return knix_abi::ERR_NOENT; } }
        }
        let native = workspace::query(mount, query.operation, entry.resource as u64, path, by_path,
                                      location.require_directory, query.argument, query.extra);
        if native.result == knix_abi::ERR_NOENT && by_path && !location.require_directory &&
           sockets.bound_pathname_count > 0 {
            var canon: u8[>..] = [];
            if knix_windows_sockets::canonical_workspace_path(mount, entry.resource as u64, path, canon) {
                let sid = knix_unix_sockets::find_bound_pathname(sockets, canon[..]);
                if sid >= 0 {
                    if query.operation == protocol::SET_MODE || query.operation == protocol::SET_TIMES ||
                       query.operation == protocol::SET_OWNER { return 0; }
                    file = knix_resources::FileMetadata {
                        inode: knix_resources::inode(.UnixSocket, sid),
                        mode: 0xc1ff,
                        links: 1,
                        uid: mount.identity.uid,
                        gid: mount.identity.gid,
                        block_size: 4096,
                    };
                    if query.operation == protocol::ACCESS {
                        return if knix_resources::can_access(file, mount.identity.uid, mount.identity.gid, query.argument as u32) {
                            0
                        } else { knix_abi::ERR_ACCES };
                    }
                } else { return native.result; }
            } else { return native.result; }
        } else if native.result < 0 || query.operation != protocol::STAT {
            return native.result;
        } else {
            file = workspace::file_metadata(native);
            file.mount_id = knix_windows_mounts::WORK_ID + ((native.attributes >> 16) & 0xff);
        }
    } else {
        if by_path && knix_resources::is_terminal(entry.kind) {
            let _, status = knix_windows_terminals::stat_device(terminals, entry.resource);
            if status < 0 { return status; }
        } else if entry.resource < 0 { return knix_abi::ERR_NOENT; }
        if query.operation == protocol::SET_MODE || query.operation == protocol::SET_TIMES ||
           query.operation == protocol::SET_OWNER { return knix_abi::ERR_ROFS; }
        file = virtual_metadata(files, entry);
        if query.operation == protocol::ACCESS {
            if (query.argument & 2) != 0 && (entry.kind == .File || paths::is_directory(entry.kind)) { return knix_abi::ERR_ROFS; }
            return if knix_resources::can_access(file, mount.identity.uid, mount.identity.gid, query.argument as u32) {
                0
            } else { knix_abi::ERR_ACCES };
        }
    }
    var buffer: u8[knix_stat::STATX_BYTES] = [0; knix_stat::STATX_BYTES];
    var written = buffer.len;
    if query.extended {
        if query.extra == 0 { file.mount_id = 0; }
        knix_stat::encode_statx(buffer[..], file);
    }
    else { written = knix_stat::encode_metadata(buffer[..], knix_elf::X86_64, file); }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { query.output }, knix_execution::CAN_WRITE) < (written as u64) {
        return knix_abi::ERR_FAULT;
    }
    knix_win::copy_native_bytes(query.output, buffer[0], written as u64);
    return 0;
}

fn dispatch(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
             table: const knix_resources::DescriptorTable&, terminals: const knix_terminals::Terminals&,
             sockets: const knix_unix_sockets::UnixSockets&,
             mount: const workspace::Mount&, memfds: const knix_windows_parity::MemFds&,
             cwd: knix_resources::PathEntry, operation: u64,
             a: u64, b: u64, c: u64, d: u64, e: u64) -> i64 {
    let decoded, status = decode(operation, a, b, c, d, e);
    if status < 0 { return status; }
    var query = decoded;
    if query.operation == protocol::SET_TIMES {
        let accessed, modified, failure = timestamps(memory, code, operation, query.argument);
        if failure < 0 { return failure; }
        if accessed == protocol::TIME_UNCHANGED && modified == protocol::TIME_UNCHANGED { return 0; }
        if (query.flags & ~(knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW)) != 0 ||
           (query.descriptor && query.flags != 0) { return knix_abi::ERR_INVAL; }
        query.argument = accessed;
        query.extra = modified;
    }
    var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let empty = (query.flags & knix_stat::AT_EMPTY_PATH) != 0;
    let length = if query.descriptor || (empty && query.address == 0) { 0 }
                 else { paths::read_path(memory, code, query.address, path[..]) };
    if length < 0 { return length; }
    let directory = query.directory & 0xffffffff;
    if query.descriptor || (length == 0 && empty && directory != knix_io::AT_FDCWD) {
        let description, found = knix_resources::describe(table, knix_resources::GuestFd { directory as i64 });
        if !found { return knix_abi::ERR_BADF; }
        if query.descriptor && query.operation != protocol::STAT && query.operation != protocol::STAT_FILESYSTEM &&
           (description.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
        let entry = knix_resources::PathEntry { description.kind, description.resource };
        return operate(memory, files, terminals, sockets, mount, memfds, query, paths::Location { entry: entry }, "", false);
    }
    var location = paths::Location { entry: cwd };
    if length != 0 || !empty {
        let policy: paths::FinalComponent = if (query.flags & knix_stat::AT_SYMLINK_NOFOLLOW) != 0 { .FollowIfDirectory } else { .Follow };
        let resolved, problem = paths::locate(files, mount, table, cwd, directory, path[..], length, policy);
        if problem < 0 { return problem; }
        location = resolved;
    }
    defer workspace::close_directory(mount, location.owned);
    return operate(memory, files, terminals, sockets, mount, memfds, query, location, path[location.start..location.end], true);
}
