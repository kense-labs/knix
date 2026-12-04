import std;
import application.file_calls;
import application.windows_code;
import application.windows_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.workspace;
import platform.windows_api;
import platform.windows_workspace_transport;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_workspace_files;
namespace protocol = knix_workspace_transport;

let MAPPING_LEASE_LIMIT: i64 = protocol::SHARED_LEASES;

struct MappingLease {
    token: u64 = 0,
    file: u64 = 0,
    slots: u64 = 0,
    pages: u64 = 0,
    offset: u64 = 0,
    writable: bool = false,
}

struct Mount {
    section: u64 = 0,
    sizes: u64 = 0,
    mappings: MappingLease[MAPPING_LEASE_LIMIT] = [MappingLease {}; MAPPING_LEASE_LIMIT],
    link: knix_workspace_transport::Link = knix_workspace_transport::Link {},
    tokens: u64[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
}

fn mounted(kind: knix_resources::ResourceKind) -> bool {
    return kind == .WorkspaceFile || kind == .WorkspaceDirectory;
}

fn installed(mount: const Mount&) -> bool { return mount.link.base != 0; }

fn linux_result(result: i64) -> i64 {
    if result >= 0 { return result; }
    if result == protocol::NOT_FOUND { return knix_abi::ERR_NOENT; }
    if result == protocol::DENIED { return knix_abi::ERR_ACCES; }
    if result == protocol::ALREADY_EXISTS { return knix_abi::ERR_EXIST; }
    if result == protocol::DIFFERENT_DEVICE { return knix_abi::ERR_XDEV; }
    if result == protocol::WRITE_PROTECTED { return knix_abi::ERR_ROFS; }
    if result == protocol::INVALID_REQUEST { return knix_abi::ERR_INVAL; }
    if result == protocol::DISK_FULL { return knix_abi::ERR_NOSPC; }
    if result == protocol::NOT_EMPTY { return knix_abi::ERR_NOTEMPTY; }
    if result == protocol::NAME_TOO_LONG { return knix_abi::ERR_NAMETOOLONG; }
    if result == protocol::NOT_DIRECTORY { return knix_abi::ERR_NOTDIR; }
    if result == protocol::IS_DIRECTORY { return knix_abi::ERR_ISDIR; }
    if result == protocol::REDIRECTED { return knix_abi::ERR_LOOP; }
    if result == protocol::INVALID_HANDLE { return knix_abi::ERR_BADF; }
    if result == protocol::TOO_MANY_HANDLES { return knix_abi::ERR_MFILE; }
    if result == protocol::UNSUPPORTED { return knix_abi::ERR_NOSYS; }
    if result == protocol::NO_MEMORY { return knix_abi::ERR_NOMEM; }
    return knix_abi::ERR_IO;
}

fn command(link: protocol::Link, request: protocol::Request, input: const u8[:] = "") -> protocol::Reply {
    var empty: u8[0] = [];
    return call(link, request, input, empty[..]);
}

fn call(link: protocol::Link, request: protocol::Request, input: const u8[:], output: u8[:]) -> protocol::Reply {
    var reply = protocol::call(link, request, input, output);
    reply.result = linux_result(reply.result);
    return reply;
}

fn lease_index(mount: const Mount&, token: u64) -> i64 {
    if token != 0 {
        for lease, index in mount.mappings {
            if lease.token == token { return index; }
        }
    }
    return -1;
}

fn map_shared(mount: Mount&, file: u64, offset: u64, pages: u64, writable: bool) -> i64 {
    var slot: i64 = 0;
    while slot < mount.mappings.len && mount.mappings[slot].token != 0 { slot += 1; }
    if slot == mount.mappings.len { return knix_abi::ERR_NOMEM; }
    var request = protocol::request(protocol::MAP_SHARED, file);
    request.offset = offset;
    request.count = pages * 4;
    request.flags = if writable { 1 } else { 0 };
    var wire_bytes: u8[protocol::IO_LIMIT] = [0; protocol::IO_LIMIT];
    let length = request.count as i64;
    let reply = call(mount.link, request, "", wire_bytes[..length]);
    if reply.result < 0 { return reply.result; }
    var accepted = false;
    defer {
        if !accepted && reply.inode != 0 {
            command(mount.link, protocol::request(protocol::DROP_MAPPING, reply.inode));
        }
    }
    if reply.result != length || reply.inode == 0 || reply.device == 0 ||
       reply.attributes >= (protocol::SHARED_FILES as u64) { return knix_abi::ERR_IO; }
    if mount.section == 0 { mount.section = reply.device; }
    if mount.section != reply.device { return knix_abi::ERR_IO; }
    if mount.sizes == 0 {
        mount.sizes = knix_win::map_view(mount.section, 2, 0, 0, 0);
        if mount.sizes == 0 { return knix_abi::ERR_NOMEM; }
    }
    let positions = knix_win::heap_alloc(knix_win::heap(), 0, request.count);
    if positions == 0 { return knix_abi::ERR_NOMEM; }
    knix_win::copy_native_bytes(positions, wire_bytes[0], request.count);
    mount.mappings[slot] = MappingLease { reply.inode, reply.attributes, positions, pages, offset, writable };
    accepted = true;
    return reply.inode as i64;
}

fn forget_mapping(mount: Mount&, index: i64) {
    let lease = mount.mappings[index];
    if lease.token == 0 { return; }
    let result = command(mount.link, protocol::request(protocol::DROP_MAPPING, lease.token));
    if result.result < 0 { return; }
    knix_win::heap_free(knix_win::heap(), 0, lease.slots);
    mount.mappings[index] = MappingLease {};
}

fn close_mappings(mount: Mount&) {
    for lease in mount.mappings {
        if lease.slots != 0 { knix_win::heap_free(knix_win::heap(), 0, lease.slots); }
    }
    if mount.sizes != 0 { knix_win::unmap_view(mount.sizes); }
    if mount.section != 0 { knix_win::close_handle(mount.section); }
}

fn read_shared_size(mount: const Mount&, index: u64) -> u64 {
    var size: u64 = 0;
    knix_win::read_native_words(size, mount.sizes + 8 + index * 8, 8);
    return size;
}

fn mapping_epoch(mount: const Mount&) -> u64 {
    var epoch: u64 = 0;
    if mount.sizes != 0 { knix_win::read_native_words(epoch, mount.sizes, 8); }
    return epoch;
}

fn section_offset(lease: MappingLease, page: u64) -> u64 {
    var word: u8[4] = [0; 4];
    knix_win::read_native_bytes(word[0], lease.slots + page * 4, 4);
    let slot = knix_elf::le32(word[..], 0);
    return protocol::SHARED_HEADER + slot * protocol::SHARED_PAGE;
}

fn sync_mapping(mount: const Mount&, token: u64, offset: u64, length: u64, stable: bool) -> i64 {
    var request = protocol::request(protocol::SYNC_MAPPING, token);
    request.target = length;
    request.offset = offset;
    request.flags = if stable { 1 } else { 0 };
    return command(mount.link, request).result;
}

fn resolve(mount: const Mount&, table: const knix_resources::DescriptorTable&, directory: u64,
           path: const u8[:], relative: u8[:]) -> bool, u64, i64 {
    if !installed(mount) || path.len == 0 { return false, 0, 0; }
    var token: u64 = 0;
    var start: i64 = 0;
    if path[0] != 47 && (directory & 0xffffffff) != knix_io::AT_FDCWD {
        let fd = knix_resources::GuestFd { (directory & 0xffffffff) as i64 };
        let about, found = knix_resources::describe(table, fd);
        if !found { return true, 0, knix_abi::ERR_BADF; }
        if about.kind == .WorkspaceDirectory { token = about.resource as u64; }
        else if about.kind != .Directory { return true, 0, knix_abi::ERR_NOTDIR; }
        else if about.resource != 0 { return false, 0, 0; }
    }
    if token == 0 {
        start = knix_workspace::mount_member(path);
        if start < 0 { return false, 0, 0; }
    }
    let length = knix_workspace::normalize(path[start..], relative);
    if length == knix_workspace::INVALID_NAME { return true, token, knix_abi::ERR_INVAL; }
    if length == knix_workspace::OUTSIDE_GRANT { return true, token, knix_abi::ERR_ACCES; }
    if length == knix_workspace::PATH_TOO_LONG { return true, token, knix_abi::ERR_NAMETOOLONG; }
    return true, token, length;
}

fn open_file(mount: Mount&, table: knix_resources::DescriptorTable&, token: u64, path: const u8[:], flags: u64) -> i64 {
    if !knix_workspace_abi::permits_open(flags) { return knix_abi::ERR_INVAL; }
    if knix_resources::next_fd(table) < 0 { return knix_abi::ERR_MFILE; }
    var available = false;
    for description in table.descriptions {
        if description.references == 0 { available = true; break; }
    }
    if !available { return knix_abi::ERR_MFILE; }
    var slot: i64 = 0;
    while slot < mount.tokens.len && mount.tokens[slot] != 0 { slot += 1; }
    if slot == mount.tokens.len { return knix_abi::ERR_MFILE; }
    var request = protocol::request(protocol::OPEN, token);
    request.path_length = path.len as u64;
    request.count = request.path_length;
    let access = flags & knix_workspace_abi::O_ACCMODE;
    request.flags = (if access == 1 { 0 } else { protocol::ACCESS_READ }) |
                    (if access == 0 { 0 } else { protocol::ACCESS_WRITE }) |
                    (if (flags & knix_workspace_abi::O_CREAT) != 0 { protocol::CREATE_FILE } else { 0 }) |
                    (if (flags & knix_workspace_abi::O_EXCL) != 0 { protocol::EXCLUSIVE } else { 0 }) |
                    (if (flags & knix_workspace_abi::O_TRUNC) != 0 { protocol::TRUNCATE } else { 0 }) |
                    (if (flags & knix_workspace_abi::O_DIRECTORY) != 0 { protocol::OPEN_DIRECTORY } else { 0 });
    let reply = command(mount.link, request, path);
    if reply.result < 0 { return reply.result; }
    let kind = if (reply.attributes & protocol::DIRECTORY) != 0 { knix_resources::ResourceKind.WorkspaceDirectory }
               else { knix_resources::ResourceKind.WorkspaceFile };
    let file = knix_resources::open_resource(table, kind, reply.result, (flags & knix_workspace_abi::O_CLOEXEC) != 0,
        flags & ~(knix_workspace_abi::O_CLOEXEC | knix_workspace_abi::O_CREAT | knix_workspace_abi::O_TRUNC | knix_workspace_abi::O_EXCL));
    if file >= 0 { mount.tokens[slot] = reply.result as u64; }
    else { command(mount.link, protocol::request(protocol::CLOSE, reply.result as u64)); }
    return knix_io::fd_result(file);
}

fn reap(mount: Mount&, table: const knix_resources::DescriptorTable&) {
    if !installed(mount) { return; }
    for token, slot in mount.tokens {
        if token == 0 { continue; }
        var live = false;
        for description in table.descriptions {
            if description.references > 0 && mounted(description.kind) && (description.resource as u64) == token {
                live = true;
                break;
            }
        }
        if !live {
            command(mount.link, protocol::request(protocol::CLOSE, token));
            mount.tokens[slot] = 0;
        }
    }
}

fn stat(mount: const Mount&, token: u64, path: const u8[:], by_path: bool, directory: bool) -> protocol::Reply {
    var request = protocol::request(protocol::STAT, token);
    request.flags = if by_path { 1 } else { 0 };
    request.offset = if directory { 1 } else { 0 };
    request.path_length = path.len as u64;
    request.count = request.path_length;
    return command(mount.link, request, path);
}

fn load_mapping(mount: const Mount&, token: u64, offset: u64, length: u64, bytes: u8[>..]&) -> i64 {
    let file = stat(mount, token, "", false, false);
    if file.result < 0 { return file.result; }
    if offset >= file.size { return 0; }
    let wanted = min(length, file.size - offset) as i64;
    bytes.resize(wanted, 0);
    var request = protocol::request(protocol::READ, token);
    var used: i64 = 0;
    while used < wanted {
        let count = min(wanted - used, protocol::IO_LIMIT);
        request.offset = offset + (used as u64);
        request.count = count as u64;
        let reply = call(mount.link, request, "", bytes[used..used + count]);
        if reply.result < 0 { return reply.result; }
        used += reply.result;
        if reply.result < count { break; }
    }
    bytes.resize(used, 0);
    return 0;
}

fn copy_stat(memory: const knix_execution::GuestMemory&, address: u64, stat: protocol::Reply) -> i64 {
    if stat.result < 0 { return stat.result; }
    var buffer: u8[144] = [0; 144];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 144 {
        return knix_abi::ERR_FAULT;
    }
    let mode: u64 = if (stat.attributes & protocol::DIRECTORY) != 0 { 0x41ed }
                    else if (stat.attributes & protocol::READ_ONLY) != 0 { 0x8124 }
                    else { 0x81a4 };
    knix_stat::encode(buffer[..], knix_elf::X86_64, stat.inode, mode, stat.size);
    knix_stat::put_field(buffer[..], 0, stat.device, 8);
    knix_stat::put_field(buffer[..], 16, stat.links, 8);
    knix_win::copy_native_bytes(address, buffer[0], 144);
    return 0;
}

fn path_change(mount: const Mount&, operation: u64, token: u64, path: const u8[:], flags: u64,
               target: u64 = 0, other: const u8[:] = "") -> i64 {
    var request = protocol::request(operation, token);
    request.target = target;
    request.flags = flags;
    request.path_length = path.len as u64;
    request.count = (path.len + other.len) as u64;
    var paths: u8[2 * protocol::MAX_PATH] = [0; 2 * protocol::MAX_PATH];
    for byte, index in path { paths[index] = byte; }
    for byte, index in other { paths[path.len + index] = byte; }
    return command(mount.link, request, paths[..path.len + other.len]).result;
}

fn transfer(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, mount: const Mount&,
            table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd, file: knix_resources::OpenFileDescription,
            operation: u64, address: u64, count: u64, position: u64) -> i64 {
    if file.kind == .WorkspaceDirectory { return knix_abi::ERR_ISDIR; }
    let writing = operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_PWRITE64 || operation == knix_abi::SYS_WRITEV;
    let positioned = operation == knix_abi::SYS_PREAD64 || operation == knix_abi::SYS_PWRITE64;
    let access = file.status_flags & knix_workspace_abi::O_ACCMODE;
    if (writing && access == 0) || (!writing && access == 1) { return knix_abi::ERR_BADF; }
    var request = protocol::request(if writing { protocol::WRITE } else { protocol::READ },
                                          file.resource as u64);
    request.offset = if positioned { position } else { file.offset };
    request.flags = if writing && (file.status_flags & knix_workspace_abi::O_APPEND) != 0 { 1 } else { 0 };
    if request.offset > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
    var buffer: u8[protocol::IO_LIMIT] = [0; protocol::IO_LIMIT];
    var amount = min(count, protocol::IO_LIMIT as u64) as i64;
    var vectors: knix_windows_io::WriteSpan[>..] = [];
    let vectored = operation == knix_abi::SYS_WRITEV || operation == knix_abi::SYS_READV;
    if vectored {
        let loaded = knix_windows_io::load_vectors(memory, code, address, count, vectors);
        if loaded < 0 { return loaded; }
        amount = 0;
        if writing {
            let used, fault = knix_windows_io::copy_spans(memory, code, vectors[..], 0, buffer[..]);
            if used == 0 && fault { return knix_abi::ERR_FAULT; }
            amount = used;
        } else {
            for span in vectors {
                let size = min(span.size, (buffer.len - amount) as u64);
                if size == 0 { continue; }
                let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_WRITE);
                let available = min(writable, size);
                if available == 0 && amount == 0 { return knix_abi::ERR_FAULT; }
                amount += available as i64;
                if available < size || amount == buffer.len { break; }
            }
        }
    } else if amount > 0 {
        let permission = if writing { knix_execution::CAN_READ } else { knix_execution::CAN_WRITE };
        let available = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, permission);
        amount = min(available, amount as u64) as i64;
        if amount == 0 { return knix_abi::ERR_FAULT; }
        if writing { knix_windows_code::read(code, address, buffer[..amount]); }
    }
    if amount == 0 { return 0; }
    request.count = amount as u64;
    let reply = if writing { command(mount.link, request, buffer[..amount]) }
                else { call(mount.link, request, "", buffer[..amount]) };
    if reply.result <= 0 { return reply.result; }
    if reply.result > amount { return knix_abi::ERR_IO; }
    if !writing {
        if !vectored { knix_win::copy_native_bytes(address, buffer[0], reply.result as u64); }
        else {
            var copied: i64 = 0;
            for span in vectors {
                let size = min(span.size, (reply.result - copied) as u64);
                if size == 0 { continue; }
                knix_win::copy_native_bytes(span.address, buffer[copied], size);
                copied += size as i64;
                if copied == reply.result { break; }
            }
        }
    }
    if !positioned { knix_resources::seek(table, fd, reply.size); }
    return reply.result;
}

fn directory_record(memory: const knix_execution::GuestMemory&, address: u64, capacity: u64,
                    inode: u64, cookie: u64, directory: bool, name: const u8[:]) -> i64 {
    let length = knix_stat::directory_record_size(name);
    if (length as u64) > capacity { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < (length as u64) {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let record = bytes[..length];
    knix_stat::encode_dirent64(record, inode, cookie, directory, name);
    knix_win::copy_native_bytes(address, record[0], length as u64);
    return length;
}

fn read_directory(mount: const Mount&, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                  fd: knix_resources::GuestFd, file: knix_resources::OpenFileDescription, address: u64, capacity: u64) -> i64 {
    if file.kind != .WorkspaceDirectory { return knix_abi::ERR_NOTDIR; }
    var request = protocol::request(protocol::DIRECTORY_ENTRY, file.resource as u64);
    var name: u8[1024] = [0; 1024];
    request.count = name.len as u64;
    var cursor = file.offset;
    var used: i64 = 0;
    let limit = min(capacity, protocol::IO_LIMIT as u64);
    while (used as u64) < limit || used == 0 {
        request.offset = cursor;
        let reply = call(mount.link, request, "", name[..]);
        if reply.result < 0 { return if used > 0 { used } else { reply.result }; }
        if reply.result == 0 { return used; }
        if address > 0xffffffffffffffff - (used as u64) { return if used > 0 { used } else { knix_abi::ERR_FAULT }; }
        let inode = if reply.inode == 0 && name[..reply.result] == ".." { knix_resources::inode(.Directory, 0) }
                    else { reply.inode };
        let count = directory_record(memory, address + (used as u64), limit - (used as u64),
                                     inode, reply.size, (reply.attributes & protocol::DIRECTORY) != 0, name[..reply.result]);
        if count < 0 { return if used > 0 { used } else { count }; }
        used += count;
        cursor = reply.size;
        knix_resources::seek(table, fd, cursor);
    }
    return used;
}

fn control(mount: const Mount&, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
           fd: knix_resources::GuestFd, file: knix_resources::OpenFileDescription, operation: u64, arg1: u64, arg2: u64) -> i64 {
    let token = file.resource as u64;
    if operation == knix_abi::SYS_GETDENTS64 {
        return read_directory(mount, memory, table, fd, file, arg1, arg2 & 0xffffffff);
    }
    if operation == knix_abi::SYS_FSTAT {
        return copy_stat(memory, arg1, stat(mount, token, "", false, false));
    }
    if operation == knix_abi::SYS_LSEEK {
        let origin = arg2 & 0xffffffff;
        var size: i64 = 0;
        if origin == 2 {
            if file.kind == .WorkspaceDirectory { return knix_abi::ERR_INVAL; }
            let result = stat(mount, token, "", false, false);
            if result.result < 0 { return result.result; }
            size = result.size as i64;
        }
        return knix_io::seek_file(table, fd, file.offset, size, arg1, origin);
    }
    if operation == knix_abi::SYS_FSYNC || operation == knix_abi::SYS_FDATASYNC {
        return command(mount.link, protocol::request(protocol::SYNC, token)).result;
    }
    if operation == knix_abi::SYS_FTRUNCATE {
        var request = protocol::request(protocol::RESIZE, token);
        request.offset = arg1;
        return command(mount.link, request).result;
    }
    return knix_abi::ERR_NOSYS;
}
