import std;
import application.file_calls;
import application.windows_code;
import application.windows_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.policy.credentials;
import domain.policy.identity;
import domain.resources.descriptor_table;
import domain.resources.file_metadata;
import domain.resources.ro_mounts;
import domain.resources.workspace;
import platform.windows_api;
import platform.windows_workspace_transport;
import platform.windows_workspace_metadata;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_workspace_files;
namespace protocol = knix_workspace_transport;

let FILE_LIMIT_HIT: i64 = -4098;

struct DirectoryHold {
    token: u64 = 0,
    references: i64 = 0,
}

struct Mount {
    identity: knix_policy::Identity = knix_policy::Identity {},
    synced_owners: u64 = 0xffffffffffffffff,
    synced_group_generation: u64 = 0xffffffffffffffff,
    link: knix_workspace_transport::Link = knix_workspace_transport::Link {},
    has_work: bool = false,
    ro_mounts: knix_ro_mounts::RoMounts = knix_ro_mounts::RoMounts {},
    tokens: u64[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
    ro_tokens: bool[knix_resources::FD_LIMIT] = [false; knix_resources::FD_LIMIT],
    working_directories: DirectoryHold[knix_execution::PROCESS_LIMIT + 1] =
        [DirectoryHold {}; knix_execution::PROCESS_LIMIT + 1],
}

fn init_mounts(mount: Mount&) -> bool {
    if !installed(mount) { return true; }
    var buf: u8[4096] = [0; 4096];
    var request = protocol::request(protocol::LIST_MOUNTS);
    request.count = buf.len;
    let reply = call(mount.link, request, "", buf[..]);
    return decode_mounts(mount, reply, buf[..]);
}

fn decode_mounts(mount: Mount&, reply: protocol::Reply, buf: const u8[:]) -> bool {
    if reply.result < 0 || reply.result > buf.len || reply.links > (protocol::MAX_RO_ROOTS as u64) ||
       reply.size >> reply.links != 0 { return false; }
    mount.has_work = reply.attributes != 0;
    var start: i64 = 0;
    for i in reply.result {
        if buf[i] != 0 { continue; }
        let index = mount.ro_mounts.records.len;
        let read_only = (reply.size & ((1 as u64) << index)) == 0;
        if i == start || knix_ro_mounts::add_mount(mount.ro_mounts, buf[start..i], read_only) < 0 { return false; }
        start = i + 1;
    }
    return start == reply.result && (mount.ro_mounts.records.len as u64) == reply.links;
}

fn has_workspace(mount: const Mount&) -> bool { return installed(mount) && mount.has_work; }

fn is_ro_token(mount: const Mount&, token: u64) -> bool {
    if token >= protocol::RO_TOKEN_BASE && token < protocol::DYNAMIC_TOKEN_BASE {
        let index = (token - protocol::RO_TOKEN_BASE) as i64;
        return index >= mount.ro_mounts.records.len || mount.ro_mounts.records[index].read_only;
    }
    if token == 0 { return false; }
    for i in mount.tokens.len {
        if mount.tokens[i] == token { return mount.ro_tokens[i]; }
    }
    return false;
}

fn publish_credentials(mount: Mount&, credentials: knix_policy::Credentials) -> i64 {
    let owners = protocol::owners(credentials.user.filesystem, credentials.group.filesystem);
    if installed(mount) && mount.synced_owners != owners {
        var request = protocol::request(protocol::SET_CREDENTIALS);
        request.offset = owners;
        let reply = command(mount.link, request);
        if reply.result < 0 { return reply.result; }
    }
    mount.identity = knix_policy::Identity { credentials.user.filesystem, credentials.group.filesystem };
    mount.synced_owners = owners;
    return 0;
}

fn publish_groups(mount: Mount&, members: const u32[:], generation: u64 = 0xffffffffffffffff) -> i64 {
    if !installed(mount) {
        mount.synced_group_generation = generation;
        return 0;
    }
    if generation != 0xffffffffffffffff && mount.synced_group_generation == generation { return 0; }
    if members.len == 0 {
        let reply = command(mount.link, protocol::request(protocol::SET_GROUPS));
        if reply.result < 0 { return reply.result; }
        mount.synced_group_generation = generation;
        return 0;
    }
    var buffer: u8[protocol::IO_LIMIT] = [0; protocol::IO_LIMIT];
    let chunk_limit = protocol::IO_LIMIT / 4;
    var start: i64 = 0;
    while start < members.len {
        let count = min(members.len - start, chunk_limit);
        for i in count {
            let value = members[start + i];
            let base = i * 4;
            buffer[base] = (value & 255) as u8;
            buffer[base + 1] = ((value >> 8) & 255) as u8;
            buffer[base + 2] = ((value >> 16) & 255) as u8;
            buffer[base + 3] = ((value >> 24) & 255) as u8;
        }
        var request = protocol::request(protocol::SET_GROUPS);
        request.offset = start as u64;
        request.flags = members.len as u64;
        request.count = (count * 4) as u64;
        let reply = command(mount.link, request, buffer[..count * 4]);
        if reply.result < 0 {
            mount.synced_group_generation = 0xffffffffffffffff;
            return reply.result;
        }
        start += count;
    }
    mount.synced_group_generation = generation;
    return 0;
}

fn sync_credentials(mount: Mount&, credentials: knix_policy::Credentials, members: const u32[:], generation: u64) -> i64 {
    let status = publish_credentials(mount, credentials);
    if status < 0 { return status; }
    return publish_groups(mount, members, generation);
}

fn mounted(kind: knix_resources::ResourceKind) -> bool {
    return kind == .WorkspaceFile || kind == .WorkspaceDirectory;
}

fn installed(mount: const Mount&) -> bool { return mount.link.base != 0; }

fn linux_result(result: i64) -> i64 {
    if result >= 0 { return result; }
    if result == protocol::NOT_FOUND { return knix_abi::ERR_NOENT; }
    if result == protocol::DENIED { return knix_abi::ERR_ACCES; }
    if result == protocol::NOT_PERMITTED { return knix_abi::ERR_PERM; }
    if result == protocol::TOO_MANY_LINKS { return knix_abi::ERR_MLINK; }
    if result == protocol::NO_ATTRIBUTE { return knix_abi::ERR_NODATA; }
    if result == protocol::BUFFER_SMALL { return knix_abi::ERR_RANGE; }
    if result == protocol::FILE_LIMIT { return FILE_LIMIT_HIT; }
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
    if result == protocol::OP_NOT_SUPPORTED { return knix_abi::ERR_OPNOTSUPP; }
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

fn acquire_mapping(mount: const Mount&, file: u64, offset: u64, writable: bool,
                   output: u8[:]) -> protocol::Reply {
    var request = protocol::request(protocol::MAP_SHARED, file);
    request.offset = offset;
    request.count = output.len as u64;
    request.flags = if writable { 1 } else { 0 };
    return call(mount.link, request, "", output);
}

fn drop_mapping(mount: const Mount&, token: u64) -> i64 {
    return command(mount.link, protocol::request(protocol::DROP_MAPPING, token)).result;
}

fn sync_mapping(mount: const Mount&, token: u64, offset: u64, length: u64, stable: bool) -> i64 {
    var request = protocol::request(protocol::SYNC_MAPPING, token);
    request.target = length;
    request.offset = offset;
    request.flags = if stable { 1 } else { 0 };
    return command(mount.link, request).result;
}

fn open_directory(mount: const Mount&, token: u64, path: const u8[:], anchor: bool = false) -> i64 {
    var request = protocol::request(if anchor { protocol::ANCHOR_DIRECTORY } else { protocol::OPEN }, token);
    request.path_length = path.len as u64;
    request.count = request.path_length;
    request.flags = protocol::TRAVERSE_DIRECTORY | protocol::OPEN_DIRECTORY;
    return command(mount.link, request, path).result;
}

fn close_directory(mount: const Mount&, token: u64) {
    if token >= protocol::DYNAMIC_TOKEN_BASE { command(mount.link, protocol::request(protocol::CLOSE, token)); }
}

fn entry_path_info(mount: const Mount&, token: u64, path: u8[:]) -> i64, i64 {
    if token == 0 { return 0, -1; }
    if token >= protocol::RO_TOKEN_BASE && token < protocol::DYNAMIC_TOKEN_BASE {
        return 0, (token - protocol::RO_TOKEN_BASE) as i64;
    }
    var request = protocol::request(protocol::GET_PATH, token);
    request.count = path.len as u64;
    let reply = call(mount.link, request, "", path);
    return reply.result, (reply.links as i64) - 1;
}

// Translate only the mount-relative name returned by the broker. No
// host drive or workspace prefix belongs in a guest descriptor link.
fn guest_path(mount: const Mount&, token: u64, path: u8[:]) -> i64 {
    var rel: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let size, index = entry_path_info(mount, token, rel[..]);
    if size < 0 { return size; }
    if index < -1 || index >= mount.ro_mounts.records.len { return knix_abi::ERR_NOENT; }
    let length = knix_ro_mounts::guest_name(mount.ro_mounts, index, rel[..size], path);
    return if length < 0 { knix_abi::ERR_NAMETOOLONG } else { length };
}

fn parent_directory(mount: const Mount&, token: u64) -> protocol::Reply {
    return command(mount.link, protocol::request(protocol::PARENT_DIRECTORY, token));
}

fn hold_directory(mount: Mount&, token: u64) -> bool {
    if token < protocol::DYNAMIC_TOKEN_BASE { return true; }
    for hold, index in mount.working_directories {
        if hold.token == token {
            mount.working_directories[index].references += 1;
            return true;
        }
    }
    for hold, index in mount.working_directories {
        if hold.token == 0 {
            mount.working_directories[index] = DirectoryHold { token, 1 };
            return true;
        }
    }
    return false;
}

fn release_directory(mount: Mount&, token: u64) {
    if token < protocol::DYNAMIC_TOKEN_BASE { return; }
    for hold, index in mount.working_directories {
        if hold.token != token { continue; }
        if hold.references > 1 { mount.working_directories[index].references -= 1; }
        else {
            mount.working_directories[index] = DirectoryHold {};
            close_directory(mount, token);
        }
        return;
    }
}

fn open_file(mount: Mount&, table: knix_resources::DescriptorTable&, token: u64, path: const u8[:], flags: u64, mode: u64) -> i64 {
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
    request.offset = mode;
    let path_only = (flags & knix_workspace_abi::O_PATH) != 0;
    let access = flags & knix_workspace_abi::O_ACCMODE;
    request.flags = if path_only { protocol::PATH_ONLY |
                    (if (flags & knix_workspace_abi::O_NOFOLLOW) != 0 { protocol::KEEP_LINK } else { 0 }) }
                    else { (if access == 1 { 0 } else { protocol::ACCESS_READ }) |
                    (if access == 0 { 0 } else { protocol::ACCESS_WRITE }) |
                    (if (flags & knix_workspace_abi::O_CREAT) != 0 { protocol::CREATE_FILE } else { 0 }) |
                    (if (flags & knix_workspace_abi::O_EXCL) != 0 { protocol::EXCLUSIVE } else { 0 }) |
                    (if (flags & knix_workspace_abi::O_TRUNC) != 0 { protocol::TRUNCATE } else { 0 }) };
    if (flags & knix_workspace_abi::O_DIRECTORY) != 0 { request.flags |= protocol::OPEN_DIRECTORY; }
    let reply = command(mount.link, request, path);
    if reply.result < 0 { return reply.result; }
    let kind = if (reply.attributes & protocol::DIRECTORY) != 0 { knix_resources::ResourceKind.WorkspaceDirectory }
               else { knix_resources::ResourceKind.WorkspaceFile };
    let file = knix_resources::open_resource(table, kind, reply.result, (flags & knix_workspace_abi::O_CLOEXEC) != 0,
        flags & ~(knix_workspace_abi::O_CLOEXEC | knix_workspace_abi::O_CREAT | knix_workspace_abi::O_TRUNC | knix_workspace_abi::O_EXCL));
    if file >= 0 {
        mount.tokens[slot] = reply.result as u64;
        mount.ro_tokens[slot] = (reply.attributes & protocol::MOUNT_READ_ONLY) != 0;
    } else { command(mount.link, protocol::request(protocol::CLOSE, reply.result as u64)); }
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
            mount.ro_tokens[slot] = false;
        }
    }
}

fn read_at(mount: const Mount&, token: u64, rel: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    out.clear();
    if !installed(mount) { return false; }
    var request = protocol::request(protocol::OPEN, token);
    request.path_length = rel.len as u64;
    request.count = request.path_length;
    request.flags = protocol::ACCESS_READ;
    let opened = command(mount.link, request, rel);
    if opened.result < 0 || (opened.attributes & protocol::DIRECTORY) != 0 || opened.size > (limit as u64) {
        if opened.result >= 0 { close_directory(mount, opened.result as u64); }
        return false;
    }
    let opened_token = opened.result as u64;
    defer close_directory(mount, opened_token);
    if load_mapping(mount, opened_token, 0, opened.size, out) < 0 {
        out.clear();
        return false;
    }
    return true;
}

fn read_whole_file(mount: const Mount&, guest_path: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    out.clear();
    if !installed(mount) || mount.ro_mounts.records.len == 0 { return false; }
    var normalized: u8[>..] = [];
    if !knix_ro_mounts::normalize_absolute(guest_path, normalized) { return false; }
    let idx, rel_start = knix_ro_mounts::match_normalized(mount.ro_mounts, normalized[..]);
    if idx < 0 || !mount.ro_mounts.records[idx].read_only || rel_start >= normalized.len { return false; }
    return read_at(mount, protocol::RO_TOKEN_BASE + (idx as u64), normalized[rel_start..], limit, out);
}

fn query(mount: const Mount&, operation: u64, token: u64, path: const u8[:], by_path: bool,
         directory: bool, argument: u64 = 0, extra: u64 = 0) -> protocol::Reply {
    var request = protocol::request(operation, token);
    request.flags = (if by_path { protocol::LOOKUP_PATH } else { 0 }) |
                    (if directory { protocol::REQUIRE_DIRECTORY } else { 0 });
    request.offset = argument;
    request.extra = extra;
    request.path_length = path.len as u64;
    request.count = request.path_length;
    return command(mount.link, request, path);
}

fn stat(mount: const Mount&, token: u64, path: const u8[:], by_path: bool, directory: bool) -> protocol::Reply {
    return query(mount, protocol::STAT, token, path, by_path, directory);
}

fn volume(mount: const Mount&, token: u64, path: const u8[:], by_path: bool, directory: bool) -> protocol::Volume, i64 {
    var request = protocol::request(protocol::STAT_FILESYSTEM, token);
    request.path_length = path.len as u64;
    request.count = max(path.len, protocol::VOLUME_BYTES) as u64;
    request.flags = (if by_path { protocol::LOOKUP_PATH } else { 0 }) |
                    (if directory { protocol::REQUIRE_DIRECTORY } else { 0 });
    var output: u8[protocol::VOLUME_BYTES] = [0; protocol::VOLUME_BYTES];
    let reply = call(mount.link, request, path, output[..]);
    if reply.result < 0 { return protocol::Volume {}, reply.result; }
    if reply.result != output.len { return protocol::Volume {}, knix_abi::ERR_IO; }
    return protocol::Volume {
        kind: knix_elf::le64(output[..], 0), allocation_unit: knix_elf::le64(output[..], 8),
        blocks: knix_elf::le64(output[..], 16), free: knix_elf::le64(output[..], 24),
        available: knix_elf::le64(output[..], 32), identity: knix_elf::le64(output[..], 40),
        name_limit: knix_elf::le64(output[..], 48), read_only: knix_elf::le64(output[..], 56) != 0,
    }, 0;
}

fn read_link(mount: const Mount&, token: u64, path: const u8[:], target: u8[:],
             directory: bool = false, by_path: bool = true) -> i64 {
    var request = protocol::request(protocol::READ_LINK, token);
    request.path_length = path.len as u64;
    request.count = target.len as u64;
    request.flags = (if by_path { protocol::LOOKUP_PATH } else { 0 }) |
                    (if directory { protocol::REQUIRE_DIRECTORY } else { 0 });
    return call(mount.link, request, path, target).result;
}

fn filetime(value: u64) -> knix_resources::FileTime {
    if value == 0 || value > knix_windows_metadata::MAX_FILETIME { return knix_resources::FileTime {}; }
    let per_second = knix_windows_metadata::FILETIME_TICKS_PER_SECOND;
    let ticks = (value as i64) - knix_windows_metadata::FILETIME_EPOCH_SECONDS * per_second;
    let rest = ticks % per_second;
    let seconds = (ticks - rest) / per_second;
    return knix_resources::FileTime { seconds, (rest * 100) as u32 };
}

fn file_metadata(stat: protocol::Reply) -> knix_resources::FileMetadata {
    let kind: u32 = if (stat.attributes & protocol::DIRECTORY) != 0 { 0x4000 }
                    else if (stat.attributes & protocol::SYMBOLIC_LINK) != 0 { 0xa000 } else { 0x8000 };
    let bytes = if (stat.valid & knix_windows_metadata::STAT_ALLOCATION) != 0 { stat.allocation } else { stat.size };
    let times = (stat.valid & knix_windows_metadata::STAT_TIMES) != 0;
    return knix_resources::FileMetadata {
        device: stat.device, inode: stat.inode, size: stat.size, blocks: (bytes + 511) / 512,
        mode: kind | (stat.permissions as u32), links: stat.links as u32, uid: protocol::owner(stat.owners), gid: protocol::group(stat.owners),
        accessed: filetime(stat.accessed), modified: filetime(stat.modified), changed: filetime(stat.changed),
        created: filetime(stat.created), file_times: times, birth_time: times && stat.created != 0,
    };
}

fn load_mapping(mount: const Mount&, token: u64, offset: u64, length: u64, bytes: u8[>..]&) -> i64 {
    let file = stat(mount, token, "", false, false);
    if file.result < 0 { return file.result; }
    if offset >= file.size { return 0; }
    let wanted = min(length, file.size - offset) as i64;
    bytes.resize(wanted, 0);
    let used = read_range(mount, token, offset, bytes[..]);
    if used < 0 { return used; }
    bytes.resize(used, 0);
    return 0;
}

fn read_range(mount: const Mount&, token: u64, offset: u64, bytes: u8[:]) -> i64 {
    let wanted = bytes.len;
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
    return used;
}

fn path_change(mount: const Mount&, operation: u64, token: u64, path: const u8[:], flags: u64,
               target: u64 = 0, other: const u8[:] = "", mode: u64 = 0) -> i64 {
    var request = protocol::request(operation, token);
    request.target = target;
    request.flags = flags;
    request.offset = mode;
    request.path_length = path.len as u64;
    request.count = (path.len + other.len) as u64;
    var paths: u8[2 * protocol::MAX_PATH] = [0; 2 * protocol::MAX_PATH];
    for byte, index in path { paths[index] = byte; }
    for byte, index in other { paths[path.len + index] = byte; }
    return command(mount.link, request, paths[..path.len + other.len]).result;
}

fn transfer(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, mount: const Mount&,
            table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd, file: knix_resources::OpenFileDescription,
            operation: u64, address: u64, count: u64, position: u64, file_limit: u64) -> i64 {
    if file.kind == .WorkspaceDirectory { return knix_abi::ERR_ISDIR; }
    let writing = operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_PWRITE64 || operation == knix_abi::SYS_WRITEV;
    let positioned = operation == knix_abi::SYS_PREAD64 || operation == knix_abi::SYS_PWRITE64;
    let access = file.status_flags & knix_workspace_abi::O_ACCMODE;
    if (file.status_flags & knix_workspace_abi::O_PATH) != 0 ||
       (writing && access == 0) || (!writing && access == 1) { return knix_abi::ERR_BADF; }
    var request = protocol::request(if writing { protocol::WRITE } else { protocol::READ },
                                          file.resource as u64);
    request.offset = if positioned { position } else { file.offset };
    request.flags = if writing && (file.status_flags & knix_workspace_abi::O_APPEND) != 0 { 1 } else { 0 };
    request.extra = if writing { file_limit } else { 0 };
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
                    inode: u64, cookie: u64, attributes: u64, name: const u8[:]) -> i64 {
    let length = knix_stat::directory_record_size(name);
    if (length as u64) > capacity { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < (length as u64) {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let record = bytes[..length];
    let kind: u8 = if (attributes & protocol::DIRECTORY) != 0 { 4 }
                   else if (attributes & protocol::SYMBOLIC_LINK) != 0 { 10 } else { 8 };
    knix_stat::encode_typed_dirent64(record, inode, cookie, kind, name);
    knix_win::copy_native_bytes(address, record[0], length as u64);
    return length;
}

fn read_directory(mount: const Mount&, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                  fd: knix_resources::GuestFd, file: knix_resources::OpenFileDescription, address: u64, capacity: u64) -> i64 {
    if file.kind != .WorkspaceDirectory { return knix_abi::ERR_NOTDIR; }
    var request = protocol::request(protocol::DIRECTORY_ENTRY, file.resource as u64);
    var name: u8[1024] = [0; 1024];
    request.count = name.len;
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
                                     inode, reply.size, reply.attributes, name[..reply.result]);
        if count < 0 { return if used > 0 { used } else { count }; }
        used += count;
        cursor = reply.size;
        knix_resources::seek(table, fd, cursor);
    }
    return used;
}

fn control(mount: const Mount&, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
           fd: knix_resources::GuestFd, file: knix_resources::OpenFileDescription, operation: u64, arg1: u64, arg2: u64,
           file_limit: u64) -> i64 {
    let token = file.resource as u64;
    if operation == knix_abi::SYS_GETDENTS64 {
        return read_directory(mount, memory, table, fd, file, arg1, arg2 & 0xffffffff);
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
        request.extra = file_limit;
        return command(mount.link, request).result;
    }
    return knix_abi::ERR_NOSYS;
}
