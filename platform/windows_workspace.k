import std;
import platform.windows_api;
import platform.windows_workspace_transport;
import platform.windows_workspace_cache;
import platform.windows_workspace_metadata;
import platform.windows_workspace_xattrs;

namespace knix_windows_workspace;
namespace protocol = knix_workspace_transport;
namespace shared = knix_workspace_cache;
namespace posix = knix_windows_metadata;
namespace xattrs = knix_windows_xattrs;

let READ_DATA: u32 = 1;
let WRITE_DATA: u32 = 2;
let APPEND_DATA: u32 = 4;
let TRAVERSE: u32 = 0x20;
let READ_ATTRIBUTES: u32 = 0x80;
let DELETE: u32 = 0x10000;
let SYNCHRONIZE: u32 = 0x100000;
let SHARE_ALL: u32 = 7;
let FILE_OPEN: u32 = 1;
let FILE_CREATE: u32 = 2;
let FILE_OPEN_IF: u32 = 3;
let DIRECTORY: u32 = 1;
let NON_DIRECTORY: u32 = 0x40;
let SYNCHRONOUS: u32 = 0x20;
let OPEN_REPARSE_POINT: u32 = 0x200000;
let OBJ_DONT_REPARSE: u64 = 0x1000;
let FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
let FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
let FILE_BASIC_INFORMATION: u32 = 4;
let FILE_POSITION_INFORMATION: u32 = 14;
let FILE_LINK_INFORMATION: u32 = 11;
let FILE_ID_BOTH_DIRECTORY_INFORMATION: u32 = 37;
let DIRECTORY_NAME_AT: i64 = 104;
let FILE_END_OF_FILE_INFORMATION: u32 = 20;
let FILE_HARD_LINK_INFORMATION: u32 = 46;
let FILE_STANDARD_LINK_INFORMATION: u32 = 54;
let FILE_DISPOSITION_INFORMATION_EX: u32 = 64;
let FILE_RENAME_INFORMATION_EX: u32 = 65;
let FILE_FS_ATTRIBUTE_INFORMATION: u32 = 5;
let FILE_FS_FULL_SIZE_INFORMATION: u32 = 7;
let FILE_READ_ONLY_VOLUME: u64 = 0x80000;
let DELETE_POSIX: u32 = 3;
let RENAME_REPLACE_POSIX: u64 = 3;
let TOKEN_LIMIT: i64 = protocol::HANDLE_LIMIT;
let EA_OFFSET: u64 = 2 * (protocol::MAX_PATH as u64) + 32;
let HARD_LINK_LIMIT: u64 = 1024;
let ACCESS_TIME_DAY: u64 = 86400 * (posix::FILETIME_TICKS_PER_SECOND as u64);
let SHARED_LOCK_NOWAIT: u32 = 1;
let EXCLUSIVE_LOCK_NOWAIT: u32 = 3;
let MAX_FILE_SIZE: u64 = 0x7fffffffffffffff;

extern "ntdll.dll" {
    fn create(handle: u64&, access: u32, attributes: const u64[6]&, status: u64[2]&, allocation: u64,
              file_attributes: u32, share: u32, disposition: u32, options: u32, ea: u64, ea_size: u32) -> i32 = "NtCreateFile";
    fn read_at(handle: u64, event: u64, apc: u64, context: u64, status: u64[2]&, bytes: u8&,
               length: u32, offset: const i64&, key: u64) -> i32 = "NtReadFile";
    fn write_at(handle: u64, event: u64, apc: u64, context: u64, status: u64[2]&, bytes: const u8&,
                length: u32, offset: const i64&, key: u64) -> i32 = "NtWriteFile";
    fn set_information_raw(handle: u64, status: u64[2]&, info: u64, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn set_information_word(handle: u64, status: u64[2]&, info: const u64&, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn set_disposition(handle: u64, status: u64[2]&, info: const u32&, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn set_rename(handle: u64, status: u64[2]&, info: u64, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn query_directory(handle: u64, event: u64, apc: u64, context: u64, status: u64[2]&, bytes: u64,
                       length: u32, kind: u32, single: u8, name: u64, restart: u8) -> i32 = "NtQueryDirectoryFile";
    fn query_info_raw(handle: u64, status: u64[2]&, info: u64, length: u32, kind: u32) -> i32 = "NtQueryInformationFile";
    fn query_info_word(handle: u64, status: u64[2]&, info: u64&, length: u32, kind: u32) -> i32 = "NtQueryInformationFile";
    fn query_volume_raw(handle: u64, status: u64[2]&, info: u64, length: u32, kind: u32) -> i32 = "NtQueryVolumeInformationFile";
    fn flush(handle: u64, status: u64[2]&) -> i32 = "NtFlushBuffersFile";
    fn system_error(status: i32) -> u32 = "RtlNtStatusToDosError";
}

struct Entry {
    handle: u64 = 0,
    token: u64 = 0,
    attributes: u64 = 0,
    flags: u64 = 0,
    cursor: u64 = 0,
    is_root: bool = false,
    inode: u64 = 0,
    device: u64 = 0,
    metadata_rights: u32 = 0,
    access_time_fixed: bool = false,
    root_index: i64 = -1,
}

root struct Workspace {
    root: u64 = 0,
    lock: u64 = 0,
    identity: u64 = protocol::DEFAULT_OWNERS,
    groups: u32[>..] = [],
    pending_groups: u32[>..] = [],
    pending_written: u64 = 0,
    scratch: u64 = 0,
    root_inode: u64 = 0,
    root_device: u64 = 0,
    ro_roots: u64[protocol::MAX_RO_ROOTS] = [0; protocol::MAX_RO_ROOTS],
    ro_inodes: u64[protocol::MAX_RO_ROOTS] = [0; protocol::MAX_RO_ROOTS],
    ro_devices: u64[protocol::MAX_RO_ROOTS] = [0; protocol::MAX_RO_ROOTS],
    ro_count: i64 = 0,
    writable_roots: u64 = 0,
    root_locks: u64[protocol::MAX_RO_ROOTS] = [0; protocol::MAX_RO_ROOTS],
    ro_paths: u8[4096] = [0; 4096],
    ro_paths_len: i64 = 0,
    scan_token: u64 = 0,
    next_token: u64 = protocol::DYNAMIC_TOKEN_BASE,
    entries: Entry[TOKEN_LIMIT] = [Entry {}; TOKEN_LIMIT],
    cache: shared::Cache = shared::Cache {},
}

// The legacy /work grant uses -1. Named grants default to read-only.
fn read_only(workspace: const Workspace&, index: i64) -> bool {
    if index == -1 { return false; }
    return index < 0 || index >= workspace.ro_count ||
           (workspace.writable_roots & ((1 as u64) << index)) == 0;
}

fn root_info(workspace: const Workspace&, root_index: i64) -> u64, u64, u64 {
    if root_index < 0 { return workspace.root, workspace.root_inode, workspace.root_device; }
    if root_index >= workspace.ro_count { return 0, 0, 0; }
    return workspace.ro_roots[root_index], workspace.ro_inodes[root_index], workspace.ro_devices[root_index];
}

fn token_root_index(workspace: const Workspace&, token: u64) -> i64, bool {
    if token == 0 { return -1, workspace.root != 0; }
    if token >= protocol::RO_TOKEN_BASE && token < protocol::DYNAMIC_TOKEN_BASE {
        let r = (token - protocol::RO_TOKEN_BASE) as i64;
        return r, r < workspace.ro_count;
    }
    let index = token_index(workspace, token);
    if index < 0 { return -1, false; }
    return workspace.entries[index].root_index, true;
}

fn error(status: i32) -> i64 {
    if status >= 0 { return 0; }
    let code = status as! u32;
    if code == 0xc0000011 { return 0; } // STATUS_END_OF_FILE
    if code == 0xc00000ba { return protocol::IS_DIRECTORY; }
    if code == 0xc0000103 { return protocol::NOT_DIRECTORY; }
    if code == 0xc000050b { return protocol::REDIRECTED; }
    if code == 0xc000004f { return protocol::OP_NOT_SUPPORTED; }
    if code == 0xc0000265 { return protocol::TOO_MANY_LINKS; }
    return native_error(system_error(status));
}

fn native_error(native: u32) -> i64 {
    if native == 2 || native == 3 { return protocol::NOT_FOUND; }
    if native == 5 || native == 32 || native == 33 { return protocol::DENIED; }
    if native == 17 { return protocol::DIFFERENT_DEVICE; }
    if native == 50 || native == 282 { return protocol::OP_NOT_SUPPORTED; }
    if native == 19 { return protocol::WRITE_PROTECTED; }
    if native == 80 || native == 183 { return protocol::ALREADY_EXISTS; }
    if native == 87 || native == 123 { return protocol::INVALID_REQUEST; }
    if native == 112 { return protocol::DISK_FULL; }
    if native == 145 { return protocol::NOT_EMPTY; }
    if native == 206 { return protocol::NAME_TOO_LONG; }
    if native == 267 { return protocol::NOT_DIRECTORY; }
    if native == 1142 { return protocol::TOO_MANY_LINKS; }
    if native == 1920 || native == 4395 { return protocol::REDIRECTED; }
    return protocol::FAILED;
}

fn native_metadata(handle: u64) -> protocol::Reply {
    var info: u32[13] = [0; 13];
    if knix_win::file_information(handle, info[..]) == 0 { return protocol::Reply { result: protocol::FAILED }; }
    if (info[0] & FILE_ATTRIBUTE_REPARSE_POINT) != 0 { return protocol::Reply { result: protocol::REDIRECTED }; }
    let directory = (info[0] & FILE_ATTRIBUTE_DIRECTORY) != 0;
    let attributes = (if directory { protocol::DIRECTORY } else { 0 }) |
                     (if (info[0] & 1) != 0 { protocol::READ_ONLY } else { 0 });
    return protocol::Reply {
        size: ((info[8] as u64) << 32) | info[9],
        inode: ((info[11] as u64) << 32) | info[12],
        attributes: attributes,
        device: info[7],
        links: info[10],
    };
}

fn metadata(workspace: const Workspace&, handle: u64, root_index: i64 = -1) -> protocol::Reply {
    let file = native_metadata(handle);
    if file.result >= 0 && (file.attributes & protocol::DIRECTORY) == 0 && file.links > 1 &&
       !link_parents_inside(workspace, handle, file, root_index) { return protocol::Reply { result: protocol::DENIED }; }
    return file;
}

fn lock_metadata(file: protocol::Reply) -> u64 {
    let mutex = posix::permission_mutex(file.device, file.inode);
    if mutex == 0 { return 0; }
    let waited = knix_win::wait(mutex, 1000);
    if waited == 0 || waited == 0x80 { return mutex; }
    knix_win::close_handle(mutex);
    return 0;
}

fn stat_handle(workspace: const Workspace&, handle: u64, root_index: i64 = -1) -> protocol::Reply {
    var reply = metadata(workspace, handle, root_index);
    if reply.result < 0 { return reply; }
    let mutex = lock_metadata(reply);
    if mutex == 0 { return protocol::Reply { result: protocol::FAILED }; }
    defer knix_win::close_handle(mutex);
    defer knix_win::release_mutex(mutex);
    posix::complete_stat(handle, reply);
    if root_index >= 0 { reply.attributes |= ((root_index + 1) as u64) << 16; }
    if read_only(workspace, root_index) { reply.attributes |= protocol::MOUNT_READ_ONLY; }
    return reply;
}

fn in_group(workspace: const Workspace&, gid: u32) -> bool {
    if protocol::group(workspace.identity) == gid { return true; }
    var low: i64 = 0;
    var high = workspace.groups.len;
    while low < high {
        let mid = low + (high - low) / 2;
        let entry = workspace.groups[mid];
        if entry == gid { return true; }
        if entry < gid { low = mid + 1; }
        else { high = mid; }
    }
    return false;
}

fn permitted(workspace: const Workspace&, file: posix::Permissions, attributes: u64, access: u64) -> bool {
    let user = protocol::owner(workspace.identity);
    if user == 0 {
        return (access & 1) == 0 || (attributes & protocol::DIRECTORY) != 0 || (file.mode & 0x49) != 0;
    }
    let shift = if user == protocol::owner(file.owners) { 6 }
                else if in_group(workspace, protocol::group(file.owners)) { 3 } else { 0 };
    return ((file.mode >> shift) & access) == access;
}

fn check_mode(workspace: const Workspace&, handle: u64, attributes: u64, access: u64) -> i64 {
    if access == 0 { return 0; }
    let file, problem = posix::permissions(handle, attributes);
    if problem < 0 { return problem; }
    return if permitted(workspace, file, attributes, access) { 0 } else { protocol::DENIED };
}

fn directory_permissions(handle: u64) -> posix::Permissions, i64 {
    let about = native_metadata(handle);
    if about.result < 0 { return posix::Permissions {}, about.result; }
    if (about.attributes & protocol::DIRECTORY) == 0 { return posix::Permissions {}, protocol::NOT_DIRECTORY; }
    return posix::permissions(handle, about.attributes);
}

fn check_directory_mode(workspace: const Workspace&, handle: u64, access: u64) -> i64 {
    let file, problem = directory_permissions(handle);
    if problem < 0 { return problem; }
    return if permitted(workspace, file, protocol::DIRECTORY, access) { 0 } else { protocol::DENIED };
}

fn reopen_node(workspace: const Workspace&, handle: u64, file: protocol::Reply, access: u32,
               root_index: i64 = -1) -> u64, i64 {
    let flags = posix::BACKUP_SEMANTICS | OPEN_REPARSE_POINT;
    let r_handle, _, _ = root_info(workspace, root_index);
    var reopened: u64 = 0;
    if (file.attributes & protocol::DIRECTORY) != 0 {
        let identity: u64[3] = [24, file.inode, 0]; // FILE_ID_DESCRIPTOR with FileIdType.
        reopened = knix_win::open_file_by_id(r_handle, identity[..], access | READ_ATTRIBUTES, SHARE_ALL, 0, flags);
    } else { reopened = knix_win::reopen_file(handle, access | READ_ATTRIBUTES, SHARE_ALL, flags); }
    if reopened == 0xffffffffffffffff { return 0, native_error(knix_win::last_error()); }
    let about = metadata(workspace, reopened, root_index);
    let result = if about.result < 0 { about.result }
                 else if about.inode != file.inode || about.device != file.device { protocol::NOT_FOUND }
                 else { 0 };
    if result < 0 { knix_win::close_handle(reopened); }
    return reopened, result;
}

fn access_handle(workspace: const Workspace&, handle: u64, access: u64, root_index: i64 = -1) -> i64 {
    if access > 7 { return protocol::INVALID_REQUEST; }
    let about = metadata(workspace, handle, root_index);
    if about.result < 0 { return about.result; }
    if read_only(workspace, root_index) && (access & 2) != 0 { return protocol::WRITE_PROTECTED; }
    let result = check_mode(workspace, handle, about.attributes, access);
    if result < 0 || access == 0 { return result; }
    let desired = (if (access & 4) != 0 { READ_DATA } else { 0 as u32 }) |
                  (if (access & 2) != 0 { WRITE_DATA } else { 0 as u32 }) |
                  (if (access & 1) != 0 { TRAVERSE } else { 0 as u32 });
    let check, failure = reopen_node(workspace, handle, about, desired, root_index);
    if failure < 0 { return failure; }
    knix_win::close_handle(check);
    return 0;
}

fn update_permissions(workspace: const Workspace&, handle: u64, request: protocol::Request, direct: bool, root_index: i64 = -1) -> i64 {
    let about = metadata(workspace, handle, root_index);
    if about.result < 0 { return about.result; }
    let mutex = lock_metadata(about);
    if mutex == 0 { return protocol::FAILED; }
    defer knix_win::close_handle(mutex);
    defer knix_win::release_mutex(mutex);
    var link: u8[posix::MAX_LINK_TARGET] = [0; posix::MAX_LINK_TARGET];
    let current, problem = posix::read_permissions(handle, about.attributes, link[..]);
    if problem < 0 { return problem; }
    let user = protocol::owner(workspace.identity);
    if user != 0 && user != protocol::owner(current.owners) { return protocol::NOT_PERMITTED; }
    var next = current;
    if request.operation == protocol::SET_OWNER {
        let uid = protocol::owner(request.offset);
        let gid = protocol::group(request.offset);
        if user != 0 && ((uid != protocol::UNCHANGED_ID && uid != user) ||
           (gid != protocol::UNCHANGED_ID && !in_group(workspace, gid) && gid != protocol::group(current.owners))) {
            return protocol::NOT_PERMITTED;
        }
        next.owners = protocol::owners(
            if uid == protocol::UNCHANGED_ID { protocol::owner(current.owners) } else { uid },
            if gid == protocol::UNCHANGED_ID { protocol::group(current.owners) } else { gid });
        if (about.attributes & protocol::DIRECTORY) == 0 && (uid != protocol::UNCHANGED_ID || gid != protocol::UNCHANGED_ID) {
            next.mode &= ~(0x800 as u64);
            if (next.mode & 0x8) != 0 { next.mode &= ~(0x400 as u64); }
        }
    } else {
        if request.offset > posix::MODE_MASK { return protocol::INVALID_REQUEST; }
        if current.link_length != 0 { return protocol::OP_NOT_SUPPORTED; }
        next.mode = request.offset;
        if user != 0 && !in_group(workspace, protocol::group(current.owners)) { next.mode &= ~(0x400 as u64); }
    }
    if direct { return error(posix::set_permissions(handle, next, link[..current.link_length])); }
    let target, failure = reopen_node(workspace, handle, about, posix::WRITE_EA, root_index);
    if failure < 0 { return failure; }
    defer knix_win::close_handle(target);
    return error(posix::set_permissions(target, next, link[..current.link_length]));
}

fn preserve_access_time(handle: u64) -> bool {
    let preserve: u64 = 0xffffffffffffffff;
    let unchanged: u64 = 0;
    return knix_win::set_file_time(handle, 0, preserve, unchanged) != 0;
}

fn set_node_times(workspace: const Workspace&, handle: u64, accessed: u64, modified: u64,
                  rights: u32, root_index: i64 = -1) -> i64, bool {
    if (accessed > posix::MAX_FILETIME && accessed != protocol::TIME_NOW) ||
       (modified > posix::MAX_FILETIME && modified != protocol::TIME_NOW) { return protocol::INVALID_REQUEST, false; }
    if accessed == protocol::TIME_UNCHANGED && modified == protocol::TIME_UNCHANGED { return 0, false; }
    let about = metadata(workspace, handle, root_index);
    if about.result < 0 { return about.result, false; }
    let file, problem = posix::permissions(handle, about.attributes);
    if problem < 0 { return problem, false; }
    let user = protocol::owner(workspace.identity);
    if user != 0 && user != protocol::owner(file.owners) {
        if accessed != protocol::TIME_NOW || modified != protocol::TIME_NOW { return protocol::NOT_PERMITTED, false; }
        if !permitted(workspace, file, about.attributes, 2) { return protocol::DENIED, false; }
    }
    let direct = (rights & posix::WRITE_ATTRIBUTES) != 0;
    var target = handle;
    var target_rights = rights;
    if !direct {
        target_rights = posix::WRITE_ATTRIBUTES | (if accessed != protocol::TIME_UNCHANGED { posix::WRITE_EA } else { 0 });
        var reopened, failure = reopen_node(workspace, handle, about, target_rights, root_index);
        if target_rights != posix::WRITE_ATTRIBUTES && (failure == protocol::DENIED || failure == protocol::WRITE_PROTECTED) {
            target_rights = posix::WRITE_ATTRIBUTES;
            reopened, failure = reopen_node(workspace, handle, about, target_rights, root_index);
        }
        if failure < 0 { return failure, false; }
        target = reopened;
    }
    defer { if !direct { knix_win::close_handle(target); } }
    var current: u64 = 0;
    if accessed == protocol::TIME_NOW || modified == protocol::TIME_NOW { knix_win::precise_file_time(current); }
    let at = if accessed == protocol::TIME_NOW { current } else { accessed };
    let mt = if modified == protocol::TIME_NOW { current } else { modified };
    if accessed == protocol::TIME_UNCHANGED {
        let status = if knix_win::set_file_time(target, 0, at, mt) != 0 { 0 } else { native_error(knix_win::last_error()) };
        return status, false;
    }

    let mutex = lock_metadata(about);
    if mutex == 0 { return protocol::FAILED, false; }
    defer knix_win::close_handle(mutex);
    defer knix_win::release_mutex(mutex);
    let previous, read_status = posix::guest_access_time(handle);
    if read_status < 0 { return read_status, false; }
    var recorded = false;
    if (target_rights & posix::WRITE_EA) != 0 {
        let written = error(posix::set_guest_access_time(target, at));
        if written < 0 && (previous != 0 || (written != protocol::OP_NOT_SUPPORTED && written != protocol::DENIED &&
            written != protocol::WRITE_PROTECTED)) { return written, false; }
        recorded = written == 0;
    } else if previous != 0 { return protocol::DENIED, false; }

    if knix_win::set_file_time(target, 0, at, mt) == 0 {
        let status = native_error(knix_win::last_error());
        if recorded && posix::set_guest_access_time(target, previous) < 0 { return protocol::FAILED, false; }
        return status, false;
    }

    let fixed = preserve_access_time(target);
    return 0, direct && fixed;
}

fn resume_access_time(entry: Entry&) {
    if !entry.access_time_fixed { return; }
    // NTFS and ReFS use -2 to resume automatic updates when the guest reads data again.
    let info: u64[5] = [0, 0xfffffffffffffffe, 0, 0, 0];
    var status: u64[2] = [0; 2];
    if set_information_raw(entry.handle, status, knix_win::words_ptr(info[..]), 40, FILE_BASIC_INFORMATION) >= 0 {
        entry.access_time_fixed = false;
    }
}

fn record_guest_access(workspace: const Workspace&, entry: Entry) {
    if read_only(workspace, entry.root_index) { return; }
    let stamped, status = posix::guest_access_time(entry.handle);
    if status < 0 || stamped == 0 { return; }
    let file = metadata(workspace, entry.handle, entry.root_index);
    if file.result < 0 { return; }
    let mutex = lock_metadata(file);
    if mutex == 0 { return; }
    defer knix_win::close_handle(mutex);
    defer knix_win::release_mutex(mutex);
    let accessed, failure = posix::guest_access_time(entry.handle);
    if failure < 0 || accessed == 0 { return; }
    var now: u64 = 0;
    knix_win::precise_file_time(now);
    var basic: u64[5] = [0; 5];
    if knix_win::file_information_ex(entry.handle, 0, basic[..], 40) == 0 { return; }
    if accessed > basic[2] && accessed > basic[3] && (now <= accessed || now - accessed < ACCESS_TIME_DAY) { return; }
    let needed = posix::WRITE_ATTRIBUTES | posix::WRITE_EA;
    var target = entry.handle;
    let reopen = (entry.metadata_rights & needed) != needed;
    if reopen {
        let writable, problem = reopen_node(workspace, target, file, needed, entry.root_index);
        if problem < 0 { return; }
        target = writable;
    }
    defer { if reopen { knix_win::close_handle(target); } }
    // Updating internal access metadata is not a guest change to the inode's ctime.
    let suppress: u64[5] = [0, 0, 0, 0xffffffffffffffff, 0];
    let restore: u64[5] = [0, 0, 0, 0xfffffffffffffffe, 0];
    var io: u64[2] = [0; 2];
    if set_information_raw(target, io, knix_win::words_ptr(suppress[..]), 40, FILE_BASIC_INFORMATION) < 0 { return; }
    posix::set_guest_access_time(target, now);
    if !reopen { set_information_raw(target, io, knix_win::words_ptr(restore[..]), 40, FILE_BASIC_INFORMATION); }
}

fn open_root(workspace: Workspace&, path: const u8[:]) -> bool {
    var wide: u16[32768] = [0; 32768];
    if path.len == 0 || path.len >= wide.len { return false; }
    let count = knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, wide[..], wide.len - 1);
    if count <= 0 { return false; }
    let root = knix_win::open_file(wide[..], READ_DATA | TRAVERSE | READ_ATTRIBUTES | posix::READ_EA | SYNCHRONIZE, SHARE_ALL,
                                  0, 3, 0x02000000 | OPEN_REPARSE_POINT, 0);
    if root == 0xffffffffffffffff { return false; }
    let stat = native_metadata(root);
    if stat.result < 0 || (stat.attributes & protocol::DIRECTORY) == 0 {
        knix_win::close_handle(root);
        return false;
    }
    workspace.root = root;
    workspace.root_inode = stat.inode;
    workspace.root_device = stat.device;
    if workspace.scratch == 0 {
        workspace.scratch = knix_win::heap_alloc(knix_win::heap(), 0, EA_OFFSET + (posix::MAX_MODE_PACKET as u64));
    }
    return workspace.scratch != 0;
}

fn lock_root(workspace: Workspace&, exclusive: bool, index: i64 = -1) -> bool {
    let root, _, _ = root_info(workspace, index);
    if root == 0 || workspace.scratch == 0 { return false; }
    let stream = ":knix-workspace-lock";
    var wide: u16[32] = [0; 32];
    for byte, i in stream { wide[i] = byte; }
    let bytes = (stream.len as u64) * 2;
    let name: u64[2] = [bytes | (bytes << 16), workspace.scratch + 16];
    knix_win::copy_native_words2(workspace.scratch, name, 16);
    knix_win::copy_native_wide32(workspace.scratch + 16, wide, bytes);
    let attributes: u64[6] = [48, root, workspace.scratch, OBJ_DONT_REPARSE, 0, 0];
    var status: u64[2] = [0; 2];
    var handle: u64 = 0;
    let result = create(handle, READ_DATA | SYNCHRONIZE, attributes, status, 0, 0,
                        SHARE_ALL, FILE_OPEN_IF, NON_DIRECTORY | SYNCHRONOUS | OPEN_REPARSE_POINT, 0, 0);
    if result < 0 || handle == 0 { return false; }
    var overlap: u64[4] = [0; 4];
    let mode = if exclusive { EXCLUSIVE_LOCK_NOWAIT } else { SHARED_LOCK_NOWAIT };
    if knix_win::lock_file(handle, mode, 0, 1, 0, overlap) == 0 {
        knix_win::close_handle(handle);
        return false;
    }
    if index < 0 { workspace.lock = handle; }
    else { workspace.root_locks[index] = handle; }
    return true;
}

fn open_named_root(workspace: Workspace&, guest_path: const u8[:], host_path: const u8[:]) -> bool {
    if workspace.ro_count >= protocol::MAX_RO_ROOTS || guest_path.len == 0 ||
       workspace.ro_paths_len + guest_path.len + 1 > workspace.ro_paths.len { return false; }
    var wide: u16[32768] = [0; 32768];
    if host_path.len == 0 || host_path.len >= wide.len { return false; }
    let count = knix_win::utf8_to_wide(65001, 8, host_path[0], host_path.len as i32, wide[..], wide.len - 1);
    if count <= 0 { return false; }
    let root = knix_win::open_file(wide[..], READ_DATA | TRAVERSE | READ_ATTRIBUTES | posix::READ_EA | SYNCHRONIZE, SHARE_ALL,
                                  0, 3, 0x02000000 | OPEN_REPARSE_POINT, 0);
    if root == 0xffffffffffffffff { return false; }
    let stat = native_metadata(root);
    if stat.result < 0 || (stat.attributes & protocol::DIRECTORY) == 0 {
        knix_win::close_handle(root);
        return false;
    }
    if workspace.scratch == 0 {
        workspace.scratch = knix_win::heap_alloc(knix_win::heap(), 0, EA_OFFSET + (posix::MAX_MODE_PACKET as u64));
        if workspace.scratch == 0 {
            knix_win::close_handle(root);
            return false;
        }
    }
    let idx = workspace.ro_count;
    workspace.ro_roots[idx] = root;
    workspace.ro_inodes[idx] = stat.inode;
    workspace.ro_devices[idx] = stat.device;
    for byte in guest_path {
        workspace.ro_paths[workspace.ro_paths_len] = byte;
        workspace.ro_paths_len += 1;
    }
    workspace.ro_paths[workspace.ro_paths_len] = 0;
    workspace.ro_paths_len += 1;
    workspace.ro_count += 1;
    return true;
}

fn release(workspace: Workspace&) {
    shared::dispose(workspace.cache);
    for entry in workspace.entries { if entry.handle != 0 { knix_win::close_handle(entry.handle); } }
    if workspace.lock != 0 { knix_win::close_handle(workspace.lock); }
    if workspace.root != 0 { knix_win::close_handle(workspace.root); }
    for i in workspace.ro_count {
        if workspace.root_locks[i] != 0 { knix_win::close_handle(workspace.root_locks[i]); }
        if workspace.ro_roots[i] != 0 { knix_win::close_handle(workspace.ro_roots[i]); }
    }
    if workspace.scratch != 0 { knix_win::heap_free(knix_win::heap(), 0, workspace.scratch); }
}

fn token_index(workspace: const Workspace&, token: u64) -> i64 {
    if token != 0 {
        for i in TOKEN_LIMIT {
            if workspace.entries[i].token == token { return i; }
        }
    }
    return -1;
}

fn host_name(path: const u8[:], wide: u16[:]) -> i64 {
    if path.len == 0 { return 0; }
    if path == "." || path == ".." { return protocol::DENIED; }
    for byte in path {
        if byte < 32 || byte == 47 || byte == 92 || byte == 58 || byte == 42 || byte == 63 { return protocol::INVALID_REQUEST; }
    }
    let length = knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, wide[..], wide.len as i32) as i64;
    if length == 0 { return protocol::INVALID_REQUEST; }
    return length;
}

fn open_component(workspace: const Workspace&, root: u64, path: const u8[:], access: u32,
                 disposition: u32, options: u32, creation: posix::Permissions = posix::Permissions {},
                 link_target: const u8[:] = "") -> u64, i64, bool {
    if path.len == 0 {
        if disposition != FILE_OPEN { return 0, protocol::ALREADY_EXISTS, false; }
        if (options & NON_DIRECTORY) != 0 || (access & (WRITE_DATA | APPEND_DATA | DELETE)) != 0 {
            return 0, protocol::IS_DIRECTORY, false;
        }
        var duplicate: u64 = 0;
        let process = knix_win::current_process();
        if knix_win::duplicate_handle(process, root, process, duplicate, 0, 0, 2) == 0 {
            return 0, protocol::FAILED, false;
        }
        return duplicate, 0, false;
    }
    var wide: u16[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let length = host_name(path, wide[..]);
    if length < 0 { return 0, length, false; }
    let bytes = (length as u64) * 2;
    let name: u64[2] = [bytes | (bytes << 16), workspace.scratch + 16];
    knix_win::copy_native_words2(workspace.scratch, name, 16);
    knix_win::copy_native_wide4096(workspace.scratch + 16, wide, bytes);
    var ea: u64 = 0;
    var ea_size: u32 = 0;
    if creation.mode != posix::NO_MODE {
        var packet: u8[posix::MAX_MODE_PACKET] = [0; posix::MAX_MODE_PACKET];
        ea_size = posix::mode_packet(creation, packet[..], link_target) as u32;
        ea = workspace.scratch + EA_OFFSET;
        knix_win::copy_native_bytes(ea, packet[0], ea_size);
    }
    // OBJECT_ATTRIBUTES and UNICODE_STRING have the Win64 pointer layout.
    let attributes: u64[6] = [48, root, workspace.scratch, OBJ_DONT_REPARSE, 0, 0];
    var status: u64[2] = [0; 2];
    var handle: u64 = 0;
    let rights = access | SYNCHRONIZE | READ_ATTRIBUTES | posix::READ_EA;
    let open_options = options | SYNCHRONOUS | OPEN_REPARSE_POINT;
    var result = create(handle, rights, attributes, status, 0, 0, SHARE_ALL, disposition, open_options, ea, ea_size);
    let defaults = if (options & DIRECTORY) != 0 { protocol::DIRECTORY } else { 0 };
    if ea_size != 0 && link_target.len == 0 && creation.mode == posix::default_mode(defaults) &&
       creation.owners == protocol::DEFAULT_OWNERS && error(result) == protocol::OP_NOT_SUPPORTED {
        result = create(handle, rights, attributes, status, 0, 0, SHARE_ALL, disposition, open_options, 0, 0);
    }
    return handle, error(result), result >= 0 && status[1] == 2;
}

fn open_relative(workspace: const Workspace&, root: u64, path: const u8[:], access: u32,
                 disposition: u32, options: u32, mode: u64 = posix::NO_MODE, guest_walk: bool = true,
                 link_target: const u8[:] = "") -> u64, i64, bool {
    var parent = root;
    defer { if parent != root { knix_win::close_handle(parent); } }
    if guest_walk && path.len != 0 {
        let problem = check_directory_mode(workspace, parent, 1);
        if problem < 0 { return 0, problem, false; }
    }
    var start: i64 = 0;
    for byte, end in path {
        if byte != 47 { continue; }
        if end == start || end + 1 == path.len { return 0, protocol::INVALID_REQUEST, false; }
        let handle, problem, _ = open_component(workspace, parent, path[start..end], TRAVERSE, FILE_OPEN, DIRECTORY);
        if problem < 0 { return 0, problem, false; }
        let info = native_metadata(handle);
        let check = if info.result < 0 || !guest_walk { info.result } else { check_mode(workspace, handle, info.attributes, 1) };
        if check < 0 {
            knix_win::close_handle(handle);
            return 0, check, false;
        }
        if parent != root { knix_win::close_handle(parent); }
        parent = handle;
        start = end + 1;
    }
    var creation = posix::Permissions {};
    if disposition != FILE_OPEN {
        let file, problem = directory_permissions(parent);
        if problem < 0 { return 0, problem, false; }
        if !permitted(workspace, file, protocol::DIRECTORY, 3) { return 0, protocol::DENIED, false; }
        let inherit = (file.mode & 0x400) != 0;
        let own_group = protocol::group(workspace.identity);
        let gid = if inherit { protocol::group(file.owners) } else { own_group };
        let uid = protocol::owner(workspace.identity);
        creation = posix::Permissions { mode: mode, owners: protocol::owners(uid, gid) };
        if inherit && (options & DIRECTORY) != 0 { creation.mode |= 0x400; }
        else if uid != 0 && !in_group(workspace, gid) { creation.mode &= ~(0x400 as u64); }
    }
    return open_component(workspace, parent, path[start..], access, disposition, options, creation, link_target);
}

fn resize(handle: u64, bytes: u64) -> i64 {
    if bytes > 0x7fffffffffffffff { return protocol::INVALID_REQUEST; }
    var status: u64[2] = [0; 2];
    return error(set_information_word(handle, status, bytes, 8, FILE_END_OF_FILE_INFORMATION));
}

fn cached_bytes(size: u64, offset: u64) -> u64 {
    return if size > offset { min(size - offset, shared::PAGE) } else { 0 };
}

fn observe_cache_size(cache: shared::Cache&, file: i64) -> i64 {
    var measured: i64 = 0;
    if knix_win::file_size(cache.files[file].handle, measured) == 0 || measured < 0 { return protocol::FAILED; }
    let size = measured as u64;
    let previous = cache.files[file].size;
    if size <= previous {
        cache_resize(cache, file, size);
        return 0;
    }
    for entry, slot in cache.pages {
        if entry.file != file { continue; }
        let before = cached_bytes(previous, entry.offset);
        let after = cached_bytes(size, entry.offset);
        if before == after { continue; }
        let count = after - before;
        let position = (entry.offset + before) as i64;
        var bytes: u8[shared::PAGE] = [0; shared::PAGE];
        var status: u64[2] = [0; 2];
        let result = error(read_at(cache.files[file].handle, 0, 0, 0, status, bytes[0], count as u32, position, 0));
        if result < 0 { return result; }
        knix_win::copy_native_bytes(shared::contents(cache, slot) + before, bytes[0], count);
        knix_win::copy_native_bytes(shared::clean_copy(cache, slot) + before, bytes[0], count);
    }
    shared::publish_size(cache, file, size);
    return 0;
}

fn open_cache_file(cache: shared::Cache&, entry: Entry, writable: bool) -> i64, bool {
    var file = shared::find_file(cache, entry.device, entry.inode);
    if file >= 0 && (cache.files[file].writable || !writable) { return file, false; }
    let created = file < 0;
    if created {
        file = 0;
        while file < shared::FILE_LIMIT && cache.files[file].handle != 0 { file += 1; }
        if file == shared::FILE_LIMIT { return protocol::NO_MEMORY, false; }
    }
    let local_process = knix_win::current_process();
    var retained: u64 = 0;
    if knix_win::duplicate_handle(local_process, entry.handle, local_process, retained, 0, 0, 2) == 0 {
        return protocol::FAILED, false;
    }
    if !created {
        knix_win::close_handle(cache.files[file].handle);
        cache.files[file].handle = retained;
        cache.files[file].writable = writable;
        return file, false;
    }
    // This duplicate retains an already admitted file handle.
    let info = native_metadata(retained);
    if info.result < 0 {
        knix_win::close_handle(retained);
        return info.result, false;
    }
    cache.files[file] = shared::File { handle: retained, identity: cache.next_file_identity, device: entry.device,
                                          inode: entry.inode, writable: writable };
    cache.next_file_identity += 1;
    shared::publish_size(cache, file, info.size);
    return file, true;
}

fn forget_cache_file(cache: shared::Cache&, file: i64) {
    knix_win::close_handle(cache.files[file].handle);
    cache.files[file] = shared::File {};
    shared::publish_size(cache, file, 0);
}

fn load_cache_page(cache: const shared::Cache&, file: i64, offset: u64, slot: i64) -> i64 {
    var bytes: u8[shared::PAGE] = [0; shared::PAGE];
    let count = cached_bytes(cache.files[file].size, offset);
    if count != 0 {
        var status: u64[2] = [0; 2];
        let position = offset as i64;
        let result = error(read_at(cache.files[file].handle, 0, 0, 0, status, bytes[0], count as u32, position, 0));
        if result < 0 { return result; }
    }
    knix_win::copy_native_bytes(shared::contents(cache, slot), bytes[0], shared::PAGE);
    knix_win::copy_native_bytes(shared::clean_copy(cache, slot), bytes[0], shared::PAGE);
    return 0;
}

fn acquire_shared(cache: shared::Cache&, worker: u64, entry: Entry, request: protocol::Request,
                  output: u8[:]) -> protocol::Reply {
    let writable = request.flags == 1;
    if (entry.attributes & protocol::DIRECTORY) != 0 { return protocol::Reply { result: protocol::IS_DIRECTORY }; }
    if (entry.flags & protocol::ACCESS_READ) == 0 || (writable && (entry.flags & protocol::ACCESS_WRITE) == 0) {
        return protocol::Reply { result: protocol::DENIED };
    }
    let count = output.len / 4;
    if request.flags > 1 || output.len == 0 || output.len % 4 != 0 || request.offset % shared::PAGE != 0 ||
       request.offset > 0x7fffffffffffffff - (count as u64) * shared::PAGE {
        return protocol::Reply { result: protocol::INVALID_REQUEST };
    }
    var binding: i64 = 0;
    while binding < shared::LEASE_LIMIT && cache.leases[binding].token != 0 { binding += 1; }
    if binding == shared::LEASE_LIMIT || !shared::start(cache, worker) {
        return protocol::Reply { result: protocol::NO_MEMORY };
    }
    let file, created = open_cache_file(cache, entry, writable);
    if file < 0 { return protocol::Reply { result: file }; }
    var pinned: i64 = 0;
    var committed = false;
    defer {
        if !committed {
            for i in pinned { shared::unpin(cache, file, request.offset + (i as u64) * shared::PAGE); }
            if created { forget_cache_file(cache, file); }
        }
    }
    let observed = observe_cache_size(cache, file);
    if observed < 0 { return protocol::Reply { result: observed }; }
    for page in count {
        let offset = request.offset + (page as u64) * shared::PAGE;
        let slot, fresh = shared::pin(cache, file, offset);
        if slot < 0 { return protocol::Reply { result: protocol::NO_MEMORY }; }
        pinned += 1;
        if fresh {
            let loaded = load_cache_page(cache, file, offset, slot);
            if loaded < 0 { return protocol::Reply { result: loaded }; }
        }
        for byte in 4 { output[page * 4 + byte] = ((slot >> (8 * byte)) & 255) as u8; }
    }
    let token = cache.next_token;
    cache.next_token += 1;
    cache.files[file].leases += 1;
    cache.leases[binding] = shared::Lease { token, file, request.offset, count };
    committed = true;
    return protocol::Reply { result: output.len, inode: token, attributes: file as u64,
                             device: cache.worker_section, links: cache.files[file].identity };
}

fn flush_cache_page(cache: const shared::Cache&, file: i64, slot: i64, limit: u64) -> i64 {
    let offset = cache.pages[slot].offset;
    let count = cached_bytes(limit, offset) as i64;
    if count == 0 { return 0; }
    var current: u8[shared::PAGE] = [0; shared::PAGE];
    var clean: u8[shared::PAGE] = [0; shared::PAGE];
    knix_win::read_native_bytes(current[0], shared::contents(cache, slot), count as u64);
    knix_win::read_native_bytes(clean[0], shared::clean_copy(cache, slot), count as u64);
    if current[..count] == clean[..count] { return 0; }
    let handle = cache.files[file].handle;
    var begin: i64 = 0;
    while begin < count {
        while begin < count && current[begin] == clean[begin] { begin += 1; }
        if begin == count { break; }
        var end = begin + 1;
        while end < count && current[end] != clean[end] { end += 1; }
        let position = (offset + (begin as u64)) as i64;
        var status: u64[2] = [0; 2];
        let result = error(write_at(handle, 0, 0, 0, status, current[begin], (end - begin) as u32, position, 0));
        if result < 0 { return result; }
        if status[1] == 0 || status[1] > ((end - begin) as u64) { return protocol::FAILED; }
        knix_win::copy_native_bytes(shared::clean_copy(cache, slot) + (begin as u64), current[begin], status[1]);
        begin += status[1] as i64;
    }
    return 0;
}

fn sync_cached_file(cache: shared::Cache&, file: i64, start: u64, end: u64, limit: u64, stable: bool) -> i64 {
    let observed = observe_cache_size(cache, file);
    if observed < 0 { return observed; }
    if !cache.files[file].writable { return 0; }
    let size = min(cache.files[file].size, limit);
    for entry, slot in cache.pages {
        if entry.file != file || entry.offset < start || entry.offset >= end { continue; }
        let status = flush_cache_page(cache, file, slot, size);
        if status < 0 { return status; }
    }
    if !stable { return 0; }
    var status: u64[2] = [0; 2];
    return error(flush(cache.files[file].handle, status));
}

fn sync_mapping(cache: shared::Cache&, request: protocol::Request) -> i64 {
    let index = shared::lease_index(cache, request.token);
    if index < 0 { return protocol::INVALID_HANDLE; }
    let lease = cache.leases[index];
    let length = (lease.pages as u64) * shared::PAGE;
    let drop = request.operation == protocol::DROP_MAPPING;
    if request.flags > 1 || (drop && request.flags != 0) { return protocol::INVALID_REQUEST; }
    let relative = if drop { 0 as u64 } else { request.offset };
    let bytes = if drop { length } else { request.target };
    if relative > length || bytes > length - relative || relative % shared::PAGE != 0 || bytes % shared::PAGE != 0 {
        return protocol::INVALID_REQUEST;
    }
    let start = lease.offset + relative;
    let result = sync_cached_file(cache, lease.file, start, start + bytes, 0xffffffffffffffff, request.flags == 1);
    if result < 0 || !drop { return result; }
    for page in lease.pages { shared::unpin(cache, lease.file, lease.offset + (page as u64) * shared::PAGE); }
    cache.leases[index] = shared::Lease {};
    cache.files[lease.file].leases -= 1;
    if cache.files[lease.file].leases == 0 { forget_cache_file(cache, lease.file); }
    return 0;
}

fn flush_mappings(workspace: Workspace&) -> i64 {
    let cache: shared::Cache& = workspace.cache;
    for entry, file in cache.files {
        if entry.handle == 0 { continue; }
        let result = sync_cached_file(cache, file, 0, 0xffffffffffffffff, 0xffffffffffffffff, true);
        if result < 0 { return result; }
    }
    return 0;
}

fn cache_resize(cache: shared::Cache&, file: i64, size: u64) {
    let previous = cache.files[file].size;
    if size == previous { return; }
    let zeros: u8[shared::PAGE] = [0; shared::PAGE];
    for entry, slot in cache.pages {
        if entry.file != file { continue; }
        let before = cached_bytes(previous, entry.offset);
        let after = cached_bytes(size, entry.offset);
        if before == after { continue; }
        let first = min(before, after);
        // The partial page beyond EOF never carries data into the file on growth.
        knix_win::copy_native_bytes(shared::contents(cache, slot) + first, zeros[0], shared::PAGE - first);
        knix_win::copy_native_bytes(shared::clean_copy(cache, slot) + first, zeros[0], shared::PAGE - first);
    }
    shared::publish_size(cache, file, size);
}

fn resize_file(workspace: Workspace&, handle: u64, identity: protocol::Reply, size: u64,
               maximum: u64 = protocol::UNLIMITED_SIZE) -> i64 {
    if size > MAX_FILE_SIZE { return protocol::INVALID_REQUEST; }
    let mutex = lock_metadata(identity);
    if mutex == 0 { return protocol::FAILED; }
    defer { knix_win::release_mutex(mutex); knix_win::close_handle(mutex); }
    let needs_check = size > maximum;
    let protect_tail = needs_check && size < MAX_FILE_SIZE;
    // Cache writeback uses a separate handle and only touches bytes we retain.
    var overlap: u64[4] = [0, 0, size, 0];
    let lock_size = MAX_FILE_SIZE - size;
    if protect_tail && !lock_file_tail(handle, lock_size, overlap) { return native_error(knix_win::last_error()); }
    defer { if protect_tail { unlock_file_tail(handle, lock_size, overlap); } }
    if needs_check {
        var current: i64 = 0;
        if knix_win::file_size(handle, current) == 0 { return native_error(knix_win::last_error()); }
        if current < 0 || size > (current as u64) { return protocol::FILE_LIMIT; }
    }
    let file = shared::find_file(workspace.cache, identity.device, identity.inode);
    if file >= 0 {
        let status = sync_cached_file(workspace.cache, file, 0, 0xffffffffffffffff, size, false);
        if status < 0 { return status; }
    }
    let result = resize(handle, size);
    if file >= 0 && result == 0 { cache_resize(workspace.cache, file, size); }
    return result;
}

fn coherent_io(cache: shared::Cache&, file: i64, offset: u64, bytes: u8[:], writing: bool) {
    var done: i64 = 0;
    var current: u8[shared::PAGE] = [0; shared::PAGE];
    var clean: u8[shared::PAGE] = [0; shared::PAGE];
    while done < bytes.len {
        let at = offset + (done as u64);
        let page = at & ~(shared::PAGE - 1);
        let inside = at - page;
        let count = min(bytes.len - done, (shared::PAGE - inside) as i64);
        let slot = shared::find_page(cache, file, page);
        if slot >= 0 {
            let view = shared::contents(cache, slot) + inside;
            let baseline = shared::clean_copy(cache, slot) + inside;
            if writing {
                knix_win::copy_native_bytes(view, bytes[done], count as u64);
                knix_win::copy_native_bytes(baseline, bytes[done], count as u64);
            } else {
                knix_win::read_native_bytes(current[0], view, count as u64);
                knix_win::read_native_bytes(clean[0], baseline, count as u64);
                for i in count {
                    if current[i] != clean[i] { bytes[done + i] = current[i]; }
                    else {
                        current[i] = bytes[done + i];
                        clean[i] = bytes[done + i];
                    }
                }
                knix_win::copy_native_bytes(view, current[0], count as u64);
                knix_win::copy_native_bytes(baseline, clean[0], count as u64);
            }
        }
        done += count;
    }
}

fn open_description(workspace: const Workspace&, root: u64, path: const u8[:], desired: u32,
                    disposition: u32, options: u32, creation_mode: u64, guest_walk: bool,
                    try_metadata_rights: bool) -> u64, i64, bool, u32 {
    if try_metadata_rights && path.len != 0 {
        let choices: u32[3] = [posix::WRITE_EA | posix::WRITE_ATTRIBUTES, posix::WRITE_EA, posix::WRITE_ATTRIBUTES];
        for rights in choices {
            let opened, result, created = open_relative(workspace, root, path, desired | rights,
                                                        disposition, options, creation_mode, guest_walk);
            if result >= 0 { return opened, result, created, rights; }
            if result != protocol::DENIED && result != protocol::WRITE_PROTECTED {
                return 0, result, false, 0;
            }
        }
    }
    let opened, result, created = open_relative(workspace, root, path, desired, disposition, options, creation_mode, guest_walk);
    return opened, result, created, 0;
}

fn open_entry(workspace: Workspace&, root: u64, path: const u8[:], flags: u64, creation_mode: u64, anchor: bool,
              guest_walk: bool = true, root_index: i64 = -1) -> protocol::Reply {
    let traversing = (flags & protocol::TRAVERSE_DIRECTORY) != 0;
    let path_only = (flags & protocol::PATH_ONLY) != 0;
    let keep_link = (flags & protocol::KEEP_LINK) != 0;
    let path_flags = protocol::PATH_ONLY | protocol::KEEP_LINK | protocol::OPEN_DIRECTORY;
    let traverse_flags = protocol::OPEN_DIRECTORY | protocol::TRAVERSE_DIRECTORY;
    if (flags & ~protocol::OPEN_FLAGS) != 0 || creation_mode > posix::MODE_MASK ||
       (traversing && flags != traverse_flags) || (anchor && !traversing) ||
       (path_only && (flags & ~path_flags) != 0) || (keep_link && !path_only) ||
       (!path_only && !traversing && (flags & (protocol::ACCESS_READ | protocol::ACCESS_WRITE)) == 0) ||
       (flags & (protocol::CREATE_FILE | protocol::OPEN_DIRECTORY)) == (protocol::CREATE_FILE | protocol::OPEN_DIRECTORY) {
        return protocol::Reply { result: protocol::INVALID_REQUEST };
    }
    let reading = (flags & protocol::ACCESS_READ) != 0;
    let writable = (flags & protocol::ACCESS_WRITE) != 0;
    let truncate = (flags & protocol::TRUNCATE) != 0;
    let creating = (flags & protocol::CREATE_FILE) != 0;
    if read_only(workspace, root_index) && (writable || truncate || creating) {
        return protocol::Reply { result: protocol::WRITE_PROTECTED };
    }
    var slot: i64 = 0;
    while slot < TOKEN_LIMIT && workspace.entries[slot].token != 0 { slot += 1; }
    if slot == TOKEN_LIMIT { return protocol::Reply { result: protocol::TOO_MANY_HANDLES }; }
    let exclusive = creating && (flags & protocol::EXCLUSIVE) != 0;
    let directory = (flags & protocol::OPEN_DIRECTORY) != 0;
    if directory && (writable || truncate) { return protocol::Reply { result: protocol::IS_DIRECTORY }; }
    let desired = (if reading { READ_DATA } else { 0 as u32 }) |
                  (if traversing { TRAVERSE } else { 0 as u32 }) |
                  (if writable || truncate { WRITE_DATA | APPEND_DATA } else { 0 as u32 });
    let options = if directory { DIRECTORY } else if creating || writable || truncate { NON_DIRECTORY } else { 0 as u32 };
    var handle: u64 = 0;
    var problem = protocol::NOT_FOUND;
    var created = false;
    var metadata_rights: u32 = 0;
    let try_meta = !traversing && !read_only(workspace, root_index);
    if !exclusive {
        handle, problem, created, metadata_rights = open_description(workspace, root, path, desired, FILE_OPEN, options,
                                                               posix::NO_MODE, guest_walk, try_meta);
    }
    if problem == protocol::NOT_FOUND && creating {
        let disposition = if exclusive { FILE_CREATE } else { FILE_OPEN_IF };
        handle, problem, created, metadata_rights = open_description(workspace, root, path, desired, disposition, options,
                                                               creation_mode, guest_walk, try_meta);
    }
    if problem < 0 { return protocol::Reply { result: problem }; }
    var reply = metadata(workspace, handle, root_index);
    // Opening and inspecting an inode should not count as a guest data read.
    let access_time_fixed = !read_only(workspace, root_index) && reply.result >= 0 && (metadata_rights & posix::WRITE_ATTRIBUTES) != 0 && preserve_access_time(handle);
    if reply.result == 0 && !created && guest_walk {
        let access = (if reading { 4 as u64 } else { 0 }) |
                     (if traversing { 1 as u64 } else { 0 }) |
                     (if writable || truncate { 2 as u64 } else { 0 });
        let file, failure = posix::permissions(handle, reply.attributes);
        reply.result = if failure < 0 { failure }
                       else if file.link_length != 0 && !keep_link { protocol::REDIRECTED }
                       else if permitted(workspace, file, reply.attributes, access) { 0 }
                       else { protocol::DENIED };
        if file.link_length != 0 { reply.attributes |= protocol::SYMBOLIC_LINK; }
    }
    if reply.result == 0 && truncate { reply.result = resize_file(workspace, handle, reply, 0); }
    if reply.result < 0 {
        knix_win::close_handle(handle);
        return reply;
    }
    let token = workspace.next_token;
    workspace.next_token += 1;
    if anchor { knix_win::close_handle(handle); }
    let _, r_inode, _ = root_info(workspace, root_index);
    if read_only(workspace, root_index) { reply.attributes |= protocol::MOUNT_READ_ONLY; }
    workspace.entries[slot] = Entry { handle: if anchor { 0 } else { handle }, token: token, attributes: reply.attributes, flags: flags,
                                     is_root: reply.inode == r_inode && (reply.attributes & protocol::DIRECTORY) != 0,
                                     inode: reply.inode, device: reply.device, metadata_rights: metadata_rights,
                                     access_time_fixed: access_time_fixed, root_index: root_index };
    reply.result = token as i64;
    return reply;
}

fn sticky_owner_required(identity: u64, parent: posix::Permissions) -> bool {
    let uid = protocol::owner(identity);
    return (parent.mode & 0x200) != 0 && uid != 0 && uid != protocol::owner(parent.owners);
}

fn check_victim_owner(workspace: const Workspace&, handle: u64, attributes: u64) -> i64 {
    let file, problem = posix::permissions(handle, attributes);
    if problem < 0 { return problem; }
    return if protocol::owner(workspace.identity) == protocol::owner(file.owners) { 0 } else { protocol::NOT_PERMITTED };
}

fn node_change(workspace: const Workspace&, root: u64, request: protocol::Request,
               path: const u8[:], other: const u8[:], root_index: i64 = -1) -> i64 {
    let mkdir = request.operation == protocol::MKDIR;
    let symlink = request.operation == protocol::SYMLINK;
    let rename = request.operation == protocol::RENAME;
    let creating = mkdir || symlink;
    if path.len == 0 { return if creating { protocol::ALREADY_EXISTS } else { protocol::DENIED }; }
    let allowed = if creating { 0 } else if rename { protocol::RENAME_NOREPLACE | protocol::RENAME_DIRECTORY } else { 1 };
    if (request.flags & ~allowed) != 0 { return protocol::INVALID_REQUEST; }
    let directory = if rename { (request.flags & protocol::RENAME_DIRECTORY) != 0 } else { mkdir || request.flags == 1 };
    let options = if directory { DIRECTORY } else if !rename { NON_DIRECTORY } else { 0 as u32 };
    if request.offset > posix::MODE_MASK { return protocol::INVALID_REQUEST; }
    if symlink {
        if other.len == 0 { return protocol::NOT_FOUND; }
        if other.len > posix::MAX_LINK_TARGET { return protocol::NAME_TOO_LONG; }
        for byte in other { if byte == 0 { return protocol::INVALID_REQUEST; } }
    }
    var source = posix::Permissions {};
    if !creating {
        for byte in path { if byte == 47 { return protocol::INVALID_REQUEST; } }
        let permissions, status = directory_permissions(root);
        if status < 0 { return status; }
        if !permitted(workspace, permissions, protocol::DIRECTORY, 3) { return protocol::DENIED; }
        source = permissions;
    }
    let access = if creating { 0 as u32 } else { DELETE };
    let mode = if symlink { 0x1ff } else if mkdir { request.offset } else { posix::NO_MODE };
    let handle, problem, _ = open_relative(workspace, root, path, access, if creating { FILE_CREATE } else { FILE_OPEN },
                                          options, mode, link_target: if symlink { other } else { "" });
    if problem < 0 { return problem; }
    defer knix_win::close_handle(handle);
    let stat = metadata(workspace, handle, root_index);
    if stat.result < 0 { return stat.result; }
    if creating { return 0; }
    if sticky_owner_required(workspace.identity, source) {
        let permission = check_victim_owner(workspace, handle, stat.attributes);
        if permission < 0 { return permission; }
    }
    var status: u64[2] = [0; 2];
    if !rename {
        return error(set_disposition(handle, status, DELETE_POSIX, 4, FILE_DISPOSITION_INFORMATION_EX));
    }
    if other.len == 0 { return protocol::DENIED; }
    let target, close_target, target_problem = base_handle(workspace, request.target);
    if target_problem < 0 { return target_problem; }
    defer { if close_target { knix_win::close_handle(target); } }
    var end = other.len;
    while end > 0 && other[end - 1] != 47 { end -= 1; }
    var parent = target;
    if end > 0 {
        let native, failure, _ = open_relative(workspace, target, other[..end - 1], TRAVERSE, FILE_OPEN, DIRECTORY);
        if failure < 0 { return failure; }
        parent = native;
    }
    defer { if end > 0 { knix_win::close_handle(parent); } }
    let destination, target_problem = directory_permissions(parent);
    if target_problem < 0 { return target_problem; }
    if !permitted(workspace, destination, protocol::DIRECTORY, 3) { return protocol::DENIED; }
    let replace = (request.flags & protocol::RENAME_NOREPLACE) == 0;
    let sticky = sticky_owner_required(workspace.identity, destination);
    if replace && (sticky || stat.links > 1) {
        let existing, failure, _ = open_component(workspace, parent, other[end..], 0, FILE_OPEN, 0);
        if failure >= 0 {
            defer knix_win::close_handle(existing);
            let about = if sticky { metadata(workspace, existing, root_index) } else { native_metadata(existing) };
            // Linux preserves both names when source and destination are aliases of the same inode.
            if about.result == 0 && about.device == stat.device && about.inode == stat.inode { return 0; }
            if sticky {
                if about.result < 0 { return about.result; }
                let permission = check_victim_owner(workspace, existing, about.attributes);
                if permission < 0 { return permission; }
            }
        } else if sticky && failure != protocol::NOT_FOUND { return failure; }
    }
    var wide: u16[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let units = host_name(other[end..], wide[..]);
    if units <= 0 { return if units < 0 { units } else { protocol::INVALID_REQUEST }; }
    let length = (units as u64) * 2;
    let flags = if replace { RENAME_REPLACE_POSIX } else { 0 as u64 };
    let info: u64[3] = [flags, parent, length];
    knix_win::copy_native_word_slice(workspace.scratch, info[..], 24);
    knix_win::copy_native_wide(workspace.scratch + 20, wide[..], length);
    return error(set_rename(handle, status, workspace.scratch, (20 + length) as u32, FILE_RENAME_INFORMATION_EX));
}

fn lock_file_tail(handle: u64, length: u64, overlap: u64[4]&) -> bool {
    return knix_win::lock_file(handle, EXCLUSIVE_LOCK_NOWAIT, 0, (length & 0xffffffff) as u32,
                               (length >> 32) as u32, overlap) != 0;
}

fn unlock_file_tail(handle: u64, length: u64, overlap: u64[4]&) {
    knix_win::unlock_file(handle, 0, (length & 0xffffffff) as u32, (length >> 32) as u32, overlap);
}

fn data_transfer(cache: shared::Cache&, entry: Entry, request: protocol::Request, data: u8[:]) -> protocol::Reply {
    let writing = request.operation == protocol::WRITE;
    let required = if writing { protocol::ACCESS_WRITE } else { protocol::ACCESS_READ };
    if (entry.attributes & protocol::DIRECTORY) != 0 { return protocol::Reply { result: protocol::IS_DIRECTORY }; }
    if (entry.flags & required) == 0 { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
    if request.offset > MAX_FILE_SIZE || request.flags > 1 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
    let append = writing && request.flags == 1;
    if data.len == 0 { return protocol::Reply {}; }
    let limited = writing && request.extra != protocol::UNLIMITED_SIZE;
    let locked_append = limited && append;
    let mutex = if locked_append { lock_metadata(protocol::Reply { device: entry.device, inode: entry.inode }) } else { 0 };
    if locked_append && mutex == 0 { return protocol::Reply { result: protocol::FAILED }; }
    defer { if mutex != 0 { knix_win::release_mutex(mutex); knix_win::close_handle(mutex); } }
    var overlap: u64[4] = [0; 4];
    if locked_append && !lock_file_tail(entry.handle, MAX_FILE_SIZE, overlap) {
        return protocol::Reply { result: native_error(knix_win::last_error()) };
    }
    defer { if locked_append { unlock_file_tail(entry.handle, MAX_FILE_SIZE, overlap); } }
    var offset = if append && !limited { -1 } else { request.offset as i64 };
    if locked_append && knix_win::file_size(entry.handle, offset) == 0 {
        return protocol::Reply { result: native_error(knix_win::last_error()) };
    }
    if limited && (offset < 0 || (offset as u64) >= request.extra) { return protocol::Reply { result: protocol::FILE_LIMIT }; }
    let count = if limited { min(data.len as u64, request.extra - (offset as u64)) } else { data.len as u64 };
    let file = shared::find_file(cache, entry.device, entry.inode);
    if file >= 0 {
        let observed = observe_cache_size(cache, file);
        if observed < 0 { return protocol::Reply { result: observed }; }
    }
    var status: u64[2] = [0; 2];
    let raw = if writing { write_at(entry.handle, 0, 0, 0, status, data[0], count as u32, offset, 0) }
              else { read_at(entry.handle, 0, 0, 0, status, data[0], count as u32, offset, 0) };
    let result = error(raw);
    if result < 0 { return protocol::Reply { result: result }; }
    if status[1] > count { return protocol::Reply { result: protocol::FAILED }; }
    let transferred = status[1];
    var end = (if locked_append { offset as u64 } else { request.offset }) + transferred;
    if append && !limited {
        let problem = error(query_info_word(entry.handle, status, end, 8, FILE_POSITION_INFORMATION));
        if problem != 0 { return protocol::Reply { result: problem }; }
    }
    if file >= 0 && transferred != 0 {
        if writing && end > cache.files[file].size { cache_resize(cache, file, end); }
        coherent_io(cache, file, end - transferred, data[..(transferred as i64)], writing);
    }
    return protocol::Reply { result: transferred as i64, size: end };
}

fn directory_entry(workspace: Workspace&, index: i64, cookie: u64, data: u8[:]) -> protocol::Reply {
    let entry = workspace.entries[index];
    if (entry.attributes & protocol::DIRECTORY) == 0 { return protocol::Reply { result: protocol::NOT_DIRECTORY }; }
    var restart: u8 = if workspace.scan_token == entry.token && cookie == entry.cursor { 0 } else { 1 };
    workspace.scan_token = entry.token;
    var cursor = if restart == 0 { entry.cursor } else { 0 };
    let packet_bytes: u32 = 616;
    var wide: u16[256] = [0; 256];
    var status: u64[2] = [0; 2];
    while true {
        let raw = query_directory(entry.handle, 0, 0, 0, status, workspace.scratch, packet_bytes,
                                  FILE_ID_BOTH_DIRECTORY_INFORMATION, 1, 0, restart);
        restart = 0;
        let code = raw as! u32;
        if code == 0x80000006 || code == 0xc000000f { return protocol::Reply {}; }
        if raw < 0 { return protocol::Reply { result: error(raw) }; }
        cursor += 1;
        workspace.entries[index].cursor = cursor;
        if cursor <= cookie { continue; }
        let length = min(status[1], packet_bytes) as i64;
        if length < DIRECTORY_NAME_AT { return protocol::Reply { result: protocol::FAILED }; }
        var fields: u64[2] = [0; 2];
        knix_win::read_native_words(fields[0], workspace.scratch + 56, 8);
        knix_win::read_native_words(fields[1], workspace.scratch + 96, 8);
        let attributes = (fields[0] & 0xffffffff) as u32;
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 { continue; }
        let bytes = (fields[0] >> 32) as i64;
        if bytes == 0 || (bytes & 1) != 0 || bytes > length - DIRECTORY_NAME_AT || bytes / 2 > wide.len {
            return protocol::Reply { result: protocol::FAILED };
        }
        if data.len == 0 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
        knix_win::read_native_wide(wide[..], workspace.scratch + (DIRECTORY_NAME_AT as u64), bytes as u64);
        let count = knix_win::wide_to_utf8(65001, 0x80, wide[..], (bytes / 2) as i32, data[0], data.len as i32, 0, 0);
        if count == 0 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
        let inode = if entry.is_root && data[..(count as i64)] == ".." { 0 } else { fields[1] };
        let kind = if (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 { protocol::DIRECTORY }
                   else { link_dirent(workspace, entry.handle, fields[1], data[..(count as i64)], entry.root_index) };
        return protocol::Reply { result: count, size: cursor, inode: inode, attributes: kind };
    }
    return protocol::Reply { result: protocol::FAILED };
}

fn link_dirent(workspace: const Workspace&, parent: u64, inode: u64, name: const u8[:], root_index: i64 = -1) -> u64 {
    let handle, status, _ = open_component(workspace, parent, name, 0, FILE_OPEN, NON_DIRECTORY);
    if status < 0 { return 0; }
    defer knix_win::close_handle(handle);
    let about = metadata(workspace, handle, root_index);
    if about.result < 0 || about.inode != inode { return 0; }
    let permissions, problem = posix::permissions(handle, about.attributes);
    return if problem == 0 && permissions.link_length != 0 { protocol::SYMBOLIC_LINK } else { 0 };
}

// Use file identity to find a current name, then reopen it within the grant.
fn resolve_entry(workspace: const Workspace&, entry: Entry, data: u8[:], directory: bool = true) -> u64, i64 {
    let r_handle, _, _ = root_info(workspace, entry.root_index);
    if r_handle == 0 { return 0, protocol::NOT_FOUND; }
    var handle = entry.handle;
    if entry.is_root {
        let root, status, _ = open_component(workspace, r_handle, "", TRAVERSE, FILE_OPEN, DIRECTORY);
        return root, status;
    }
    if handle == 0 {
        let identity: u64[3] = [24, entry.inode, 0]; // FILE_ID_DESCRIPTOR with FileIdType.
        handle = knix_win::open_file_by_id(r_handle, identity[..], READ_ATTRIBUTES, SHARE_ALL, 0,
                                          0x02000000 | OPEN_REPARSE_POINT);
        if handle == 0xffffffffffffffff { return 0, protocol::NOT_FOUND; }
    }
    defer { if entry.handle == 0 { knix_win::close_handle(handle); } }
    var root: u16[4096] = [0; 4096];
    var child: u16[4096] = [0; 4096];
    let volume_name_nt: u32 = 2;
    var prefix = knix_win::final_path(r_handle, root[..], root.len, volume_name_nt) as i64;
    let length = knix_win::final_path(handle, child[..], child.len, volume_name_nt) as i64;
    if prefix == 0 || length == 0 { return 0, protocol::NOT_FOUND; }
    if prefix >= root.len || length >= child.len { return 0, protocol::NAME_TOO_LONG; }
    if root[prefix - 1] == 92 { prefix -= 1; }
    if length <= prefix + 1 || child[prefix] != 92 || child[..prefix] != root[..prefix] {
        return 0, protocol::NOT_FOUND;
    }
    let start = prefix + 1;
    for i in start..length {
        if child[i] == 92 { child[i] = 47; }
    }
    if data.len == 0 { return 0, protocol::NAME_TOO_LONG; }
    let size = knix_win::wide_to_utf8(65001, 0x80, child[start..], (length - start) as i32, data[0], data.len as i32, 0, 0) as i64;
    if size <= 0 { return 0, protocol::NAME_TOO_LONG; }
    let access: u32 = if directory { TRAVERSE } else { READ_ATTRIBUTES };
    let kind: u32 = if directory { DIRECTORY } else { NON_DIRECTORY };
    let verified, failure, _ = open_relative(workspace, r_handle, data[..size], access, FILE_OPEN,
                                              kind, posix::NO_MODE, false);
    if failure < 0 { return 0, protocol::NOT_FOUND; }
    let actual = native_metadata(verified);
    if actual.result < 0 || actual.device != entry.device || actual.inode != entry.inode {
        knix_win::close_handle(verified);
        return 0, protocol::NOT_FOUND;
    }
    return verified, size;
}

fn open_granted_directory(workspace: const Workspace&, device: u64, inode: u64, handle: u64 = 0,
                          root_index: i64 = -1) -> u64, i64 {
    let _, r_inode, r_device = root_info(workspace, root_index);
    if device != r_device || inode == 0 { return 0, protocol::DENIED; }
    let entry = Entry { handle: handle, inode: inode, device: device, is_root: inode == r_inode, root_index: root_index };
    var path: u8[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let verified, length = resolve_entry(workspace, entry, path[..]);
    return verified, min(length, 0);
}

fn directory_inside(workspace: const Workspace&, device: u64, inode: u64, handle: u64 = 0, root_index: i64 = -1) -> bool {
    let _, r_inode, r_device = root_info(workspace, root_index);
    if device == r_device && inode == r_inode { return true; }
    let verified, status = open_granted_directory(workspace, device, inode, handle, root_index);
    if status < 0 { return false; }
    knix_win::close_handle(verified);
    return true;
}

fn live_link_inside(workspace: const Workspace&, file: protocol::Reply, parent_id: u64,
                    packet: const u64[:], name_at: u64, units: i64, root_index: i64 = -1) -> bool {
    let parent, status = open_granted_directory(workspace, file.device, parent_id, 0, root_index);
    if status < 0 { return false; }
    defer knix_win::close_handle(parent);
    var wide: u16[255] = [0; 255];
    for index in units {
        let byte = name_at + 2 * (index as u64);
        wide[index] = ((packet[(byte / 8) as i64] >> ((byte % 8) * 8)) & 0xffff) as u16;
    }
    var name: u8[1024] = [0; 1024];
    let length = knix_win::wide_to_utf8(65001, 0x80, wide[..], units as i32, name[0], name.len, 0, 0);
    if length <= 0 { return false; }
    let alias, problem, _ = open_component(workspace, parent, name[..(length as i64)], 0, FILE_OPEN, NON_DIRECTORY);
    if problem < 0 { return false; }
    defer knix_win::close_handle(alias);
    let info = native_metadata(alias);
    return info.result == 0 && info.device == file.device && info.inode == file.inode;
}

fn link_parents_inside(workspace: const Workspace&, handle: u64, file: protocol::Reply, root_index: i64 = -1) -> bool {
    let _, _, r_device = root_info(workspace, root_index);
    if file.links == 0 || file.links > HARD_LINK_LIMIT || file.device != r_device { return false; }
    var standard: u64[2] = [0; 2];
    var status: u64[2] = [0; 2];
    if query_info_raw(handle, status, knix_win::words_ptr(standard[..]), 12, FILE_STANDARD_LINK_INFORMATION) < 0 ||
       (standard[0] & 0xffffffff) != file.links { return false; }
    let total = standard[0] >> 32;
    if total < file.links || total > HARD_LINK_LIMIT { return false; }
    // Eight header bytes followed by aligned records with a 20-byte header and up to 255 UTF-16 units.
    let capacity = 8 + total * 536;
    var packet: u64[>..] = [];
    packet.resize((capacity / 8) as i64, 0);
    if query_info_raw(handle, status, knix_win::words_ptr(packet[..]), capacity as u32, FILE_HARD_LINK_INFORMATION) < 0 ||
       status[1] < 8 || status[1] > capacity { return false; }
    let needed = packet[0] & 0xffffffff;
    if (packet[0] >> 32) != total || needed < 8 || needed > status[1] { return false; }
    var offset: u64 = 8;
    var inside: u64 = 0;
    let count = total as i64;
    for index in count {
        if offset > needed || needed - offset < 20 { return false; }
        let word = (offset / 8) as i64;
        let next = packet[word] & 0xffffffff;
        let units = packet[word + 2] & 0xffffffff;
        let name_bytes = units * 2;
        if units == 0 || units > 255 || name_bytes > needed - offset - 20 { return false; }
        let parent = packet[word + 1];
        if total == file.links {
            if !directory_inside(workspace, file.device, parent, 0, root_index) { return false; }
            inside += 1;
        } else if live_link_inside(workspace, file, parent, packet[..], offset + 20, units as i64, root_index) {
            // NTFS also enumerates aliases held pending deletion. Count only names
            // that still resolve to this inode from a verified workspace directory.
            inside += 1;
        }
        if index + 1 == count {
            if next != 0 { return false; }
            break;
        }
        if next < 20 + name_bytes || next % 8 != 0 || next > needed - offset { return false; }
        offset += next;
    }
    let expected = standard[0];
    return inside == file.links && query_info_raw(handle, status, knix_win::words_ptr(standard[..]), 12, FILE_STANDARD_LINK_INFORMATION) >= 0 &&
           standard[0] == expected;
}

fn base_handle(workspace: const Workspace&, token: u64) -> u64, bool, i64 {
    if token == 0 {
        if workspace.root == 0 { return 0, false, protocol::INVALID_HANDLE; }
        return workspace.root, false, 0;
    }
    if token >= protocol::RO_TOKEN_BASE && token < protocol::DYNAMIC_TOKEN_BASE {
        let r = (token - protocol::RO_TOKEN_BASE) as i64;
        if r >= workspace.ro_count { return 0, false, protocol::INVALID_HANDLE; }
        return workspace.ro_roots[r], false, 0;
    }
    let index = token_index(workspace, token);
    if index < 0 { return 0, false, protocol::INVALID_HANDLE; }
    let entry = workspace.entries[index];
    if (entry.attributes & protocol::DIRECTORY) == 0 { return 0, false, protocol::NOT_DIRECTORY; }
    if entry.handle != 0 { return entry.handle, false, 0; }
    var path: u8[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let handle, status = resolve_entry(workspace, entry, path[..]);
    return handle, status >= 0, min(status, 0);
}

fn entry_path(workspace: const Workspace&, token: u64, data: u8[:], search: bool = false) -> i64, i64 {
    let r_idx, valid = token_root_index(workspace, token);
    if !valid { return protocol::INVALID_HANDLE, -1; }
    let r_handle, _, _ = root_info(workspace, r_idx);
    if token == 0 || (token >= protocol::RO_TOKEN_BASE && token < protocol::DYNAMIC_TOKEN_BASE) {
        return (if search { check_directory_mode(workspace, r_handle, 1) } else { 0 }), r_idx;
    }
    let index = token_index(workspace, token);
    if index < 0 { return protocol::INVALID_HANDLE, -1; }
    let entry = workspace.entries[index];
    let directory = (entry.attributes & protocol::DIRECTORY) != 0;
    if search && !directory { return protocol::NOT_DIRECTORY, -1; }
    let handle, count = resolve_entry(workspace, entry, data, directory);
    if count < 0 { return count, r_idx; }
    defer knix_win::close_handle(handle);
    if search {
        let status = check_directory_mode(workspace, handle, 1);
        if status < 0 { return status, r_idx; }
    }
    return count, r_idx;
}

fn parent_directory(workspace: Workspace&, token: u64) -> protocol::Reply {
    var path: u8[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let size, r_idx = entry_path(workspace, token, path[..], true);
    if size <= 0 { return protocol::Reply { result: size, links: (r_idx + 1) as u64 }; }
    var end = size;
    while end > 0 && path[end - 1] != 47 { end -= 1; }
    if end == 0 {
        let root_tok: i64 = if r_idx < 0 { 0 } else { (protocol::RO_TOKEN_BASE as i64) + r_idx };
        return protocol::Reply { result: root_tok, attributes: protocol::DIRECTORY, links: (r_idx + 1) as u64 };
    }
    let r_handle, _, _ = root_info(workspace, r_idx);
    let flags = protocol::OPEN_DIRECTORY | protocol::TRAVERSE_DIRECTORY;
    return open_entry(workspace, r_handle, path[..end - 1], flags, 0, false, false, r_idx);
}

fn file_query(operation: u64) -> bool {
    return operation == protocol::STAT || operation == protocol::ACCESS ||
           operation == protocol::SET_MODE || operation == protocol::SET_TIMES || operation == protocol::SET_OWNER ||
           operation == protocol::STAT_FILESYSTEM;
}

fn volume_kind(name: const u8[:]) -> u64 {
    if name == "N\0T\0F\0S\0" { return protocol::VOLUME_NTFS; }
    if name == "F\0A\0T\0" || name == "F\0A\0T\03\02\0" { return protocol::VOLUME_FAT; }
    if name == "e\0x\0F\0A\0T\0" || name == "E\0X\0F\0A\0T\0" { return protocol::VOLUME_EXFAT; }
    return protocol::VOLUME_UNKNOWN;
}

fn stat_volume(workspace: const Workspace&, handle: u64, data: u8[:], root_index: i64 = -1) -> i64 {
    let r_handle, _, r_device = root_info(workspace, root_index);
    let file = metadata(workspace, handle, root_index);
    if file.result < 0 { return file.result; }
    if file.device != r_device { return protocol::DIFFERENT_DEVICE; }
    var status: u64[2] = [0; 2];
    var size: u64[4] = [0; 4];
    let measured = query_volume_raw(r_handle, status, knix_win::words_ptr(size[..]), 32, FILE_FS_FULL_SIZE_INFORMATION);
    if measured < 0 { return error(measured); }
    let allocation = (size[3] & 0xffffffff) * (size[3] >> 32);
    if status[1] != 32 || allocation == 0 || allocation > 0x7fffffffffffffff ||
       (size[0] | size[1] | size[2]) > 0x7fffffffffffffff { return protocol::FAILED; }

    var attributes: u64[16] = [0; 16];
    let described = query_volume_raw(r_handle, status, knix_win::words_ptr(attributes[..]), 128, FILE_FS_ATTRIBUTE_INFORMATION);
    // A truncated name still leaves the fixed attributes available.
    if described < 0 && (described as! u32) != 0x80000005 { return error(described); }
    let name_bytes = attributes[1] & 0xffffffff;
    let name_limit = attributes[0] >> 32;
    if status[1] < 12 || name_limit == 0 || name_limit > 0x7fffffff { return protocol::FAILED; }
    let bytes = bytes_of(attributes);
    let kind = if name_bytes <= min(status[1], bytes.len as u64) - 12 {
        volume_kind(bytes[12..12 + (name_bytes as i64)])
    } else { protocol::VOLUME_UNKNOWN };
    let free = min(size[2], size[0]);
    protocol::encode_volume(data, protocol::Volume {
        kind: kind, allocation_unit: allocation, blocks: size[0], free: free, available: min(size[1], free),
        identity: r_device, name_limit: name_limit, read_only: read_only(workspace, root_index) || (attributes[0] & FILE_READ_ONLY_VOLUME) != 0,
    });
    return protocol::VOLUME_BYTES;
}

fn query_handle(workspace: const Workspace&, handle: u64, request: protocol::Request,
                data: u8[:], rights: u32 = 0, root_index: i64 = -1) -> protocol::Reply, bool {
    if request.operation == protocol::STAT { return stat_handle(workspace, handle, root_index), false; }
    if request.operation == protocol::STAT_FILESYSTEM {
        return protocol::Reply { result: stat_volume(workspace, handle, data, root_index) }, false;
    }
    if read_only(workspace, root_index) && request.operation != protocol::ACCESS {
        return protocol::Reply { result: protocol::WRITE_PROTECTED }, false;
    }
    if request.operation == protocol::SET_TIMES {
        let result, fixed = set_node_times(workspace, handle, request.offset, request.extra, rights, root_index);
        return protocol::Reply { result: result }, fixed;
    }
    let result = if request.operation == protocol::ACCESS { access_handle(workspace, handle, request.offset, root_index) }
                 else { update_permissions(workspace, handle, request, (rights & posix::WRITE_EA) != 0, root_index) };
    return protocol::Reply { result: result }, false;
}

fn read_link_target(workspace: const Workspace&, handle: u64, data: u8[:], nonlink: i64, root_index: i64 = -1) -> i64 {
    let about = metadata(workspace, handle, root_index);
    if about.result < 0 { return about.result; }
    let file, failure = posix::read_permissions(handle, about.attributes, data);
    if failure < 0 { return failure; }
    if file.link_length == 0 { return nonlink; }
    return min(file.link_length, data.len);
}

fn read_link(workspace: const Workspace&, request: protocol::Request, data: u8[:]) -> i64 {
    if request.path_length > (data.len as u64) || request.path_length >= (protocol::MAX_PATH as u64) ||
       (request.flags & ~(protocol::LOOKUP_PATH | protocol::REQUIRE_DIRECTORY)) != 0 { return protocol::INVALID_REQUEST; }
    if (request.flags & protocol::LOOKUP_PATH) == 0 {
        if request.flags != 0 || request.path_length != 0 { return protocol::INVALID_REQUEST; }
        let index = token_index(workspace, request.token);
        if index < 0 || workspace.entries[index].handle == 0 { return protocol::INVALID_HANDLE; }
        let entry = workspace.entries[index];
        let count = read_link_target(workspace, entry.handle, data, protocol::NOT_FOUND, entry.root_index);
        if count > 0 { record_guest_access(workspace, entry); }
        return count;
    }
    let r_idx, valid = token_root_index(workspace, request.token);
    if !valid { return protocol::INVALID_HANDLE; }
    let root, close_root, problem = base_handle(workspace, request.token);
    if problem < 0 { return problem; }
    defer { if close_root { knix_win::close_handle(root); } }
    let options = if (request.flags & protocol::REQUIRE_DIRECTORY) != 0 { DIRECTORY } else { 0 as u32 };
    let handle, status, _ = open_relative(workspace, root, data[..(request.path_length as i64)], 0, FILE_OPEN, options);
    if status < 0 { return status; }
    defer knix_win::close_handle(handle);
    let count = read_link_target(workspace, handle, data, protocol::INVALID_REQUEST, r_idx);
    if count > 0 { record_guest_access(workspace, Entry { handle: handle, root_index: r_idx }); }
    return count;
}

fn hard_link(workspace: const Workspace&, request: protocol::Request, data: const u8[:], root_index: i64 = -1) -> i64 {
    let allowed = protocol::LOOKUP_PATH | protocol::REQUIRE_DIRECTORY | protocol::LINK_DESTINATION_SLASH;
    if (request.flags & ~allowed) != 0 || request.path_length > (data.len as u64) ||
       request.path_length >= (protocol::MAX_PATH as u64) { return protocol::INVALID_REQUEST; }
    let split = request.path_length as i64;
    var source: u64 = 0;
    let by_path = (request.flags & protocol::LOOKUP_PATH) != 0;
    defer { if by_path && source != 0 { knix_win::close_handle(source); } }
    if by_path {
        let root, close_root, problem = base_handle(workspace, request.token);
        if problem < 0 { return problem; }
        defer { if close_root { knix_win::close_handle(root); } }
        let options = if (request.flags & protocol::REQUIRE_DIRECTORY) != 0 { DIRECTORY } else { 0 as u32 };
        let handle, result, _ = open_relative(workspace, root, data[..split], 0, FILE_OPEN, options);
        if result < 0 { return result; }
        source = handle;
    } else {
        if split != 0 || (request.flags & protocol::REQUIRE_DIRECTORY) != 0 { return protocol::INVALID_REQUEST; }
        if protocol::owner(workspace.identity) != 0 { return protocol::NOT_FOUND; }
        let index = token_index(workspace, request.token);
        if index < 0 || workspace.entries[index].handle == 0 { return protocol::INVALID_HANDLE; }
        source = workspace.entries[index].handle;
    }
    let file = native_metadata(source);
    if file.result < 0 { return file.result; }
    if (file.attributes & protocol::DIRECTORY) != 0 { return protocol::NOT_PERMITTED; }
    if file.links == 0 { return protocol::NOT_FOUND; }
    if file.links >= HARD_LINK_LIMIT { return protocol::TOO_MANY_LINKS; }
    if !link_parents_inside(workspace, source, file, root_index) { return protocol::DENIED; }
    let permissions, failure = posix::permissions(source, file.attributes);
    if failure < 0 { return failure; }
    let user = protocol::owner(workspace.identity);
    if user != 0 && user != protocol::owner(permissions.owners) {
        let elevated = (permissions.mode & 0x800) != 0 || (permissions.mode & 0x408) == 0x408;
        if elevated || permissions.link_length != 0 || !permitted(workspace, permissions, file.attributes, 6) {
            return protocol::NOT_PERMITTED;
        }
    }

    let target, close_target, problem = base_handle(workspace, request.target);
    if problem < 0 { return problem; }
    defer { if close_target { knix_win::close_handle(target); } }
    let parent = native_metadata(target);
    if parent.result < 0 { return parent.result; }
    if parent.device != file.device { return protocol::DIFFERENT_DEVICE; }
    if !directory_inside(workspace, parent.device, parent.inode, target) { return protocol::DENIED; }
    let leaf = data[split..];
    if leaf.len == 0 { return protocol::ALREADY_EXISTS; }
    let access = check_directory_mode(workspace, target, 3);
    if access < 0 { return access; }
    if (request.flags & protocol::LINK_DESTINATION_SLASH) != 0 {
        let existing, failure, _ = open_component(workspace, target, leaf, 0, FILE_OPEN, 0);
        if failure < 0 { return failure; }
        knix_win::close_handle(existing);
        return protocol::ALREADY_EXISTS;
    }
    var wide: u16[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let units = host_name(leaf, wide[..]);
    if units < 0 { return units; }
    let length = (units as u64) * 2;
    let info: u64[3] = [0, target, length];
    knix_win::copy_native_word_slice(workspace.scratch, info[..], 24);
    knix_win::copy_native_wide(workspace.scratch + 20, wide[..], length);
    var status: u64[2] = [0; 2];
    return error(set_rename(source, status, workspace.scratch, max(24, 20 + length) as u32, FILE_LINK_INFORMATION));
}

fn file_xattr(workspace: const Workspace&, handle: u64, rights: u32,
              request: protocol::Request, buffer: u8[:], root_index: i64 = -1) -> i64 {
    let writing = request.operation == protocol::SET_XATTR || request.operation == protocol::REMOVE_XATTR;
    if writing && read_only(workspace, root_index) { return protocol::WRITE_PROTECTED; }
    let file = metadata(workspace, handle, root_index);
    if file.result < 0 { return file.result; }
    let name_start = request.path_length as i64;
    let value_start = name_start + (request.extra as i64);
    let name = buffer[name_start..value_start];
    let amount = request.target as i64;
    let root = protocol::owner(workspace.identity) == 0;
    let listing = request.operation == protocol::LIST_XATTR;
    let kind = xattrs::attribute_namespace(name);
    if !listing {
        for byte in name { if byte == 0 { return protocol::INVALID_REQUEST; } }
        let access = xattrs::namespace_access(kind, root, writing);
        if access < 0 { return access; }
    }
    let mutex = if writing { lock_metadata(file) } else { 0 };
    if writing && mutex == 0 { return protocol::FAILED; }
    defer { if writing { knix_win::release_mutex(mutex); knix_win::close_handle(mutex); } }
    if !listing && kind == .User {
        let mode, problem = posix::permissions(handle, file.attributes);
        if problem < 0 { return problem; }
        if mode.link_length != 0 { return if writing { protocol::NOT_PERMITTED } else { protocol::NO_ATTRIBUTE }; }
        if writing && (file.attributes & protocol::DIRECTORY) != 0 && sticky_owner_required(workspace.identity, mode) {
            return protocol::NOT_PERMITTED;
        }
        if !permitted(workspace, mode, file.attributes, if writing { 2 } else { 4 }) { return protocol::DENIED; }
    }
    var target = handle;
    let reopen = writing && (rights & posix::WRITE_EA) == 0;
    if reopen {
        let writable, problem = reopen_node(workspace, handle, file, posix::READ_EA | posix::WRITE_EA, root_index);
        if problem < 0 { return problem; }
        target = writable;
    }
    defer { if reopen { knix_win::close_handle(target); } }
    let value_end = value_start + (if request.operation == protocol::SET_XATTR { amount } else { 0 });
    return xattrs::access(target, request.operation, name, buffer[value_start..value_end],
                          buffer[..(if writing { 0 } else { amount })], request.offset, root);
}

fn xattr_request(workspace: const Workspace&, request: protocol::Request, buffer: u8[:]) -> i64 {
    if (request.flags & protocol::LOOKUP_PATH) == 0 {
        let index = token_index(workspace, request.token);
        if index < 0 { return protocol::INVALID_HANDLE; }
        let entry = workspace.entries[index];
        if entry.handle == 0 || (entry.flags & protocol::PATH_ONLY) != 0 { return protocol::INVALID_HANDLE; }
        return file_xattr(workspace, entry.handle, entry.metadata_rights, request, buffer, entry.root_index);
    }
    let r_idx, valid = token_root_index(workspace, request.token);
    if !valid { return protocol::INVALID_HANDLE; }
    let root, close_root, failure = base_handle(workspace, request.token);
    if failure < 0 { return failure; }
    defer { if close_root { knix_win::close_handle(root); } }
    let options = if (request.flags & protocol::REQUIRE_DIRECTORY) != 0 { DIRECTORY } else { 0 as u32 };
    let path = buffer[..(request.path_length as i64)];
    let handle, problem, _ = open_relative(workspace, root, path, 0, FILE_OPEN, options);
    if problem < 0 { return problem; }
    defer knix_win::close_handle(handle);
    return file_xattr(workspace, handle, 0, request, buffer, r_idx);
}

fn truncate_path(workspace: Workspace&, root: u64, request: protocol::Request, path: const u8[:], root_index: i64 = -1) -> i64 {
    if (request.flags & ~protocol::REQUIRE_DIRECTORY) != protocol::LOOKUP_PATH || request.offset > MAX_FILE_SIZE {
        return protocol::INVALID_REQUEST;
    }
    let options = if (request.flags & protocol::REQUIRE_DIRECTORY) != 0 { DIRECTORY } else { NON_DIRECTORY };
    let handle, failure, _ = open_relative(workspace, root, path, WRITE_DATA, FILE_OPEN, options);
    if failure < 0 { return failure; }
    defer knix_win::close_handle(handle);
    let file = metadata(workspace, handle, root_index);
    if file.result < 0 { return file.result; }
    if (file.attributes & protocol::DIRECTORY) != 0 { return protocol::IS_DIRECTORY; }
    let mode, problem = posix::permissions(handle, file.attributes);
    if problem < 0 { return problem; }
    if mode.link_length != 0 { return protocol::REDIRECTED; }
    if !permitted(workspace, mode, file.attributes, 2) { return protocol::DENIED; }
    return resize_file(workspace, handle, file, request.offset, request.extra);
}

fn set_credentials(workspace: Workspace&, request: protocol::Request) -> i64 {
    if request.count != 0 || request.token != 0 || request.target != 0 || request.flags != 0 ||
       request.path_length != 0 || request.extra != 0 { return protocol::INVALID_REQUEST; }
    let uid = protocol::owner(request.offset);
    let gid = protocol::group(request.offset);
    if uid == protocol::UNCHANGED_ID || gid == protocol::UNCHANGED_ID { return protocol::INVALID_REQUEST; }
    workspace.identity = request.offset;
    return 0;
}

fn set_groups(workspace: Workspace&, request: protocol::Request, data: const u8[:]) -> i64 {
    let total = request.flags;
    let start = request.offset;
    if request.token != 0 || request.target != 0 || request.path_length != 0 || request.extra != 0 ||
       total > protocol::GROUP_LIMIT || (data.len % 4) != 0 { return protocol::INVALID_REQUEST; }
    let count = (data.len / 4) as u64;
    if total == 0 {
        if start != 0 || count != 0 { return protocol::INVALID_REQUEST; }
        workspace.groups.clear();
        workspace.pending_groups.clear();
        workspace.pending_written = 0;
        return 0;
    }
    if count == 0 || start > total || count > total - start { return protocol::INVALID_REQUEST; }
    if start == 0 {
        workspace.pending_groups.clear();
        workspace.pending_groups.resize(total as i64, 0);
        workspace.pending_written = 0;
    } else if (workspace.pending_groups.len as u64) != total || start != workspace.pending_written {
        return protocol::INVALID_REQUEST;
    }
    var previous: u32 = if start > 0 { workspace.pending_groups[(start - 1) as i64] } else { 0 };
    for i in count as i64 {
        let base = i * 4;
        let value: u32 = data[base] | ((data[base + 1] as u32) << 8) |
                         ((data[base + 2] as u32) << 16) | ((data[base + 3] as u32) << 24);
        if value == protocol::UNCHANGED_ID || ((start > 0 || i > 0) && value < previous) {
            workspace.pending_groups.clear();
            workspace.pending_written = 0;
            return protocol::INVALID_REQUEST;
        }
        workspace.pending_groups[(start as i64) + i] = value;
        previous = value;
    }
    workspace.pending_written = start + count;
    if workspace.pending_written == total {
        workspace.groups.clear();
        workspace.groups.append(workspace.pending_groups[..]);
        workspace.pending_groups.clear();
        workspace.pending_written = 0;
    }
    return 0;
}

fn list_mounts(workspace: const Workspace&, data: u8[:]) -> protocol::Reply {
    if data.len < workspace.ro_paths_len { return protocol::Reply { result: protocol::BUFFER_SMALL }; }
    for i in workspace.ro_paths_len { data[i] = workspace.ro_paths[i]; }
    return protocol::Reply {
        result: workspace.ro_paths_len,
        size: workspace.writable_roots,
        attributes: if workspace.root != 0 { 1 } else { 0 },
        links: workspace.ro_count as u64,
    };
}

fn process(workspace: Workspace&, worker: u64, request: protocol::Request, data: u8[:]) -> protocol::Reply {
    if request.operation == protocol::LIST_MOUNTS {
        return list_mounts(workspace, data);
    }
    if request.operation == protocol::SET_CREDENTIALS {
        return protocol::Reply { result: set_credentials(workspace, request) };
    }
    if request.operation == protocol::SET_GROUPS {
        return protocol::Reply { result: set_groups(workspace, request, data) };
    }
    if protocol::xattr_operation(request.operation) {
        return protocol::Reply { result: xattr_request(workspace, request, data) };
    }
    if request.operation == protocol::LINK {
        let sr, sv = token_root_index(workspace, request.token);
        let tr, tv = token_root_index(workspace, request.target);
        if !sv || !tv { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
        if sr != tr { return protocol::Reply { result: protocol::DIFFERENT_DEVICE }; }
        if read_only(workspace, sr) { return protocol::Reply { result: protocol::WRITE_PROTECTED }; }
        return protocol::Reply { result: hard_link(workspace, request, data, sr) };
    }
    if request.operation == protocol::READ_LINK {
        return protocol::Reply { result: read_link(workspace, request, data) };
    }
    if request.operation == protocol::GET_PATH {
        let len, r_idx = entry_path(workspace, request.token, data);
        return protocol::Reply { result: len, links: (r_idx + 1) as u64 };
    }
    if request.operation == protocol::PARENT_DIRECTORY { return parent_directory(workspace, request.token); }
    let querying = file_query(request.operation);
    if request.operation == protocol::OPEN || request.operation == protocol::ANCHOR_DIRECTORY ||
       request.operation == protocol::MKDIR || request.operation == protocol::UNLINK || request.operation == protocol::RENAME ||
       request.operation == protocol::SYMLINK || request.operation == protocol::TRUNCATE_PATH ||
       (querying && (request.flags & protocol::LOOKUP_PATH) != 0) {
        let r_idx, r_valid = token_root_index(workspace, request.token);
        if !r_valid { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
        if request.operation == protocol::RENAME {
            let tr, tv = token_root_index(workspace, request.target);
            if !tv { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
            if r_idx != tr { return protocol::Reply { result: protocol::DIFFERENT_DEVICE }; }
        }
        if read_only(workspace, r_idx) && (request.operation == protocol::MKDIR || request.operation == protocol::UNLINK ||
           request.operation == protocol::RENAME || request.operation == protocol::SYMLINK ||
           request.operation == protocol::TRUNCATE_PATH) {
            return protocol::Reply { result: protocol::WRITE_PROTECTED };
        }
        let root, close_root, problem = base_handle(workspace, request.token);
        if problem < 0 { return protocol::Reply { result: problem }; }
        defer { if close_root { knix_win::close_handle(root); } }
        if request.path_length > (protocol::MAX_PATH as u64) || request.path_length > (data.len as u64) ||
           (data.len as u64) - request.path_length > (protocol::MAX_PATH as u64) {
            return protocol::Reply { result: protocol::INVALID_REQUEST };
        }
        let length = request.path_length as i64;
        let path = data[..length];
        if request.operation == protocol::TRUNCATE_PATH {
            return protocol::Reply { result: truncate_path(workspace, root, request, path, r_idx) };
        }
        if request.operation == protocol::OPEN || request.operation == protocol::ANCHOR_DIRECTORY {
            return open_entry(workspace, root, path, request.flags, request.offset,
                              request.operation == protocol::ANCHOR_DIRECTORY, true, r_idx);
        }
        if querying {
            if (request.flags & ~(protocol::LOOKUP_PATH | protocol::REQUIRE_DIRECTORY)) != 0 {
                return protocol::Reply { result: protocol::INVALID_REQUEST };
            }
            if read_only(workspace, r_idx) && request.operation != protocol::STAT && request.operation != protocol::STAT_FILESYSTEM &&
               request.operation != protocol::ACCESS {
                return protocol::Reply { result: protocol::WRITE_PROTECTED };
            }
            let options = if (request.flags & protocol::REQUIRE_DIRECTORY) != 0 { DIRECTORY } else { 0 as u32 };
            var handle: u64 = 0;
            var failure = protocol::DENIED;
            var rights: u32 = 0;
            var created = false;
            if !read_only(workspace, r_idx) && path.len != 0 && request.operation == protocol::SET_TIMES && request.offset != protocol::TIME_UNCHANGED {
                let desired = posix::WRITE_ATTRIBUTES | posix::WRITE_EA;
                handle, failure, created = open_relative(workspace, root, path, desired, FILE_OPEN, options);
                if failure >= 0 { rights = desired; }
            }
            if !read_only(workspace, r_idx) && request.operation != protocol::STAT_FILESYSTEM && path.len != 0 &&
               (failure == protocol::DENIED || failure == protocol::WRITE_PROTECTED) {
                handle, failure, created = open_relative(workspace, root, path, posix::WRITE_ATTRIBUTES, FILE_OPEN, options);
                if failure >= 0 { rights = posix::WRITE_ATTRIBUTES; }
            }
            if failure == protocol::DENIED || failure == protocol::WRITE_PROTECTED {
                handle, failure, created = open_relative(workspace, root, path, 0, FILE_OPEN, options);
            }
            if failure < 0 { return protocol::Reply { result: failure }; }
            defer knix_win::close_handle(handle);
            if rights != 0 {
                let status = metadata(workspace, handle, r_idx).result;
                if status < 0 { return protocol::Reply { result: status }; }
                preserve_access_time(handle);
            }
            let reply, _ = query_handle(workspace, handle, request, data, rights, r_idx);
            return reply;
        }
        return protocol::Reply { result: node_change(workspace, root, request, path, data[length..], r_idx) };
    }
    if request.operation == protocol::SYNC_MAPPING || request.operation == protocol::DROP_MAPPING {
        return protocol::Reply { result: sync_mapping(workspace.cache, request) };
    }
    let index = token_index(workspace, request.token);
    if index < 0 { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
    let entry = workspace.entries[index];
    if request.operation == protocol::CLOSE {
        if entry.handle != 0 { knix_win::close_handle(entry.handle); }
        workspace.entries[index] = Entry {};
        return protocol::Reply {};
    }
    if entry.handle == 0 { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
    if querying {
        if request.flags != 0 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
        let reply, fixed = query_handle(workspace, entry.handle, request, data, entry.metadata_rights, entry.root_index);
        if fixed { workspace.entries[index].access_time_fixed = true; }
        return reply;
    }
    if (entry.flags & protocol::PATH_ONLY) != 0 { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
    if request.operation == protocol::MAP_SHARED {
        if read_only(workspace, entry.root_index) && request.flags == 1 { return protocol::Reply { result: protocol::WRITE_PROTECTED }; }
        let checked = metadata(workspace, entry.handle, entry.root_index).result;
        if checked < 0 { return protocol::Reply { result: checked }; }
        if !read_only(workspace, entry.root_index) && (entry.flags & protocol::ACCESS_READ) != 0 { resume_access_time(workspace.entries[index]); }
        let mapped = acquire_shared(workspace.cache, worker, entry, request, data);
        if mapped.result > 0 { record_guest_access(workspace, entry); }
        return mapped;
    }
    if request.operation == protocol::DIRECTORY_ENTRY {
        if !read_only(workspace, entry.root_index) && (entry.attributes & protocol::DIRECTORY) != 0 { resume_access_time(workspace.entries[index]); }
        let listed = directory_entry(workspace, index, request.offset, data);
        if listed.result > 0 { record_guest_access(workspace, entry); }
        return listed;
    }
    if request.operation == protocol::READ || request.operation == protocol::WRITE {
        if request.operation == protocol::WRITE && read_only(workspace, entry.root_index) {
            return protocol::Reply { result: protocol::WRITE_PROTECTED };
        }
        if !read_only(workspace, entry.root_index) && request.operation == protocol::READ && data.len != 0 && (entry.flags & protocol::ACCESS_READ) != 0 {
            resume_access_time(workspace.entries[index]);
        }
        let transferred = data_transfer(workspace.cache, entry, request, data);
        if request.operation == protocol::READ && transferred.result > 0 { record_guest_access(workspace, entry); }
        return transferred;
    }
    if request.operation == protocol::SYNC {
        let file = shared::find_file(workspace.cache, entry.device, entry.inode);
        if file >= 0 {
            let status = sync_cached_file(workspace.cache, file, 0, 0xffffffffffffffff, 0xffffffffffffffff, true);
            if status < 0 { return protocol::Reply { result: status }; }
        }
        if read_only(workspace, entry.root_index) || (entry.flags & protocol::ACCESS_WRITE) == 0 { return protocol::Reply {}; }
        var status: u64[2] = [0; 2];
        return protocol::Reply { result: error(flush(entry.handle, status)) };
    }
    if request.operation == protocol::RESIZE {
        if read_only(workspace, entry.root_index) { return protocol::Reply { result: protocol::WRITE_PROTECTED }; }
        if (entry.attributes & protocol::DIRECTORY) != 0 || (entry.flags & protocol::ACCESS_WRITE) == 0 {
            return protocol::Reply { result: protocol::INVALID_REQUEST };
        }
        let identity = protocol::Reply { device: entry.device, inode: entry.inode };
        return protocol::Reply { result: resize_file(workspace, entry.handle, identity, request.offset, request.extra) };
    }
    return protocol::Reply { result: protocol::UNSUPPORTED };
}

fn serve(workspace: Workspace&, worker: u64, link: protocol::Link) -> bool {
    let request = protocol::read_request(link);
    let xattr = protocol::xattr_operation(request.operation);
    let volume = request.operation == protocol::STAT_FILESYSTEM;
    let limit = if xattr { protocol::XATTR_PACKET_MAX } else { protocol::IO_LIMIT };
    if request.count > (limit as u64) || (volume &&
       (request.path_length >= (protocol::MAX_PATH as u64) ||
        ((request.flags & protocol::LOOKUP_PATH) == 0 && request.path_length != 0) ||
        request.target != 0 || request.offset != 0 || request.extra != 0 ||
        request.count != max(request.path_length, protocol::VOLUME_BYTES as u64))) {
        return protocol::send_reply(link, protocol::Reply { result: protocol::INVALID_REQUEST });
    }
    var buffer: u8[protocol::XATTR_PACKET_MAX] = [0; protocol::XATTR_PACKET_MAX];
    let capacity = request.count as i64;
    let reading = request.operation == protocol::READ || request.operation == protocol::READ_LINK ||
                  request.operation == protocol::DIRECTORY_ENTRY || request.operation == protocol::MAP_SHARED ||
                  request.operation == protocol::GET_PATH || request.operation == protocol::LIST_MOUNTS || volume;
    let data = link.base + protocol::HEADER_BYTES;
    let input = if xattr { protocol::xattr_input_size(request) }
                else if request.operation == protocol::READ_LINK || volume { min(request.path_length, request.count) as i64 }
                else if reading { 0 } else { capacity };
    if input < 0 { return protocol::send_reply(link, protocol::Reply { result: protocol::INVALID_REQUEST }); }
    if input > 0 { knix_win::read_native_bytes(buffer[0], data, input as u64); }
    let reply = process(workspace, worker, request, buffer[..capacity]);
    let output = if xattr { request.target > 0 && (request.operation == protocol::GET_XATTR ||
                          request.operation == protocol::LIST_XATTR) } else { reading };
    if output && reply.result > 0 && reply.result <= capacity {
        knix_win::copy_native_bytes(data, buffer[0], reply.result as u64);
    }
    return protocol::send_reply(link, reply);
}
