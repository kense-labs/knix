import std;
import application.file_calls;
import application.guest_io;
import application.guest_memory;
import application.ro_mount_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.terminals;
import domain.resources.virtual_files;
import platform.linux_ro_mounts;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_linux_xattrs;

let OP_SET: u64 = 1;
let OP_GET: u64 = 2;
let OP_LIST: u64 = 3;
let OP_REMOVE: u64 = 4;

let ARGUMENT_BYTES: i64 = 16;
let MAX_ARGUMENT_BYTES: i64 = 4096;
let XATTR_NAME_MAX: i64 = 255;
let XATTR_VALUE_MAX: i64 = 65536;
let RECORD_LIMIT: i64 = 65535;
let HEADER_BYTES: i64 = 10;
let ENTRY_BYTES: i64 = 3;
let HOST_ATTR_NAME: u8[17] = [
    117, 115, 101, 114, 46, 107, 110, 105, 120, 46, 120, 97, 116, 116, 114, 115, 0
]; // "user.knix.xattrs\0"

enum Namespace { User, Trusted, Security, Acl, Invalid, Unsupported }

struct Query {
    operation: u64 = 0,
    directory: u64 = knix_io::AT_FDCWD,
    path: u64 = 0,
    name: u64 = 0,
    value: u64 = 0,
    size: u64 = 0,
    flags: u64 = 0,
    at_flags: u64 = 0,
    descriptor: bool = false,
}

struct CachedBlob {
    active: bool = false,
    mount_idx: i64 = -1,
    host_inode: u64 = 0,
    start: i64 = 0,
    length: i64 = 0,
}

// shortcut: xattrs larger than host fs block limit or on tmpfs/memfd stay in controller memory for the session; split across multiple host keys if multi-invocation >4 KiB ext4 xattrs are ever needed.
root struct XattrStore {
    blobs: CachedBlob[>..] = [],
    storage: u8[>..] = [],
}

fn accepts(number: u64) -> bool {
    return (number >= knix_abi::SYS_SETXATTR && number <= knix_abi::SYS_FREMOVEXATTR) ||
           (number >= knix_abi::SYS_SETXATTRAT && number <= knix_abi::SYS_REMOVEXATTRAT);
}

fn writing(operation: u64) -> bool {
    return operation == OP_SET || operation == OP_REMOVE;
}

fn attribute_namespace(name: const u8[:]) -> Namespace {
    if name == "user." || name == "trusted." || name == "security." { return .Invalid; }
    if name.len > 5 && name[..5] == "user." { return .User; }
    if name.len > 8 && name[..8] == "trusted." { return .Trusted; }
    if name.len > 9 && name[..9] == "security." { return .Security; }
    if name == "system.posix_acl_access" || name == "system.posix_acl_default" { return .Acl; }
    return .Unsupported;
}

fn namespace_access(kind: Namespace, root: bool, is_write: bool) -> i64 {
    if kind == .Invalid { return knix_abi::ERR_INVAL; }
    if kind == .Unsupported { return knix_abi::ERR_OPNOTSUPP; }
    if kind == .Security || kind == .Acl {
        return if is_write { knix_abi::ERR_OPNOTSUPP } else { knix_abi::ERR_NODATA };
    }
    if kind == .Trusted && !root {
        return if is_write { knix_abi::ERR_PERM } else { knix_abi::ERR_NODATA };
    }
    return 0;
}

fn read_cstring(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, out: u8[:]) -> i64 {
    if address == 0 { return knix_abi::ERR_FAULT; }
    let span = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ);
    if span == 0 { return knix_abi::ERR_FAULT; }
    let limit = min(span, out.len as u64) as i64;
    let copied = knix_memory::read(pid, address, out[..limit]);
    if copied <= 0 { return knix_abi::ERR_FAULT; }
    for i in copied {
        if out[i] == 0 { return i; }
    }
    return if limit == out.len { knix_abi::ERR_NAMETOOLONG } else { knix_abi::ERR_FAULT };
}

fn decode(pid: i32, memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> Query, i64 {
    let number = frame[0];
    let a = frame[1];
    let b = frame[2];
    let c = frame[3];
    let d = frame[4];
    let e = frame[5];
    let f = frame[6];
    let operations: u64[4] = [OP_SET, OP_GET, OP_LIST, OP_REMOVE];
    var query = Query {};
    if number >= knix_abi::SYS_SETXATTRAT {
        query.operation = operations[(number - knix_abi::SYS_SETXATTRAT) as i64];
        query.directory = a & 0xffffffff;
        query.path = b;
        query.at_flags = c & 0xffffffff;
        if (query.at_flags & ~(knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW)) != 0 {
            return query, knix_abi::ERR_INVAL;
        }
        if query.operation == OP_LIST {
            query.value = d;
            query.size = e;
        } else {
            query.name = d;
            if query.operation != OP_REMOVE {
                if f < (ARGUMENT_BYTES as u64) { return query, knix_abi::ERR_INVAL; }
                if f > (MAX_ARGUMENT_BYTES as u64) { return query, knix_abi::ERR_2BIG; }
                if knix_execution::accessible(memory, knix_execution::GuestAddress { e }, knix_execution::CAN_READ) < f {
                    return query, knix_abi::ERR_FAULT;
                }
                var data: u8[MAX_ARGUMENT_BYTES] = [0; MAX_ARGUMENT_BYTES];
                if knix_memory::read(pid, e, data[..(f as i64)]) != (f as i64) {
                    return query, knix_abi::ERR_FAULT;
                }
                for i in ARGUMENT_BYTES..(f as i64) {
                    if data[i] != 0 { return query, knix_abi::ERR_2BIG; }
                }
                query.value = knix_elf::le64(data[..], 0);
                query.size = knix_elf::le32(data[..], 8);
                query.flags = knix_elf::le32(data[..], 12);
            }
        }
    } else {
        let index = number - knix_abi::SYS_SETXATTR;
        query.operation = operations[(index / 3) as i64];
        let form = index % 3;
        query.descriptor = form == 2;
        query.at_flags = if form == 1 { knix_stat::AT_SYMLINK_NOFOLLOW } else { 0 };
        if query.descriptor { query.directory = a & 0xffffffff; }
        else { query.path = a; }
        if query.operation == OP_LIST { query.value = b; query.size = c; }
        else if query.operation == OP_REMOVE { query.name = b; }
        else { query.name = b; query.value = c; query.size = d; }
        if query.operation == OP_SET { query.flags = e & 0xffffffff; }
    }
    if query.operation == OP_SET {
        if query.flags > 3 { return query, knix_abi::ERR_INVAL; }
        if query.size > (XATTR_VALUE_MAX as u64) { return query, knix_abi::ERR_2BIG; }
    } else if query.flags != 0 { return query, knix_abi::ERR_INVAL; }
    query.size = min(query.size, XATTR_VALUE_MAX as u64);
    return query, 0;
}

fn before(left: const u8[:], right: const u8[:]) -> bool {
    for i in min(left.len, right.len) {
        if left[i] != right[i] { return left[i] < right[i]; }
    }
    return left.len < right.len;
}

struct Entry {
    name_at: i64 = 0,
    value_at: i64 = 0,
    end: i64 = 0,
}

struct Search {
    offset: i64 = 0,
    end: i64 = 0,
    value_at: i64 = 0,
    list_size: i64 = 0,
    found: bool = false,
}

fn parse_entry(data: const u8[:], offset: i64) -> Entry {
    if data.len - offset < ENTRY_BYTES { return Entry {}; }
    let name_at = offset + ENTRY_BYTES;
    let value_at = name_at + data[offset];
    let end = value_at + (data[offset + 1] | ((data[offset + 2] as i64) << 8));
    if name_at == value_at || end > data.len { return Entry {}; }
    return Entry { name_at, value_at, end };
}

fn search_record(data: const u8[:], requested: const u8[:], root: bool) -> Search, bool {
    if data.len == 0 { return Search {}, true; }
    if data.len < HEADER_BYTES || data[0] != 2 || data[1] != 0 { return Search {}, false; }
    var result = Search { offset: data.len, end: data.len };
    var offset = HEADER_BYTES;
    var prev = Entry {};
    while offset < data.len {
        let entry = parse_entry(data, offset);
        if entry.end == 0 { return Search {}, false; }
        let name = data[entry.name_at..entry.value_at];
        let kind = attribute_namespace(name);
        if (kind != .User && kind != .Trusted) ||
           (prev.end != 0 && !before(data[prev.name_at..prev.value_at], name)) {
            return Search {}, false;
        }
        if result.offset == data.len && !before(name, requested) {
            let hit = name == requested;
            result.offset = offset;
            result.end = if hit { entry.end } else { offset };
            result.value_at = if hit { entry.value_at } else { offset };
            result.found = hit;
        }
        if root || kind == .User { result.list_size += name.len + 1; }
        prev = entry;
        offset = entry.end;
    }
    return result, true;
}

fn find_blob(store: const XattrStore&, mount_idx: i64, host_inode: u64) -> i64 {
    for i in store.blobs.len {
        if store.blobs[i].active && store.blobs[i].mount_idx == mount_idx &&
           store.blobs[i].host_inode == host_inode {
            return i;
        }
    }
    return -1;
}

fn load_record(store: const XattrStore&, mount_idx: i64, host_inode: u64, host_fd: i32,
               out: u8[>..]&) {
    out.clear();
    let idx = find_blob(store, mount_idx, host_inode);
    if idx >= 0 {
        let b = store.blobs[idx];
        out.append(store.storage[b.start..b.start + b.length]);
        return;
    }
    if host_fd >= 0 && mount_idx != knix_ro_mount_io::MEMFD_MOUNT {
        var tmp: u8[RECORD_LIMIT] = [0; RECORD_LIMIT];
        let got = knix_linux_ro_mounts::fgetxattr_fd(host_fd, HOST_ATTR_NAME[..], tmp[..]);
        if got >= HEADER_BYTES && got <= RECORD_LIMIT && tmp[0] == 2 && tmp[1] == 0 {
            out.append(tmp[..got]);
        }
    }
}

fn save_record(store: XattrStore&, mount_idx: i64, host_inode: u64, host_fd: i32, data: const u8[:]) {
    let idx = find_blob(store, mount_idx, host_inode);
    if data.len == 0 {
        if idx >= 0 { store.blobs[idx].active = false; }
        if host_fd >= 0 && mount_idx != knix_ro_mount_io::MEMFD_MOUNT {
            knix_linux_ro_mounts::fremovexattr_fd(host_fd, HOST_ATTR_NAME[..]);
        }
        return;
    }
    let start = store.storage.len;
    store.storage.append(data);
    let blob = CachedBlob { active: true, mount_idx: mount_idx, host_inode: host_inode, start: start, length: data.len };
    if idx >= 0 {
        store.blobs[idx] = blob;
    } else {
        var placed = false;
        for i in store.blobs.len {
            if !store.blobs[i].active {
                store.blobs[i] = blob;
                placed = true;
                break;
            }
        }
        if !placed { store.blobs.push(blob); }
    }
    if host_fd >= 0 && mount_idx != knix_ro_mount_io::MEMFD_MOUNT {
        knix_linux_ro_mounts::fsetxattr_fd(host_fd, HOST_ATTR_NAME[..], data, 0);
    }
}

fn can_write_inode(creds: knix_policy::Credentials, owner_uid: u32, owner_gid: u32, mode: u32) -> bool {
    let euid = creds.user.effective;
    if euid == 0 { return true; }
    if euid == owner_uid { return (mode & 0x80) != 0; }
    if creds.group.effective == owner_gid { return (mode & 0x10) != 0; }
    return (mode & 0x02) != 0;
}

fn execute_on_inode(pid: i32, memory: const knix_execution::GuestMemory&, store: XattrStore&,
                    ro_mounts: const knix_ro_mount_io::HostMounts&, creds: knix_policy::Credentials,
                    mount_idx: i64, host_fd: i32, st: knix_linux_ro_mounts::HostStat,
                    query: Query, name: const u8[:]) -> i64 {
    let root = creds.user.effective == 0;
    let is_write = writing(query.operation);
    if knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) {
        if is_write { return knix_abi::ERR_ROFS; }
        if query.operation == OP_LIST { return 0; }
        let nerr = namespace_access(attribute_namespace(name), root, false);
        return if nerr < 0 { nerr } else { knix_abi::ERR_NODATA };
    }
    if st.is_link {
        if query.operation == OP_LIST { return 0; }
        let kind = attribute_namespace(name);
        let nerr = namespace_access(kind, root, is_write);
        if nerr < 0 { return nerr; }
        if kind == .User { return if is_write { knix_abi::ERR_PERM } else { knix_abi::ERR_NODATA }; }
        return if is_write { knix_abi::ERR_PERM } else { knix_abi::ERR_NODATA };
    }
    if !st.is_reg && !st.is_dir {
        if is_write { return knix_abi::ERR_OPNOTSUPP; }
        if query.operation == OP_LIST { return 0; }
        let nerr = namespace_access(attribute_namespace(name), root, false);
        return if nerr < 0 { nerr } else { knix_abi::ERR_NODATA };
    }
    if query.operation != OP_LIST {
        let kind = attribute_namespace(name);
        let nerr = namespace_access(kind, root, is_write);
        if nerr < 0 { return nerr; }
    }
    var record: u8[>..] = [];
    load_record(store, mount_idx, st.inode, host_fd, record);
    let owner_uid = if record.len >= HEADER_BYTES { knix_elf::le32(record[..], 2) } else { ro_mounts.owner_uid };
    let owner_gid = if record.len >= HEADER_BYTES { knix_elf::le32(record[..], 6) } else { ro_mounts.owner_gid };
    if is_write && attribute_namespace(name) == .User && !can_write_inode(creds, owner_uid, owner_gid, st.mode) {
        return knix_abi::ERR_ACCES;
    }
    let found, ok = search_record(record[..], name, root);
    if !ok { return knix_abi::ERR_IO; }

    if query.operation == OP_LIST {
        if query.size == 0 { return found.list_size; }
        if found.list_size > (query.size as i64) { return knix_abi::ERR_RANGE; }
        if found.list_size == 0 { return 0; }
        if query.value == 0 ||
           knix_execution::accessible(memory, knix_execution::GuestAddress { query.value }, knix_execution::CAN_WRITE) < (found.list_size as u64) {
            return knix_abi::ERR_FAULT;
        }
        var out: u8[>..] = [];
        var offset = HEADER_BYTES;
        while offset < record.len {
            let entry = parse_entry(record[..], offset);
            let ename = record[entry.name_at..entry.value_at];
            if root || attribute_namespace(ename) == .User {
                out.append(ename);
                out.push(0);
            }
            offset = entry.end;
        }
        if knix_memory::write(pid, query.value, out[..]) != out.len { return knix_abi::ERR_FAULT; }
        return out.len;
    }
    if query.operation == OP_GET {
        if !found.found { return knix_abi::ERR_NODATA; }
        let length = found.end - found.value_at;
        if query.size == 0 { return length; }
        if length > (query.size as i64) { return knix_abi::ERR_RANGE; }
        if query.value == 0 && query.size > 0 { return knix_abi::ERR_FAULT; }
        if length == 0 { return 0; }
        if knix_execution::accessible(memory, knix_execution::GuestAddress { query.value }, knix_execution::CAN_WRITE) < (length as u64) {
            return knix_abi::ERR_FAULT;
        }
        if knix_memory::write(pid, query.value, record[found.value_at..found.end]) != length {
            return knix_abi::ERR_FAULT;
        }
        return length;
    }

    // OP_SET or OP_REMOVE
    let removing = query.operation == OP_REMOVE;
    var val_bytes: u8[>..] = [];
    if !removing && query.size > 0 {
        if query.value == 0 ||
           knix_execution::accessible(memory, knix_execution::GuestAddress { query.value }, knix_execution::CAN_READ) < query.size {
            return knix_abi::ERR_FAULT;
        }
        val_bytes.resize(query.size as i64, 0);
        if knix_memory::read(pid, query.value, val_bytes[..]) != val_bytes.len {
            return knix_abi::ERR_FAULT;
        }
    }
    if found.found && (query.flags & 1) != 0 { return knix_abi::ERR_EXIST; }
    if !found.found && (removing || (query.flags & 2) != 0) { return knix_abi::ERR_NODATA; }
    let entry_size = if removing { 0 } else { ENTRY_BYTES + name.len + val_bytes.len };
    let header_add = if record.len == 0 { HEADER_BYTES } else { 0 };
    let new_size = record.len - (found.end - found.offset) + entry_size + header_add;
    if new_size > RECORD_LIMIT { return knix_abi::ERR_NOSPC; }
    if new_size == HEADER_BYTES {
        save_record(store, mount_idx, st.inode, host_fd, "");
        return 0;
    }
    var updated: u8[>..] = [];
    if record.len == 0 {
        updated.push(2);
        updated.push(0);
        var hdr_ids: u8[8] = [0; 8];
        knix_stat::put_field(hdr_ids[..], 0, owner_uid, 4);
        knix_stat::put_field(hdr_ids[..], 4, owner_gid, 4);
        updated.append(hdr_ids[..]);
    } else {
        updated.append(record[..found.offset]);
    }
    if !removing {
        updated.push(name.len as u8);
        updated.push((val_bytes.len & 255) as u8);
        updated.push(((val_bytes.len >> 8) & 255) as u8);
        updated.append(name);
        updated.append(val_bytes[..]);
    }
    if found.end < record.len {
        updated.append(record[found.end..]);
    }
    save_record(store, mount_idx, st.inode, host_fd, updated[..]);
    return 0;
}

fn operate_readonly(query: Query, name: const u8[:], root: bool) -> i64 {
    if writing(query.operation) { return knix_abi::ERR_ROFS; }
    if query.operation == OP_LIST { return 0; }
    let nerr = namespace_access(attribute_namespace(name), root, false);
    return if nerr < 0 { nerr } else { knix_abi::ERR_NODATA };
}

fn dispatch(pid: i32, memory: const knix_execution::GuestMemory&, files: const knix_resources::VirtualFiles&,
            ro_mounts: const knix_ro_mount_io::HostMounts&, table: const knix_resources::DescriptorTable&,
            fs: const knix_io::ProcessFs&, terminals: const knix_terminals::Terminals&,
            creds: knix_policy::Credentials, store: XattrStore&, frame: const u64[:]) -> i64 {
    let query, status = decode(pid, memory, frame);
    if status < 0 { return status; }
    let root = creds.user.effective == 0;
    var name_buf: u8[XATTR_NAME_MAX + 1] = [0; XATTR_NAME_MAX + 1];
    var name_len: i64 = 0;
    if query.operation != OP_LIST {
        name_len = read_cstring(pid, memory, query.name, name_buf[..]);
        if name_len == 0 || name_len == knix_abi::ERR_NAMETOOLONG { return knix_abi::ERR_RANGE; }
        if name_len < 0 { return name_len; }
    }
    let name = name_buf[..name_len];
    let empty = (query.at_flags & knix_stat::AT_EMPTY_PATH) != 0;
    var path_buf: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let path_len = if query.descriptor || (empty && query.path == 0) { 0 }
                   else { read_cstring(pid, memory, query.path, path_buf[..]) };
    if path_len < 0 { return path_len; }

    if query.descriptor || (path_len == 0 && empty && query.directory != knix_io::AT_FDCWD) {
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { query.directory as i64 });
        if !found || (desc.status_flags & knix_io::O_PATH) != 0 { return knix_abi::ERR_BADF; }
        if desc.kind == .HostRoFile || desc.kind == .HostRoDir {
            let slot = desc.resource;
            if slot < 0 || slot >= knix_resources::FD_LIMIT || ro_mounts.open_fds[slot] == -1 {
                return knix_abi::ERR_BADF;
            }
            let mount_idx = ro_mounts.open_mounts[slot];
            let host_fd = ro_mounts.open_fds[slot];
            if host_fd == knix_ro_mount_io::VIRTUAL_FD { return operate_readonly(query, name, root); }
            var st = knix_linux_ro_mounts::HostStat {};
            let st_rc = knix_ro_mount_io::refresh_stat(ro_mounts, slot, st);
            if st_rc < 0 { return st_rc as i64; }
            return execute_on_inode(pid, memory, store, ro_mounts, creds, mount_idx, host_fd, st, query, name);
        }
        return operate_readonly(query, name, root);
    }

    let path = path_buf[..path_len];
    if path.len == 0 && !empty { return knix_abi::ERR_NOENT; }
    let base, _, berr = knix_io::resolve_base_path(files, ro_mounts, table, fs, query.directory, path);
    if berr < 0 { return berr; }
    let follow = (query.at_flags & knix_stat::AT_SYMLINK_NOFOLLOW) == 0;
    let lookup_path: const u8[:] = if path.len == 0 { "." } else { path };

    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var host_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::resolve_open(ro_mounts, base, lookup_path, follow, false,
                                                host_fd, mount_idx, st, resolved);
        if rc == 0 {
            defer knix_linux_ro_mounts::close_fd(host_fd);
            return execute_on_inode(pid, memory, store, ro_mounts, creds, mount_idx, host_fd, st, query, name);
        }
        if !follow && (rc == knix_abi::ERR_LOOP || rc == knix_abi::ERR_NOTDIR) {
            var smount: i64 = -1;
            var sst = knix_linux_ro_mounts::HostStat {};
            var sres: u8[>..] = [];
            let src = knix_ro_mount_io::stat_path(ro_mounts, base, lookup_path, false, smount, sst, sres);
            if src == 0 && sst.is_link {
                return execute_on_inode(pid, memory, store, ro_mounts, creds, smount, -1, sst, query, name);
            }
        }
        if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR {
            return operate_readonly(query, name, root);
        }
        if rc < 0 && rc != knix_ro_mount_io::NOT_MOUNTED {
            return rc;
        }
    }

    var dev_kind = knix_resources::ResourceKind.File;
    var dev_res: i64 = 0;
    if knix_io::resolve_device_path(base, lookup_path, terminals, dev_kind, dev_res) {
        return operate_readonly(query, name, root);
    }
    var proc_fd: i64 = -1;
    if knix_io::match_proc_path(base, lookup_path, fs.self_pid, proc_fd) != 0 {
        return operate_readonly(query, name, root);
    }
    let _, vstatus = knix_io::find_virtual_path(files, table, fs, query.directory, lookup_path);
    if vstatus < 0 { return vstatus; }
    return operate_readonly(query, name, root);
}
