import domain.resources.descriptor_table;

namespace knix_resources;

let MAX_FILES: i64 = 256;
let MAX_PATH: i64 = 4096;
let MAX_FILE_BYTES: i64 = 64 * 1024 * 1024;
let MAX_RUNTIME_FILES: i64 = 16;
let MAX_RUNTIME_BYTES: i64 = 8192;

struct FileId {
    value: i64 = -1,
}

struct DirectoryId {
    value: i64 = 0,
}

struct PathEntry {
    kind: ResourceKind = ResourceKind.File,
    resource: i64 = -1,
}

enum PathStatus { Found, Missing, NotDirectory }

struct FileRecord {
    path_start: i64 = 0,
    path_limit: i64 = 0,
    data_start: i64 = 0,
    size: i64 = 0,
}

root struct VirtualFiles {
    records: FileRecord[..(MAX_FILES + MAX_RUNTIME_FILES)] = [],
    names: u8[>..] = [],
    storage: u8[>..] = [],
    grants: i64 = 0,
    grant_bytes: i64 = 0,
    grant_limit: i64 = MAX_FILE_BYTES,
}

fn path_key_into(path: const u8[:], out: u8[:]) -> i64 {
    if path.len == 0 || path.len >= MAX_PATH || path[path.len - 1] == 47 { return 0; }

    var start = 0;
    var size = 0;
    for end in path.len + 1 {
        if end < path.len && path[end] == 0 { return 0; }
        if end < path.len && path[end] != 47 { continue; }
        let component = path[start..end];
        start = end + 1;
        if component.len == 0 || component == "." { continue; }
        if component == ".." || component.len >= out.len - size { return 0; }
        out[size] = 47;
        size += 1;
        for byte in component {
            out[size] = byte;
            size += 1;
        }
    }
    if size >= MAX_PATH { return 0; }
    return size;
}

fn path_key(path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if path.len == 0 || path.len >= MAX_PATH { return false; }
    out.resize(path.len + 1, 0);
    let size = path_key_into(path, out[..]);
    out.resize(size, 0);
    return size > 0;
}

fn find_file(files: const VirtualFiles&, key: const u8[:]) -> FileId {
    for i in files.records.len {
        if file_path(files, FileId { i }) == key { return FileId { i }; }
    }
    return FileId {};
}

fn insert_file(files: VirtualFiles&, path: const u8[:], data: const u8[:]) -> bool {
    var key: u8[>..] = [];
    if !path_key(path, key) { return false; }
    for i in files.records.len {
        let existing = file_path(files, FileId { i });
        if existing == key || descendant(existing, key) || descendant(key, existing) { return false; }
    }
    files.records.push(FileRecord { files.names.len, files.names.len + key.len, files.storage.len, data.len });
    files.names.append(key);
    files.storage.append(data);
    return true;
}

fn add_file(files: VirtualFiles&, path: const u8[:], data: const u8[:]) -> bool {
    if files.grants == MAX_FILES || files.records.len != files.grants || data.len > remaining_bytes(files) ||
       !insert_file(files, path, data) { return false; }
    files.grants += 1;
    files.grant_bytes += data.len;
    return true;
}

fn add_runtime_file(files: VirtualFiles&, path: const u8[:], data: const u8[:]) -> bool {
    if files.records.len - files.grants == MAX_RUNTIME_FILES ||
       data.len > MAX_RUNTIME_BYTES - (files.storage.len - files.grant_bytes) { return false; }
    return insert_file(files, path, data);
}

// Update a synthetic file in its original allocation. Keep all record IDs
// and offsets stable, including open descriptions of adjacent files.
fn update_runtime_file(files: VirtualFiles&, id: FileId, data: const u8[:]) -> bool {
    if id.value < files.grants || id.value >= files.records.len { return false; }
    let start = files.records[id.value].data_start;
    let limit = if id.value + 1 < files.records.len { files.records[id.value + 1].data_start }
                else { files.storage.len };
    if data.len > limit - start { return false; }
    for byte, i in data { files.storage[start + i] = byte; }
    files.records[id.value].size = data.len;
    return true;
}

fn has_runtime_files(files: const VirtualFiles&) -> bool { return files.records.len > files.grants; }

fn file_path(files: const VirtualFiles&, id: FileId) -> const u8[:] {
    let record = files.records[id.value];
    return files.names[record.path_start..record.path_limit];
}

fn descendant(path: const u8[:], parent: const u8[:]) -> bool {
    return path.len > parent.len && path[parent.len] == 47 && path[..parent.len] == parent;
}

// A directory is a path prefix of its first granted descendant. The root has an empty prefix.
fn directory_path(files: const VirtualFiles&, id: DirectoryId) -> const u8[:] {
    if id.value == 0 { return files.names[..0]; }
    let path = file_path(files, FileId { id.value / MAX_PATH });
    return path[..id.value % MAX_PATH];
}

fn child_entry(files: const VirtualFiles&, parent: DirectoryId, name: const u8[:]) -> PathEntry {
    let prefix = directory_path(files, parent);
    for i in files.records.len {
        let path = file_path(files, FileId { i });
        if !descendant(path, prefix) { continue; }
        let member = path[prefix.len + 1..];
        if member == name { return PathEntry { .File, i }; }
        if descendant(member, name) { return PathEntry { .Directory, i * MAX_PATH + prefix.len + 1 + name.len }; }
    }
    return PathEntry {};
}

fn parent_directory(files: const VirtualFiles&, id: DirectoryId) -> DirectoryId {
    let path = directory_path(files, id);
    var end = path.len;
    while end > 0 && path[end - 1] != 47 { end -= 1; }
    if end <= 1 { return DirectoryId {}; }
    let prefix = path[..end - 1];
    for i in files.records.len {
        if descendant(file_path(files, FileId { i }), prefix) { return DirectoryId { i * MAX_PATH + prefix.len }; }
    }
    return DirectoryId {};
}

fn resolve_path(files: const VirtualFiles&, base: DirectoryId, path: const u8[:]) -> PathEntry, PathStatus {
    if path.len == 0 { return PathEntry {}, .Missing; }
    var directory = base;
    var start = 0;
    for end in path.len + 1 {
        if end < path.len && path[end] != 47 { continue; }
        let name = path[start..end];
        start = end + 1;
        if name.len == 0 || name == "." { continue; }
        if name == ".." {
            directory = parent_directory(files, directory);
            continue;
        }
        let entry = child_entry(files, directory, name);
        if entry.resource < 0 { return PathEntry {}, .Missing; }
        if entry.kind == .File {
            if end != path.len { return PathEntry {}, .NotDirectory; }
            return entry, .Found;
        }
        directory = DirectoryId { entry.resource };
    }
    return PathEntry { .Directory, directory.value }, .Found;
}

fn directory_end(files: const VirtualFiles&) -> i64 { return files.records.len + 2; }

fn next_entry(files: const VirtualFiles&, directory: DirectoryId, offset: u64) -> PathEntry, const u8[:], u64 {
    if offset == 0 { return PathEntry { .Directory, directory.value }, ".", 1; }
    if offset == 1 { return PathEntry { .Directory, parent_directory(files, directory).value }, "..", 2; }
    let prefix = directory_path(files, directory);
    for i in files.records.len {
        if (i as u64) < offset - 2 { continue; }
        let path = file_path(files, FileId { i });
        if !descendant(path, prefix) { continue; }
        let start = prefix.len + 1;
        var end = start;
        while end < path.len && path[end] != 47 { end += 1; }
        let name = path[start..end];
        if end == path.len { return PathEntry { .File, i }, name, (i + 3) as u64; }
        let entry = child_entry(files, directory, name);
        if entry.resource / MAX_PATH == i { return entry, name, (i + 3) as u64; }
    }
    return PathEntry {}, "", offset;
}

fn inode(kind: ResourceKind, resource: i64) -> u64 {
    if kind == .UnixSocket { return 0x600000000 + (resource as u64); }
    if kind == .HostRoDir { return 0x5ff000000 + (resource as u64); }
    if kind == .PidFd { return 0x400000000 + (resource as u64); }
    if kind == .DeviceDirectory { return 0x300000000 + (resource as u64); }
    if kind == .Character { return 0x300000100 + (resource as u64); }
    if kind == .Directory { return (MAX_FILES + 1 + resource) as u64; }
    if is_pipe(kind) { return 0x100000000 + (resource as u64); }
    if is_terminal(kind) {
        if kind == .TerminalMaster { return 0x200000001; }
        return 0x200000004 + (resource + 2) as u64;
    }
    return (resource + 1) as u64;
}

fn file_size(files: const VirtualFiles&, id: FileId) -> i64 {
    return files.records[id.value].size;
}

fn remaining_bytes(files: const VirtualFiles&) -> i64 {
    return files.grant_limit - files.grant_bytes;
}

fn snapshot_count(files: const VirtualFiles&) -> i64 { return files.grants; }

fn snapshot_offset(files: const VirtualFiles&, id: FileId) -> i64 {
    return files.records[id.value].data_start;
}

fn snapshot_bytes(files: const VirtualFiles&) -> const u8[:] { return files.storage[..files.grant_bytes]; }

fn file_bytes(files: const VirtualFiles&, id: FileId, offset: u64, count: i64) -> const u8[:] {
    let record = files.records[id.value];
    if offset >= (record.size as u64) { return files.storage[..0]; }
    let start = offset as i64;
    var length = record.size - start;
    if count < length { length = count; }
    return files.storage[record.data_start + start..record.data_start + start + length];
}
