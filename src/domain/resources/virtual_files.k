namespace knix_resources;

let MAX_FILES: i64 = 16;
let MAX_PATH: i64 = 4096;
let MAX_FILE_BYTES: i64 = 8 * 1024 * 1024;

struct FileId {
    value: i64 = -1,
}

struct FileRecord {
    path_start: i64 = 0,
    path_limit: i64 = 0,
    data_start: i64 = 0,
    size: i64 = 0,
}

root struct VirtualFiles {
    records: FileRecord[..16] = [],
    names: u8[>..] = [],
    storage: u8[>..] = [],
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
        let record = files.records[i];
        if files.names[record.path_start..record.path_limit] == key { return FileId { i }; }
    }
    return FileId {};
}

fn add_file(files: VirtualFiles&, path: const u8[:], data: const u8[:]) -> bool {
    var key: u8[>..] = [];
    if files.records.len == MAX_FILES || data.len > MAX_FILE_BYTES - files.storage.len ||
       !path_key(path, key) || find_file(files, key).value >= 0 {
        return false;
    }
    files.records.push(FileRecord { files.names.len, files.names.len + key.len, files.storage.len, data.len });
    files.names.append(key);
    files.storage.append(data);
    return true;
}

fn file_size(files: const VirtualFiles&, id: FileId) -> i64 {
    return files.records[id.value].size;
}

fn remaining_bytes(files: const VirtualFiles&) -> i64 {
    return MAX_FILE_BYTES - files.storage.len;
}

fn snapshot_count(files: const VirtualFiles&) -> i64 { return files.records.len; }

fn snapshot_offset(files: const VirtualFiles&, id: FileId) -> i64 {
    return files.records[id.value].data_start;
}

fn snapshot_bytes(files: const VirtualFiles&) -> const u8[:] { return files.storage[..]; }

fn file_bytes(files: const VirtualFiles&, id: FileId, offset: u64, count: i64) -> const u8[:] {
    let record = files.records[id.value];
    if offset >= (record.size as u64) { return files.storage[..0]; }
    let start = offset as i64;
    var length = record.size - start;
    if count < length { length = count; }
    return files.storage[record.data_start + start..record.data_start + start + length];
}
