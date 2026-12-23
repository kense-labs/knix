import domain.resources.virtual_files;

namespace knix_ro_mounts;

let MAX_RO_MOUNTS: i64 = 192;
let MAX_MOUNT_NAMES: i64 = 16384;

struct RoMountRecord {
    path_start: i64 = 0,
    path_limit: i64 = 0,
    read_only: bool = true,
}

struct RoMounts {
    root_layer: i64 = -1,
    records: RoMountRecord[..MAX_RO_MOUNTS] = [],
    names: u8[MAX_MOUNT_NAMES] = [0; MAX_MOUNT_NAMES],
    names_len: i64 = 0,
}

// The writable layer contains only new top-level entries. Never route a
// virtual device, snapshot file or explicit mount through its host fd.
fn reserve_root_child(reserved: u8[>..]&, path: const u8[:]) {
    if path.len <= 1 { return; }
    var end: i64 = 1;
    while end < path.len && path[end] != 47 { end += 1; }
    reserved.append(path[1..end]);
    reserved.push(0);
}

fn layer_child(reserved: const u8[:], name: const u8[:]) -> bool {
    if name.len == 0 || name == "." || name == ".." ||
       name == "proc" || name == "dev" || name == "sys" { return false; }
    var p: i64 = 0;
    while p < reserved.len {
        var e = p;
        while e < reserved.len && reserved[e] != 0 { e += 1; }
        if reserved[p..e] == name { return false; }
        p = e+1;
    }
    return true;
}

fn mount_path(mounts: const RoMounts&, index: i64) -> const u8[:] {
    let record = mounts.records[index];
    return mounts.names[record.path_start..record.path_limit];
}

// Join a verified mount-relative path to its guest name. Leave room
// for getcwd's trailing NUL, which is not part of a readlink result.
fn guest_name(mounts: const RoMounts&, index: i64, relative: const u8[:], out: u8[:]) -> i64 {
    if index < -1 || index >= mounts.records.len { return -1; }
    let prefix = if index < 0 { "/work" } else { mount_path(mounts, index) };
    let slash = relative.len > 0 && prefix != "/";
    let start = prefix.len + (if slash { 1 } else { 0 });
    let length = start + relative.len;
    if length >= out.len { return -1; }
    for byte, pos in prefix { out[pos] = byte; }
    if slash { out[prefix.len] = 47; }
    for byte, pos in relative { out[start + pos] = byte; }
    out[length] = 0;
    return length;
}

fn normalize_mount_path(path: const u8[:], out: u8[>..]&) -> bool {
    var trimmed = path;
    while trimmed.len > 1 && trimmed[trimmed.len - 1] == 47 { trimmed = trimmed[..trimmed.len - 1]; }
    if trimmed.len <= 1 || trimmed[0] != 47 { return false; }
    return knix_resources::path_key(trimmed, out);
}

fn add_mount(mounts: RoMounts&, guest_path: const u8[:], read_only: bool = true, allow_nested: bool = false) -> i64 {
    if mounts.records.len == MAX_RO_MOUNTS { return -1; }
    var key: u8[>..] = [];
    let layer = !read_only && guest_path == "/";
    if layer { key.push(47); }
    else if !normalize_mount_path(guest_path, key) { return -1; }
    for i in mounts.records.len {
        let existing = mount_path(mounts, i);
        if existing == key { return -1; }
        if !allow_nested && (knix_resources::descendant(existing, key) || knix_resources::descendant(key, existing)) {
            return -1;
        }
    }
    if mounts.names_len + key.len > MAX_MOUNT_NAMES { return -1; }
    let idx = mounts.records.len;
    if layer { mounts.root_layer = idx; }
    let start = mounts.names_len;
    for byte in key {
        mounts.names[mounts.names_len] = byte;
        mounts.names_len += 1;
    }
    mounts.records.push(RoMountRecord { start, mounts.names_len, read_only });
    return idx;
}

fn conflicts_with_file(mounts: const RoMounts&, file_path: const u8[:]) -> bool {
    var key: u8[>..] = [];
    if !knix_resources::path_key(file_path, key) { return true; }
    for i in mounts.records.len {
        let existing = mount_path(mounts, i);
        if existing == key || knix_resources::descendant(key, existing) || knix_resources::descendant(existing, key) {
            return true;
        }
    }
    return false;
}

// Match an already-normalized absolute guest path against registered mounts.
// Returns (mount_index, relative_start) where path[relative_start..] is the
// mount-relative path (empty string for the mount root itself), or (-1, 0).
fn match_normalized(mounts: const RoMounts&, path: const u8[:]) -> i64, i64 {
    var best_idx: i64 = -1;
    var best_rel: i64 = 0;
    var best_len: i64 = -1;
    for i in mounts.records.len {
        if i == mounts.root_layer { continue; }
        let root = mount_path(mounts, i);
        if path == root && root.len > best_len {
            best_idx = i; best_rel = path.len; best_len = root.len;
        } else if knix_resources::descendant(path, root) && root.len > best_len {
            best_idx = i; best_rel = root.len + 1; best_len = root.len;
        }
    }
    return best_idx, best_rel;
}

// Normalize an arbitrary absolute guest path (resolving "." and ".." cleanly within "/").
fn normalize_absolute(path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if path.len == 0 || path.len >= knix_resources::MAX_PATH || path[0] != 47 { return false; }
    var starts: i64[256] = [0; 256];
    var depth: i64 = 0;
    var start: i64 = 0;
    for end in path.len + 1 {
        if end < path.len && path[end] == 0 { return false; }
        if end < path.len && path[end] != 47 { continue; }
        let part = path[start..end];
        start = end + 1;
        if part.len == 0 || part == "." { continue; }
        if part == ".." {
            if depth > 0 {
                depth -= 1;
                out.resize(starts[depth], 0);
            }
            continue;
        }
        if depth == 256 || out.len + 1 + part.len >= knix_resources::MAX_PATH { return false; }
        starts[depth] = out.len;
        depth += 1;
        out.push(47);
        out.append(part);
    }
    if out.len == 0 { out.push(47); }
    return true;
}

fn is_ancestor_dir(mounts: const RoMounts&, normalized_dir: const u8[:]) -> bool {
    let prefix = if normalized_dir == "/" { normalized_dir[..0] } else { normalized_dir };
    for i in mounts.records.len {
        if knix_resources::descendant(mount_path(mounts, i), prefix) { return true; }
    }
    return false;
}

// Enumerate distinct immediate child directory names of registered mounts under `normalized_dir`.
fn next_child_component(mounts: const RoMounts&, normalized_dir: const u8[:], start_index: i64) -> const u8[:], i64 {
    let prefix = if normalized_dir == "/" { normalized_dir[..0] } else { normalized_dir };
    for i in start_index..mounts.records.len {
        if i == mounts.root_layer { continue; }
        let path = mount_path(mounts, i);
        if !knix_resources::descendant(path, prefix) { continue; }
        let s = prefix.len + 1;
        var e = s;
        while e < path.len && path[e] != 47 { e += 1; }
        let name = path[s..e];
        var seen = false;
        for prev in i {
            let prev_path = mount_path(mounts, prev);
            if !knix_resources::descendant(prev_path, prefix) { continue; }
            var pe = s;
            while pe < prev_path.len && prev_path[pe] != 47 { pe += 1; }
            if prev_path[s..pe] == name { seen = true; break; }
        }
        if !seen { return name, i + 1; }
    }
    return mounts.names[..0], mounts.records.len;
}

// A writable root can hold an existing termination log. It does not grant
// creation in the virtual device directory. Explicit mounts own their policy.
fn allow_leaf_creation(requested: bool, root_layer: bool, device_parent: bool) -> bool
    ensures authorized: result == (requested && !(root_layer && device_parent))
{
    if !requested { return false; }
    return !root_layer || !device_parent;
}
