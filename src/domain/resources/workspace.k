namespace knix_workspace;

let MOUNT = "work";
let INVALID_NAME: i64 = -1;
let OUTSIDE_GRANT: i64 = -2;
let PATH_TOO_LONG: i64 = -3;

fn mount_member(path: const u8[:]) -> i64 {
    var begin: i64 = 0;
    var end: i64 = 0;
    while begin < path.len {
        while begin < path.len && path[begin] == 47 { begin += 1; }
        end = begin;
        while end < path.len && path[end] != 47 { end += 1; }
        if path[begin..end] != "." { break; }
        begin = end;
    }
    if path[begin..end] != MOUNT { return -1; }
    while end < path.len && path[end] == 47 { end += 1; }
    return end;
}

fn ends_in_dot(path: const u8[:]) -> bool {
    var end = path.len;
    while end > 0 && path[end - 1] == 47 { end -= 1; }
    return end > 0 && path[end - 1] == 46 && (end == 1 || path[end - 2] == 47);
}

fn requires_directory(path: const u8[:]) -> bool {
    return path.len > 0 && (path[path.len - 1] == 47 || ends_in_dot(path));
}

// Keep each path relative to the selected directory capability.
fn normalize(path: const u8[:], out: u8[:]) -> i64 {
    var used: i64 = 0;
    var start: i64 = 0;
    while start < path.len {
        while start < path.len && path[start] == 47 { start += 1; }
        let begin = start;
        while start < path.len && path[start] != 47 {
            let char = path[start];
            if char < 32 || char == 92 || char == 58 || char == 42 || char == 63 {
                return INVALID_NAME;
            }
            start += 1;
        }
        if begin == start { break; }
        let name = path[begin..start];
        if name == "." { continue; }
        if name == ".." {
            return OUTSIDE_GRANT;
        }
        if used != 0 {
            if used == out.len { return PATH_TOO_LONG; }
            out[used] = 47;
            used += 1;
        }
        if name.len > out.len - used { return PATH_TOO_LONG; }
        for char, index in name { out[used + index] = char; }
        used += name.len;
    }
    return used;
}
