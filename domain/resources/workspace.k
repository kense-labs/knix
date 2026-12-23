namespace knix_workspace;

let MOUNT = "work";
let SYMLINK_LIMIT: i64 = 40;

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
