import domain.policy.credentials;
import domain.policy.identity;

namespace knix_user_ns;

let NEWUSER: u64 = 0x10000000;
let MAP_GID: u32 = 1<<6;
let MAP_UID: u32 = 1<<7;
let CHANGE_ROOT: u32 = 1<<18;
// The only guest SYS_ADMIN operation implemented here is CLONE_NEWPID.
// No capability is forwarded to Darwin.
let CREATE_PID_NS: u32 = 1<<21;
let MAPPING_RIGHTS: u32 = MAP_UID | MAP_GID | CHANGE_ROOT | CREATE_PID_NS;
struct Rights {
    effective: u32 = 0,
    permitted: u32 = 0,
}

fn restrict(rights: Rights&, effective: u32, permitted: u32) -> bool {
    if (effective & ~permitted) != 0 || (permitted & ~rights.permitted) != 0 { return false; }
    rights = Rights {effective,permitted};
    return true;
}

let OVERFLOW: u32 = 65534;

// A single unprivileged mapping per ID class. Parent IDs are immutable;
// a child-local UID of zero never confers authority outside this mapping.
struct Scope {
    owner: i32 = 0,
    depth: u32 = 0,
    outer_uid: u32 = 0,
    outer_gid: u32 = 0,
    uid: u32 = knix_policy::UNCHANGED_ID,
    gid: u32 = knix_policy::UNCHANGED_ID,
    deny_groups: bool = false,
}

fn inode(s: const Scope&) -> u64 {
    return 0x100000000 + ((s.owner as u64)<<6) + s.depth;
}

fn eligible(s: const Scope&, c: const knix_policy::Credentials&) -> bool {
    if s.depth >= 32 || c.user.effective == 0 || c.group.effective == 0 { return false; }
    if s.depth > 0 && (s.uid == knix_policy::UNCHANGED_ID || s.gid == knix_policy::UNCHANGED_ID) { return false; }
    let u = c.user.effective;
    let g = c.group.effective;
    return c.user == knix_policy::CredentialIds {u,u,u,u} &&
           c.group == knix_policy::CredentialIds {g,g,g,g} && c.supplementary == -1;
}

fn visible(s: const Scope&) -> knix_policy::Credentials {
    let uid = if s.uid == knix_policy::UNCHANGED_ID { OVERFLOW } else { s.uid };
    let gid = if s.gid == knix_policy::UNCHANGED_ID { OVERFLOW } else { s.gid };
    return knix_policy::launch_credentials(knix_policy::Identity {uid,gid});
}

enum File { None, UserMap, GroupMap, SetGroups }

fn file(path: const u8[:]) -> File {
    if path == "/proc/self/uid_map" { return .UserMap; }
    if path == "/proc/self/gid_map" { return .GroupMap; }
    if path == "/proc/self/setgroups" { return .SetGroups; }
    return .None;
}

fn write(s: Scope&, owner: i32, rights: Rights, kind: File, data: const u8[:]) -> i64 {
    if s.owner == 0 || s.owner != owner { return -1; }
    let required = if kind == .UserMap { MAP_UID } else { MAP_GID };
    if (rights.effective & required) == 0 { return -1; }
    if data.len == 0 || data.len >= 4096 { return -22; }
    var end = data.len;
    if data[end-1] == 10 { end -= 1; }
    if kind == .SetGroups {
        if data[..end] == "allow" { return if s.deny_groups { -1 } else { data.len }; }
        if data[..end] != "deny" { return -22; }
        if s.gid != knix_policy::UNCHANGED_ID { return -1; }
        s.deny_groups = true;
        return data.len;
    }
    if kind != .UserMap && kind != .GroupMap { return -22; }
    let user = kind == .UserMap;
    if (user && s.uid != knix_policy::UNCHANGED_ID) ||
       (!user && (s.gid != knix_policy::UNCHANGED_ID || !s.deny_groups)) { return -1; }
    var fields: u32[3] = [0;3];
    var pos: i64 = 0;
    for i in 3 {
        while pos < end && (data[pos] == 32 || data[pos] == 9) { pos += 1; }
        let start = pos;
        while pos < end && data[pos] >= 48 && data[pos] <= 57 { pos += 1; }
        fields[i] = knix_policy::parse_guest_id(data[start..pos]);
        if fields[i] == knix_policy::UNCHANGED_ID { return -22; }
    }
    if pos != end || fields[2] == 0 { return -22; }
    if fields[2] != 1 || fields[1] != (if user { s.outer_uid } else { s.outer_gid }) { return -1; }
    if user { s.uid = fields[0]; } else { s.gid = fields[0]; }
    return data.len;
}
