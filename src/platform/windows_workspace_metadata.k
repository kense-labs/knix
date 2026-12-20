import platform.windows_api;
import platform.windows_workspace_transport;

namespace knix_windows_metadata;
namespace protocol = knix_workspace_transport;

let READ_EA: u32 = 8;
let WRITE_EA: u32 = 16;
let READ_ATTRIBUTES: u32 = 0x80;
let WRITE_ATTRIBUTES: u32 = 0x100;
let FILETIME_EPOCH_SECONDS: i64 = 11644473600;
let FILETIME_TICKS_PER_SECOND: i64 = 10000000;
let MAX_FILETIME: u64 = 0x7fffffffffffffff;
let BACKUP_SEMANTICS: u32 = 0x02000000;
let OPEN_REPARSE_POINT: u32 = 0x00200000;
let MODE_NAME = "KNIX.MODE";
let ACCESS_TIME_NAME = "KNIX.ATIME";
let XATTR_NAME = "KNIX.XATTR";
let MUTEX_PREFIX = "Global\\Knix.Metadata.";
let MUTEX_NAME_UNITS = MUTEX_PREFIX.len + 8 + 1 + 16 + 1;
let VALUE_AT = 8 + MODE_NAME.len + 1;
let ACCESS_TIME_AT = 8 + ACCESS_TIME_NAME.len + 1;
let ACCESS_TIME_PACKET = ACCESS_TIME_AT + 9;
let MODE_PACKET_BYTES: i64 = VALUE_AT + 12;
let MAX_LINK_TARGET: i64 = protocol::MAX_PATH - 1;
let MAX_MODE_PACKET: i64 = MODE_PACKET_BYTES + MAX_LINK_TARGET;
let MODE_MASK: u64 = 0xfff;
let NO_MODE: u64 = 0xffffffffffffffff;
let STAT_TIMES: u64 = 1;
let STAT_ALLOCATION: u64 = 2;

extern "ntdll.dll" {
    fn query_ea(handle: u64, status: u64[2]&, data: u8&, length: u32, single: u8,
                names: const u8&, name_bytes: u32, index: u64, restart: u8) -> i32 = "NtQueryEaFile";
    fn set_ea(handle: u64, status: u64[2]&, data: const u8&, length: u32) -> i32 = "NtSetEaFile";
}

extern "kernel32.dll" {
    fn create_named_mutex(security: u64, name: u64, flags: u32, access: u32) -> u64 = "CreateMutexExW";
}

fn permission_mutex(device: u64, inode: u64) -> u64 {
    let digits = "0123456789abcdef";
    var name: u16[MUTEX_NAME_UNITS] = [0; MUTEX_NAME_UNITS];
    for byte, i in MUTEX_PREFIX { name[i] = byte; }
    for i in 8 { name[MUTEX_PREFIX.len + i] = digits[((device >> ((7 - i) * 4)) & 15) as i64]; }
    name[MUTEX_PREFIX.len + 8] = 46;
    for i in 16 { name[MUTEX_PREFIX.len + 9 + i] = digits[((inode >> ((15 - i) * 4)) & 15) as i64]; }
    return create_named_mutex(0, knix_win::wide_ptr(name[..]), 0, 0x100001);
}

struct Permissions {
    mode: u64 = NO_MODE,
    owners: u64 = protocol::DEFAULT_OWNERS,
    link_length: i64 = 0,
}

// NtQueryEaFile / NtSetEaFile probe Buffer and EaList for ULONG (4-byte) alignment.
struct AlignedEaSelect {
    align: u32 = 0,
    data: u8[6 + XATTR_NAME.len] = [0; 6 + XATTR_NAME.len],
}

struct AlignedEaMode {
    align: u32 = 0,
    data: u8[MAX_MODE_PACKET] = [0; MAX_MODE_PACKET],
}

struct AlignedEaTime {
    align: u32 = 0,
    data: u8[ACCESS_TIME_PACKET] = [0; ACCESS_TIME_PACKET],
}

fn ea_header(name: const u8[:], size: i64, buffer: u8[:]) {
    for i in 9 + name.len { buffer[i] = 0; }
    buffer[5] = name.len as u8;
    buffer[6] = (size & 255) as u8;
    buffer[7] = (size >> 8) as u8;
    for byte, index in name { buffer[8 + index] = byte; }
}

fn read_ea(handle: u64, name: const u8[:], record: u8[:]) -> i64 {
    var selected = AlignedEaSelect {};
    selected.data[4] = name.len as u8;
    for byte, index in name { selected.data[5 + index] = byte; }
    var status: u64[2] = [0; 2];
    let raw = query_ea(handle, status, record[0], record.len as u32, 1,
                       selected.data[0], (6 + name.len) as u32, 0, 1);
    let code = raw as! u32;
    if code == 0xc000004f || code == 0xc0000051 || code == 0xc0000052 || code == 0x80000012 { return 0; }
    let at = name.len + 9;
    if raw < 0 || status[1] < (at as u64) || record[5] != (name.len as u8) ||
       record[8..at - 1] != name || record[at - 1] != 0 { return protocol::FAILED; }
    let size = record[6] | ((record[7] as i64) << 8);
    if at + size > record.len || status[1] != ((at + size) as u64) { return protocol::FAILED; }
    return size;
}

fn mode_packet(permissions: Permissions, buffer: u8[:], target: const u8[:] = "") -> i64 {
    let size = 12 + target.len;
    ea_header(MODE_NAME, size, buffer);
    buffer[VALUE_AT + 1] = 0;
    buffer[VALUE_AT] = if target.len != 0 { 3 } else { 2 };
    buffer[VALUE_AT + 2] = (permissions.mode & 255) as u8;
    buffer[VALUE_AT + 3] = (permissions.mode >> 8) as u8;
    for i in 8 { buffer[VALUE_AT + 4 + i] = ((permissions.owners >> (8 * i)) & 255) as u8; }
    for byte, index in target { buffer[MODE_PACKET_BYTES + index] = byte; }
    return VALUE_AT + size;
}

fn default_mode(attributes: u64) -> u64 {
    if (attributes & protocol::DIRECTORY) != 0 { return 0x1ed; }
    return if (attributes & protocol::READ_ONLY) != 0 { 0x124 } else { 0x1a4 };
}

fn read_permissions(handle: u64, attributes: u64, target: u8[:]) -> Permissions, i64 {
    var buf = AlignedEaMode {};
    let value_size = read_ea(handle, MODE_NAME, buf.data[..]);
    if value_size == 0 { return Permissions { mode: default_mode(attributes) }, 0; }
    if value_size < 4 || buf.data[VALUE_AT + 1] != 0 || buf.data[VALUE_AT + 3] > (MODE_MASK >> 8) {
        return Permissions {}, protocol::FAILED;
    }
    let mode = buf.data[VALUE_AT + 2] | ((buf.data[VALUE_AT + 3] as u64) << 8);
    if value_size == 4 && buf.data[VALUE_AT] == 1 {
        return Permissions { mode: mode }, 0;
    }
    let is_link = buf.data[VALUE_AT] == 3 && value_size > 12 && (attributes & protocol::DIRECTORY) == 0;
    if !is_link && (value_size != 12 || buf.data[VALUE_AT] != 2) {
        return Permissions {}, protocol::FAILED;
    }
    var owners: u64 = 0;
    for i in 8 { owners |= (buf.data[VALUE_AT + 4 + i] as u64) << (8 * i); }
    if protocol::owner(owners) == protocol::UNCHANGED_ID || protocol::group(owners) == protocol::UNCHANGED_ID {
        return Permissions {}, protocol::FAILED;
    }
    let length = if is_link { value_size - 12 } else { 0 };
    for index in length {
        let byte = buf.data[MODE_PACKET_BYTES + index];
        if byte == 0 { return Permissions {}, protocol::FAILED; }
        if index < target.len { target[index] = byte; }
    }
    return Permissions { mode, owners, length }, 0;
}

fn guest_access_time(handle: u64) -> u64, i64 {
    var buf = AlignedEaTime {};
    let size = read_ea(handle, ACCESS_TIME_NAME, buf.data[..]);
    if size <= 0 { return 0, size; }
    if size != 9 || buf.data[ACCESS_TIME_AT] != 1 { return 0, protocol::FAILED; }
    var ticks: u64 = 0;
    for i in 8 { ticks |= (buf.data[ACCESS_TIME_AT + 1 + i] as u64) << (8 * i); }
    if ticks == 0 || ticks > MAX_FILETIME { return 0, protocol::FAILED; }
    return ticks, 0;
}

fn set_guest_access_time(handle: u64, ticks: u64) -> i32 {
    var buf = AlignedEaTime {};
    let size = if ticks == 0 { 0 } else { 9 };
    ea_header(ACCESS_TIME_NAME, size, buf.data[..]);
    if size != 0 {
        buf.data[ACCESS_TIME_AT] = 1;
        for i in 8 { buf.data[ACCESS_TIME_AT + 1 + i] = ((ticks >> (8 * i)) & 255) as u8; }
    }
    var status: u64[2] = [0; 2];
    return set_ea(handle, status, buf.data[0], (ACCESS_TIME_AT + size) as u32);
}

fn permissions(handle: u64, attributes: u64) -> Permissions, i64 {
    var target: u8[0] = [];
    return read_permissions(handle, attributes, target[..]);
}

fn set_permissions(handle: u64, permissions: Permissions, target: const u8[:]) -> i32 {
    var buf = AlignedEaMode {};
    let size = mode_packet(permissions, buf.data[..], target);
    var status: u64[2] = [0; 2];
    return set_ea(handle, status, buf.data[0], size as u32);
}

fn unix_to_filetime(seconds: i64, nanoseconds: u64) -> u64 {
    let span = FILETIME_TICKS_PER_SECOND;
    let epoch = FILETIME_EPOCH_SECONDS;
    if seconds < -epoch || seconds > ((MAX_FILETIME as i64) / span) - epoch { return 0; }
    let value = ((seconds + epoch) as u64) * (span as u64) + nanoseconds / 100;
    return if value <= MAX_FILETIME { value } else { 0 };
}

fn complete_stat(handle: u64, result: protocol::Reply&) {
    let permissions, problem = permissions(handle, result.attributes);
    if problem < 0 {
        result.result = problem;
        return;
    }
    result.permissions = permissions.mode;
    result.owners = permissions.owners;
    if permissions.link_length != 0 {
        result.attributes |= protocol::SYMBOLIC_LINK;
        result.size = permissions.link_length as u64;
    }
    var basic: u64[5] = [0; 5];
    if knix_win::file_information_ex(handle, 0, basic[..], 40) != 0 {
        let accessed, failure = guest_access_time(handle);
        if failure < 0 {
            result.result = failure;
            return;
        }
        result.valid |= STAT_TIMES;
        result.created = basic[0];
        result.accessed = if accessed != 0 { accessed } else { basic[1] };
        result.modified = basic[2];
        result.changed = basic[3];
    }
    var standard: u64[3] = [0; 3];
    if permissions.link_length != 0 {
        result.valid |= STAT_ALLOCATION;
    } else if knix_win::file_information_ex(handle, 1, standard[..], 24) != 0 {
        result.valid |= STAT_ALLOCATION;
        result.allocation = standard[0];
    }
}
