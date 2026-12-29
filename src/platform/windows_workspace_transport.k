import platform.windows_api;

namespace knix_workspace_transport;

let MAX_PATH: i64 = 4096;
let IO_LIMIT: i64 = 65536;
let XATTR_NAME_MAX: i64 = 255;
let XATTR_VALUE_MAX: i64 = 65536;
let XATTR_PACKET_MAX: i64 = MAX_PATH + XATTR_NAME_MAX + XATTR_VALUE_MAX;
let HANDLE_LIMIT: i64 = 272;
let SHARED_PAGE: u64 = 4096;
let SHARED_HEADER: u64 = 4096;
let SHARED_FILES: i64 = 64;
let SHARED_LEASES: i64 = 256;
let SHARED_SLOTS: i64 = 16384;

// Each page needs one little-endian u32 slot in the MAP_SHARED reply.
fn mapping_bytes(pages: u64) -> i64 {
    if pages == 0 || pages > (SHARED_SLOTS as u64) || pages > ((IO_LIMIT / 4) as u64) { return 0; }
    return (pages as i64) * 4;
}

let ACCESS_READ: u64 = 1;
let ACCESS_WRITE: u64 = 2;
let CREATE_FILE: u64 = 4;
let EXCLUSIVE: u64 = 8;
let TRUNCATE: u64 = 16;
let OPEN_DIRECTORY: u64 = 32;
let TRAVERSE_DIRECTORY: u64 = 64;
let PATH_ONLY: u64 = 128;
let KEEP_LINK: u64 = 256;
let OPEN_FLAGS = ACCESS_READ | ACCESS_WRITE | CREATE_FILE | EXCLUSIVE | TRUNCATE |
                 OPEN_DIRECTORY | TRAVERSE_DIRECTORY | PATH_ONLY | KEEP_LINK;

let DIRECTORY: u64 = 1;
let READ_ONLY: u64 = 2;
let SYMBOLIC_LINK: u64 = 4;
let MOUNT_READ_ONLY: u64 = 8;
let RENAME_NOREPLACE: u64 = 1;
let RENAME_DIRECTORY: u64 = 2;
// Named roots use the original read-only token range. LIST_MOUNTS
// carries a bit for each explicitly writable index in Reply.size.
let MAX_RO_ROOTS: i64 = 16;
let RO_TOKEN_BASE: u64 = 1;
let DYNAMIC_TOKEN_BASE: u64 = 17;

let FAILED: i64 = -1;
let NOT_FOUND: i64 = -2;
let DENIED: i64 = -3;
let ALREADY_EXISTS: i64 = -4;
let DIFFERENT_DEVICE: i64 = -5;
let WRITE_PROTECTED: i64 = -6;
let INVALID_REQUEST: i64 = -7;
let DISK_FULL: i64 = -8;
let NOT_EMPTY: i64 = -9;
let NAME_TOO_LONG: i64 = -10;
let NOT_DIRECTORY: i64 = -11;
let IS_DIRECTORY: i64 = -12;
let REDIRECTED: i64 = -13;
let INVALID_HANDLE: i64 = -14;
let TOO_MANY_HANDLES: i64 = -15;
let UNSUPPORTED: i64 = -16;
let NO_MEMORY: i64 = -17;

let OPEN: u64 = 1;
let CLOSE: u64 = 2;
let STAT: u64 = 3;
let READ: u64 = 4;
let WRITE: u64 = 5;
let SYNC: u64 = 6;
let RESIZE: u64 = 7;
let MKDIR: u64 = 8;
let UNLINK: u64 = 9;
let RENAME: u64 = 10;
let DIRECTORY_ENTRY: u64 = 11;
let MAP_SHARED: u64 = 12;
let SYNC_MAPPING: u64 = 13;
let DROP_MAPPING: u64 = 14;
let GET_PATH: u64 = 15;
let ANCHOR_DIRECTORY: u64 = 16;
let ACCESS: u64 = 17;
let SET_MODE: u64 = 18;
let PARENT_DIRECTORY: u64 = 19;
let SET_TIMES: u64 = 20;
let SET_OWNER: u64 = 21;
let SYMLINK: u64 = 22;
let READ_LINK: u64 = 23;
let LINK: u64 = 24;
let GET_XATTR: u64 = 25;
let SET_XATTR: u64 = 26;
let LIST_XATTR: u64 = 27;
let REMOVE_XATTR: u64 = 28;
let STAT_FILESYSTEM: u64 = 29;
let TRUNCATE_PATH: u64 = 30;
let SET_CREDENTIALS: u64 = 31;
let SET_GROUPS: u64 = 32;
let LIST_MOUNTS: u64 = 33;
let NET_OP_BASE: u64 = 40;
let NET_SOCKET: u64 = 40;
let NET_CONNECT: u64 = 41;
let NET_BIND: u64 = 42;
let NET_LISTEN: u64 = 43;
let NET_ACCEPT: u64 = 44;
let NET_SEND: u64 = 45;
let NET_RECV: u64 = 46;
let NET_SETSOCKOPT: u64 = 47;
let NET_GETSOCKOPT: u64 = 48;
let NET_GETSOCKNAME: u64 = 49;
let NET_GETPEERNAME: u64 = 50;
let NET_SHUTDOWN: u64 = 51;
let NET_CLOSE: u64 = 52;
let SSH_CONNECT: u64 = 53;
let SSH_WRITE: u64 = 54;
let SSH_READ: u64 = 55;
let SSH_CLOSE: u64 = 56;
let NET_INTERFACES: u64 = 57;
let NET_POLL: u64 = 58;
let NET_NONBLOCK: u64 = 59;
let GROUP_LIMIT: u64 = 65536;
let NOT_PERMITTED: i64 = -19;
let TOO_MANY_LINKS: i64 = -20;
let NO_ATTRIBUTE: i64 = -21;
let BUFFER_SMALL: i64 = -22;
let FILE_LIMIT: i64 = -23;
let UNLIMITED_SIZE: u64 = 0xffffffffffffffff;
let UNCHANGED_ID: u32 = 0xffffffff;
let DEFAULT_OWNERS: u64 = 1000 | ((1000 as u64) << 32);
let TIME_UNCHANGED: u64 = 0;
let TIME_NOW: u64 = 0xffffffffffffffff;
let LOOKUP_PATH: u64 = 1;
let REQUIRE_DIRECTORY: u64 = 2;
let LINK_DESTINATION_SLASH: u64 = 4;
let OP_NOT_SUPPORTED: i64 = -18;

let VOLUME_UNKNOWN: u64 = 0;
let VOLUME_NTFS: u64 = 1;
let VOLUME_FAT: u64 = 2;
let VOLUME_EXFAT: u64 = 3;
let VOLUME_BYTES: i64 = 64;

struct Volume {
    kind: u64 = VOLUME_UNKNOWN,
    allocation_unit: u64 = 0,
    blocks: u64 = 0,
    free: u64 = 0,
    available: u64 = 0,
    identity: u64 = 0,
    name_limit: u64 = 0,
    read_only: bool = false,
}

fn encode_volume(data: u8[:], volume: Volume) {
    let words: u64[8] = [volume.kind, volume.allocation_unit, volume.blocks, volume.free,
                         volume.available, volume.identity, volume.name_limit, if volume.read_only { 1 } else { 0 }];
    for byte, i in bytes_of(words) { data[i] = byte; }
}

fn xattr_operation(operation: u64) -> bool { return operation >= GET_XATTR && operation <= REMOVE_XATTR; }

fn owners(uid: u32, gid: u32) -> u64 { return uid | ((gid as u64) << 32); }
fn owner(value: u64) -> u32 { return (value & 0xffffffff) as u32; }
fn group(value: u64) -> u32 { return (value >> 32) as u32; }

struct Request {
    operation: u64 = 0,
    token: u64 = 0,
    target: u64 = 0,
    flags: u64 = 0,
    offset: u64 = 0,
    count: u64 = 0,
    path_length: u64 = 0,
    extra: u64 = 0,
}

// The shared buffer carries path, name, and set value in that order.
// The target field is the set value length or the get/list output capacity.
fn xattr_input_size(request: Request) -> i64 {
    if (request.flags & ~(LOOKUP_PATH | REQUIRE_DIRECTORY)) != 0 ||
       request.path_length >= (MAX_PATH as u64) || request.extra > (XATTR_NAME_MAX as u64) ||
       request.target > (XATTR_VALUE_MAX as u64) { return -1; }
    if (request.flags & LOOKUP_PATH) == 0 && (request.flags != 0 || request.path_length != 0) { return -1; }
    let set = request.operation == SET_XATTR;
    let get = request.operation == GET_XATTR || request.operation == LIST_XATTR;
    let listing = request.operation == LIST_XATTR;
    if (listing != (request.extra == 0)) || (!set && request.offset != 0) ||
       (set && request.offset > 3) || (!set && !get && request.target != 0) { return -1; }
    let input = request.path_length + request.extra + (if set { request.target } else { 0 });
    let output = if get { request.target } else { 0 };
    if request.count != (if input > output { input } else { output }) { return -1; }
    return input as i64;
}

struct Reply {
    result: i64 = 0,
    size: u64 = 0,
    inode: u64 = 0,
    attributes: u64 = 0,
    device: u64 = 0,
    links: u64 = 0,
    permissions: u64 = 0,
    valid: u64 = 0,
    accessed: u64 = 0,
    modified: u64 = 0,
    changed: u64 = 0,
    created: u64 = 0,
    allocation: u64 = 0,
    owners: u64 = DEFAULT_OWNERS,
}

fn request(operation: u64, token: u64 = 0) -> Request {
    return Request { operation: operation, token: token };
}

let HEADER_BYTES: u64 = 112;
let MAPPING_BYTES: u64 = HEADER_BYTES + (XATTR_PACKET_MAX as u64);

struct Events {
    request: u64 = 0,
    reply: u64 = 0,
}

struct Link {
    base: u64 = 0,
    events: Events = Events {},
}

fn read_request(link: Link) -> Request {
    var words: u64[8] = [0; 8];
    knix_win::read_native_word_slice(words[..], link.base, 64);
    return Request { words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7] };
}

fn send_reply(link: Link, reply: Reply) -> bool {
    let words: u64[14] = [reply.result as! u64, reply.size, reply.inode, reply.attributes, reply.device, reply.links,
                          reply.permissions, reply.valid, reply.accessed, reply.modified, reply.changed, reply.created, reply.allocation, reply.owners];
    knix_win::copy_native_word_slice(link.base, words[..], HEADER_BYTES);
    return knix_win::signal_event(link.events.reply) != 0;
}

fn call(link: Link, request: Request, input: const u8[:], output: u8[:]) -> Reply {
    let limit = if xattr_operation(request.operation) { XATTR_PACKET_MAX } else { IO_LIMIT };
    if link.base == 0 || input.len > limit || output.len > limit {
        return Reply { result: FAILED };
    }
    let words: u64[8] = [request.operation, request.token, request.target, request.flags,
                         request.offset, request.count, request.path_length, request.extra];
    if input.len > 0 { knix_win::copy_native_bytes(link.base + HEADER_BYTES, input[0], input.len as u64); }
    knix_win::copy_native_word_slice(link.base, words[..], 64);
    if knix_win::signal_event(link.events.request) == 0 || knix_win::wait(link.events.reply, 0xffffffff) != 0 {
        return Reply { result: FAILED };
    }
    var reply: u64[14] = [0; 14];
    knix_win::read_native_word_slice(reply[..], link.base, HEADER_BYTES);
    let result = reply[0] as! i64;
    if result > 0 && output.len > 0 {
        if result > output.len { return Reply { result: FAILED }; }
        knix_win::read_native_bytes(output[0], link.base + HEADER_BYTES, result as u64);
    }
    return Reply { result, reply[1], reply[2], reply[3], reply[4], reply[5], reply[6], reply[7],
                   reply[8], reply[9], reply[10], reply[11], reply[12], reply[13] };
}
