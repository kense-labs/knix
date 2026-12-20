import platform.windows_workspace_metadata;
import platform.windows_workspace_transport;

namespace knix_windows_xattrs;
namespace posix = knix_windows_metadata;
namespace protocol = knix_workspace_transport;

let VALUE_AT = 9 + posix::XATTR_NAME.len;
let RECORD_LIMIT: i64 = 65535;
// Version and flags precede sorted entries of one name-length byte,
// two little-endian value-length bytes, name bytes, and value bytes.
let FORMAT_BYTES: i64 = 2;
let ENTRY_BYTES: i64 = 3;
let CREATE: u64 = 1;
let REPLACE: u64 = 2;

enum Namespace { User, Trusted, Security, Acl, Invalid, Unsupported }

fn attribute_namespace(name: const u8[:]) -> Namespace {
    if name == "user." || name == "trusted." || name == "security." { return .Invalid; }
    if name.len > 5 && name[..5] == "user." { return .User; }
    if name.len > 8 && name[..8] == "trusted." { return .Trusted; }
    if name.len > 9 && name[..9] == "security." { return .Security; }
    if name == "system.posix_acl_access" || name == "system.posix_acl_default" { return .Acl; }
    return .Unsupported;
}

fn namespace_access(kind: Namespace, root: bool, writing: bool) -> i64 {
    if kind == .Invalid { return protocol::INVALID_REQUEST; }
    if kind == .Unsupported { return protocol::OP_NOT_SUPPORTED; }
    if kind == .Security || kind == .Acl {
        return if writing { protocol::OP_NOT_SUPPORTED } else { protocol::NO_ATTRIBUTE };
    }
    if kind == .Trusted && !root {
        return if writing { protocol::NOT_PERMITTED } else { protocol::NO_ATTRIBUTE };
    }
    return 0;
}

struct Attribute {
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

fn before(left: const u8[:], right: const u8[:]) -> bool {
    for i in min(left.len, right.len) {
        if left[i] != right[i] { return left[i] < right[i]; }
    }
    return left.len < right.len;
}

fn attribute(data: const u8[:], offset: i64) -> Attribute {
    if data.len - offset < ENTRY_BYTES { return Attribute {}; }
    let name_at = offset + ENTRY_BYTES;
    let value_at = name_at + data[offset];
    let end = value_at + (data[offset + 1] | ((data[offset + 2] as i64) << 8));
    if name_at == value_at || end > data.len { return Attribute {}; }
    return Attribute { name_at, value_at, end };
}

fn search(data: const u8[:], requested: const u8[:], root: bool) -> Search, i64 {
    if data.len == 0 { return Search {}, 0; }
    if data.len < FORMAT_BYTES || data[0] != 1 || data[1] != 0 { return Search {}, protocol::FAILED; }
    var result = Search { offset: data.len, end: data.len };
    var offset = FORMAT_BYTES;
    var previous = Attribute {};
    while offset < data.len {
        let entry = attribute(data, offset);
        if entry.end == 0 { return Search {}, protocol::FAILED; }
        let name = data[entry.name_at..entry.value_at];
        for byte in name { if byte == 0 { return Search {}, protocol::FAILED; } }
        let kind = attribute_namespace(name);
        if (kind != .User && kind != .Trusted) ||
           (previous.end != 0 && !before(data[previous.name_at..previous.value_at], name)) {
            return Search {}, protocol::FAILED;
        }
        if result.offset == data.len && !before(name, requested) {
            let found = name == requested;
            result.offset = offset;
            result.end = if found { entry.end } else { offset };
            result.value_at = if found { entry.value_at } else { offset };
            result.found = found;
        }
        if root || kind == .User { result.list_size += name.len + 1; }
        previous = entry;
        offset = entry.end;
    }
    return result, 0;
}

fn list(data: const u8[:], root: bool, output: u8[:], required: i64) -> i64 {
    if output.len == 0 { return required; }
    if required > output.len { return protocol::BUFFER_SMALL; }
    var output_at: i64 = 0;
    var offset = FORMAT_BYTES;
    while offset < data.len {
        let entry = attribute(data, offset);
        let name = data[entry.name_at..entry.value_at];
        if root || attribute_namespace(name) == .User {
            for byte in name { output[output_at] = byte; output_at += 1; }
            output[output_at] = 0;
            output_at += 1;
        }
        offset = entry.end;
    }
    return output_at;
}

fn replace(handle: u64, data: const u8[:], found: Search, name: const u8[:], value: const u8[:],
           operation: u64, flags: u64) -> i64 {
    let removing = operation == protocol::REMOVE_XATTR;
    if found.found && (flags & CREATE) != 0 { return protocol::ALREADY_EXISTS; }
    if !found.found && (removing || (flags & REPLACE) != 0) { return protocol::NO_ATTRIBUTE; }
    let entry_size = if removing { 0 } else { ENTRY_BYTES + name.len + value.len };
    let version = if data.len == 0 { FORMAT_BYTES } else { 0 };
    let size = data.len - (found.end - found.offset) + entry_size + version;
    if size > RECORD_LIMIT { return protocol::DISK_FULL; }
    // Writing an empty EA value removes the reserved attribute.
    let payload = if size == FORMAT_BYTES { 0 } else { size };
    // NtSetEaFile probes Buffer for ULONG (4-byte) alignment.
    var updated = AlignedXattrBuf {};
    posix::ea_header(posix::XATTR_NAME, payload, updated.data[..]);
    if payload != 0 {
        updated.data[VALUE_AT] = 1;
        for i in found.offset { updated.data[VALUE_AT + i] = data[i]; }
        var offset = VALUE_AT + found.offset + version;
        if !removing {
            updated.data[offset] = name.len as u8;
            updated.data[offset + 1] = (value.len & 255) as u8;
            updated.data[offset + 2] = (value.len >> 8) as u8;
            offset += ENTRY_BYTES;
            for byte in name { updated.data[offset] = byte; offset += 1; }
            for byte in value { updated.data[offset] = byte; offset += 1; }
        }
        for i in found.end..data.len { updated.data[offset + i - found.end] = data[i]; }
    }
    var status: u64[2] = [0; 2];
    let raw = posix::set_ea(handle, status, updated.data[0], (VALUE_AT + payload) as u32);
    if raw >= 0 { return 0; }
    let code = raw as! u32;
    if code == 0xc0000050 || code == 0xc000007f { return protocol::DISK_FULL; }
    if code == 0xc000004f || code == 0xc00000bb { return protocol::OP_NOT_SUPPORTED; }
    if code == 0xc0000022 { return protocol::DENIED; }
    if code == 0xc00000a2 { return protocol::WRITE_PROTECTED; }
    return protocol::FAILED;
}

// NtQueryEaFile / NtSetEaFile probe Buffer for ULONG (4-byte) alignment.
struct AlignedXattrBuf {
    align: u32 = 0,
    data: u8[VALUE_AT + RECORD_LIMIT] = [0; VALUE_AT + RECORD_LIMIT],
}

fn access(handle: u64, operation: u64, name: const u8[:], value: const u8[:],
          output: u8[:], flags: u64, root: bool) -> i64 {
    var record = AlignedXattrBuf {};
    let size = posix::read_ea(handle, posix::XATTR_NAME, record.data[..]);
    if size < 0 { return size; }
    let data = record.data[VALUE_AT..VALUE_AT + size];
    let found, status = search(data, name, root);
    if status < 0 { return status; }
    if operation == protocol::LIST_XATTR { return list(data, root, output, found.list_size); }
    if operation == protocol::GET_XATTR {
        if !found.found { return protocol::NO_ATTRIBUTE; }
        let length = found.end - found.value_at;
        if output.len == 0 { return length; }
        if length > output.len { return protocol::BUFFER_SMALL; }
        for i in length { output[i] = data[found.value_at + i]; }
        return length;
    }
    return replace(handle, data, found, name, value, operation, flags);
}
