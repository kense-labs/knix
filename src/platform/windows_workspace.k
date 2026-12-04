import std;
import platform.windows_api;
import platform.windows_workspace_transport;

namespace knix_windows_workspace;
namespace protocol = knix_workspace_transport;

let READ_DATA: u32 = 1;
let WRITE_DATA: u32 = 2;
let APPEND_DATA: u32 = 4;
let TRAVERSE: u32 = 0x20;
let READ_ATTRIBUTES: u32 = 0x80;
let DELETE: u32 = 0x10000;
let SYNCHRONIZE: u32 = 0x100000;
let SHARE_ALL: u32 = 7;
let FILE_OPEN: u32 = 1;
let FILE_CREATE: u32 = 2;
let FILE_OPEN_IF: u32 = 3;
let DIRECTORY: u32 = 1;
let NON_DIRECTORY: u32 = 0x40;
let SYNCHRONOUS: u32 = 0x20;
let OPEN_REPARSE_POINT: u32 = 0x200000;
let OBJ_DONT_REPARSE: u64 = 0x1000;
let FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
let FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
let FILE_POSITION_INFORMATION: u32 = 14;
let FILE_ID_BOTH_DIRECTORY_INFORMATION: u32 = 37;
let DIRECTORY_NAME_AT: i64 = 104;
let FILE_END_OF_FILE_INFORMATION: u32 = 20;
let FILE_DISPOSITION_INFORMATION_EX: u32 = 64;
let FILE_RENAME_INFORMATION_EX: u32 = 65;
let DELETE_POSIX: u32 = 3;
let RENAME_REPLACE_POSIX: u64 = 3;
let TOKEN_LIMIT: i64 = protocol::HANDLE_LIMIT;

extern "ntdll.dll" {
    fn create(handle: u64&, access: u32, attributes: const u64&, status: u64&, allocation: u64,
              file_attributes: u32, share: u32, disposition: u32, options: u32, ea: u64, ea_size: u32) -> i32 = "NtCreateFile";
    fn read_at(handle: u64, event: u64, apc: u64, context: u64, status: u64&, bytes: u8&,
               length: u32, offset: const i64&, key: u64) -> i32 = "NtReadFile";
    fn write_at(handle: u64, event: u64, apc: u64, context: u64, status: u64&, bytes: const u8&,
                length: u32, offset: const i64&, key: u64) -> i32 = "NtWriteFile";
    fn set_size(handle: u64, status: u64&, info: const u64&, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn set_disposition(handle: u64, status: u64&, info: const u32&, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn set_rename(handle: u64, status: u64&, info: u64, length: u32, kind: u32) -> i32 = "NtSetInformationFile";
    fn query_directory(handle: u64, event: u64, apc: u64, context: u64, status: u64&, bytes: u64,
                       length: u32, kind: u32, single: u8, name: u64, restart: u8) -> i32 = "NtQueryDirectoryFile";
    fn query_info(handle: u64, status: u64&, info: u64&, length: u32, kind: u32) -> i32 = "NtQueryInformationFile";
    fn flush(handle: u64, status: u64&) -> i32 = "NtFlushBuffersFile";
    fn system_error(status: i32) -> u32 = "RtlNtStatusToDosError";
}

struct Entry {
    handle: u64 = 0,
    token: u64 = 0,
    attributes: u64 = 0,
    flags: u64 = 0,
    cursor: u64 = 0,
    is_root: bool = false,
}

struct Workspace {
    root: u64 = 0,
    scratch: u64 = 0,
    root_inode: u64 = 0,
    scan_token: u64 = 0,
    next_token: u64 = 1,
    entries: Entry[TOKEN_LIMIT] = [Entry {}; TOKEN_LIMIT],
}

fn error(status: i32) -> i64 {
    if status >= 0 { return 0; }
    let code = status as! u32;
    if code == 0xc0000011 { return 0; } // STATUS_END_OF_FILE
    if code == 0xc00000ba { return protocol::IS_DIRECTORY; }
    if code == 0xc0000103 { return protocol::NOT_DIRECTORY; }
    if code == 0xc000050b { return protocol::REDIRECTED; }
    let native = system_error(status);
    if native == 2 || native == 3 { return protocol::NOT_FOUND; }
    if native == 5 || native == 32 || native == 33 { return protocol::DENIED; }
    if native == 17 { return protocol::DIFFERENT_DEVICE; }
    if native == 19 { return protocol::WRITE_PROTECTED; }
    if native == 80 || native == 183 { return protocol::ALREADY_EXISTS; }
    if native == 87 || native == 123 { return protocol::INVALID_REQUEST; }
    if native == 112 { return protocol::DISK_FULL; }
    if native == 145 { return protocol::NOT_EMPTY; }
    if native == 206 { return protocol::NAME_TOO_LONG; }
    if native == 267 { return protocol::NOT_DIRECTORY; }
    if native == 1920 || native == 4395 { return protocol::REDIRECTED; }
    return protocol::FAILED;
}

fn metadata(handle: u64) -> protocol::Reply {
    var info: u32[13] = [0; 13];
    if knix_win::file_information(handle, info[0]) == 0 { return protocol::Reply { result: protocol::FAILED }; }
    if (info[0] & FILE_ATTRIBUTE_REPARSE_POINT) != 0 { return protocol::Reply { result: protocol::REDIRECTED }; }
    let directory = (info[0] & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if !directory && info[10] > 1 { return protocol::Reply { result: protocol::DENIED }; }
    let attributes = (if directory { protocol::DIRECTORY } else { 0 }) |
                     (if (info[0] & 1) != 0 { protocol::READ_ONLY } else { 0 });
    return protocol::Reply {
        size: ((info[8] as u64) << 32) | info[9],
        inode: ((info[11] as u64) << 32) | info[12],
        attributes: attributes,
        device: info[7],
        links: info[10],
    };
}

fn open_root(workspace: Workspace&, path: const u8[:]) -> bool {
    var wide: u16[32768] = [0; 32768];
    if path.len == 0 || path.len >= wide.len { return false; }
    let count = knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, wide[0], (wide.len - 1) as i32);
    if count <= 0 { return false; }
    let root = knix_win::open_file(wide[0], READ_DATA | TRAVERSE | READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL,
                                  0, 3, 0x02000000 | OPEN_REPARSE_POINT, 0);
    if root == 0xffffffffffffffff { return false; }
    let stat = metadata(root);
    if stat.result < 0 || (stat.attributes & protocol::DIRECTORY) == 0 {
        knix_win::close_handle(root);
        return false;
    }
    workspace.root = root;
    workspace.root_inode = stat.inode;
    workspace.scratch = knix_win::heap_alloc(knix_win::heap(), 0, 2 * (protocol::MAX_PATH as u64) + 32);
    return workspace.scratch != 0;
}

fn release(workspace: Workspace&) {
    for entry in workspace.entries { if entry.handle != 0 { knix_win::close_handle(entry.handle); } }
    if workspace.root != 0 { knix_win::close_handle(workspace.root); }
    if workspace.scratch != 0 { knix_win::heap_free(knix_win::heap(), 0, workspace.scratch); }
}

fn token_index(workspace: const Workspace&, token: u64) -> i64 {
    if token != 0 {
        for i in TOKEN_LIMIT {
            if workspace.entries[i].token == token { return i; }
        }
    }
    return -1;
}

fn base_handle(workspace: const Workspace&, token: u64) -> u64, i64 {
    if token == 0 { return workspace.root, 0; }
    let index = token_index(workspace, token);
    if index < 0 { return 0, protocol::INVALID_HANDLE; }
    let entry = workspace.entries[index];
    if (entry.attributes & protocol::DIRECTORY) == 0 { return 0, protocol::NOT_DIRECTORY; }
    return entry.handle, 0;
}

fn host_name(path: const u8[:], wide: u16[:]) -> i64 {
    if path.len == 0 { return 0; }
    if path == "." || path == ".." { return protocol::DENIED; }
    for byte in path {
        if byte < 32 || byte == 47 || byte == 92 || byte == 58 || byte == 42 || byte == 63 { return protocol::INVALID_REQUEST; }
    }
    let length = knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, wide[0], wide.len as i32) as i64;
    if length == 0 { return protocol::INVALID_REQUEST; }
    return length;
}

fn open_component(workspace: const Workspace&, root: u64, path: const u8[:], access: u32,
                 disposition: u32, options: u32) -> u64, i64 {
    if path.len == 0 {
        if disposition != FILE_OPEN { return 0, protocol::ALREADY_EXISTS; }
        if (options & NON_DIRECTORY) != 0 || (access & (WRITE_DATA | APPEND_DATA | DELETE)) != 0 {
            return 0, protocol::IS_DIRECTORY;
        }
        var duplicate: u64 = 0;
        let process = knix_win::current_process();
        if knix_win::duplicate_handle(process, root, process, duplicate, 0, 0, 2) == 0 {
            return 0, protocol::FAILED;
        }
        return duplicate, 0;
    }
    var wide: u16[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let length = host_name(path, wide[..]);
    if length < 0 { return 0, length; }
    let bytes = (length as u64) * 2;
    let name: u64[2] = [bytes | (bytes << 16), workspace.scratch + 16];
    knix_win::copy_native_words(workspace.scratch, name[0], 16);
    knix_win::copy_native_wide(workspace.scratch + 16, wide[0], bytes);
    // OBJECT_ATTRIBUTES and UNICODE_STRING have the Win64 pointer layout.
    let attributes: u64[6] = [48, root, workspace.scratch, OBJ_DONT_REPARSE, 0, 0];
    var status: u64[2] = [0; 2];
    var handle: u64 = 0;
    let result = create(handle, access | SYNCHRONIZE | READ_ATTRIBUTES, attributes[0], status[0], 0, 0,
                        SHARE_ALL, disposition, options | SYNCHRONOUS | OPEN_REPARSE_POINT, 0, 0);
    return handle, error(result);
}

fn open_relative(workspace: const Workspace&, root: u64, path: const u8[:], access: u32,
                 disposition: u32, options: u32) -> u64, i64 {
    var parent = root;
    defer { if parent != root { knix_win::close_handle(parent); } }
    var start: i64 = 0;
    for byte, end in path {
        if byte != 47 { continue; }
        if end == start || end + 1 == path.len { return 0, protocol::INVALID_REQUEST; }
        let handle, problem = open_component(workspace, parent, path[start..end], TRAVERSE, FILE_OPEN, DIRECTORY);
        if problem < 0 { return 0, problem; }
        let info = metadata(handle);
        if info.result < 0 {
            knix_win::close_handle(handle);
            return 0, info.result;
        }
        if parent != root { knix_win::close_handle(parent); }
        parent = handle;
        start = end + 1;
    }
    return open_component(workspace, parent, path[start..], access, disposition, options);
}

fn resize(handle: u64, bytes: u64) -> i64 {
    if bytes > 0x7fffffffffffffff { return protocol::INVALID_REQUEST; }
    var status: u64[2] = [0; 2];
    return error(set_size(handle, status[0], bytes, 8, FILE_END_OF_FILE_INFORMATION));
}

fn open_entry(workspace: Workspace&, root: u64, path: const u8[:], flags: u64) -> protocol::Reply {
    if (flags & ~protocol::OPEN_FLAGS) != 0 || (flags & (protocol::ACCESS_READ | protocol::ACCESS_WRITE)) == 0 ||
       (flags & (protocol::CREATE_FILE | protocol::OPEN_DIRECTORY)) == (protocol::CREATE_FILE | protocol::OPEN_DIRECTORY) {
        return protocol::Reply { result: protocol::INVALID_REQUEST };
    }
    var slot: i64 = 0;
    while slot < TOKEN_LIMIT && workspace.entries[slot].handle != 0 { slot += 1; }
    if slot == TOKEN_LIMIT { return protocol::Reply { result: protocol::TOO_MANY_HANDLES }; }
    let writable = (flags & protocol::ACCESS_WRITE) != 0;
    let truncate = (flags & protocol::TRUNCATE) != 0;
    let creating = (flags & protocol::CREATE_FILE) != 0;
    let directory = (flags & protocol::OPEN_DIRECTORY) != 0;
    if directory && (writable || truncate) { return protocol::Reply { result: protocol::IS_DIRECTORY }; }
    let disposition = if !creating { FILE_OPEN } else if (flags & protocol::EXCLUSIVE) != 0 { FILE_CREATE } else { FILE_OPEN_IF };
    let desired = (if (flags & protocol::ACCESS_READ) != 0 { READ_DATA } else { 0 as u32 }) |
                  (if writable || truncate { WRITE_DATA | APPEND_DATA } else { 0 as u32 });
    let options = if directory { DIRECTORY } else if creating || writable || truncate { NON_DIRECTORY } else { 0 as u32 };
    let handle, problem = open_relative(workspace, root, path, desired, disposition, options);
    if problem < 0 { return protocol::Reply { result: problem }; }
    var reply = metadata(handle);
    if reply.result == 0 && truncate { reply.result = resize(handle, 0); }
    if reply.result < 0 {
        knix_win::close_handle(handle);
        return reply;
    }
    let token = workspace.next_token;
    workspace.next_token += 1;
    workspace.entries[slot] = Entry { handle: handle, token: token, attributes: reply.attributes, flags: flags,
                                     is_root: reply.inode == workspace.root_inode && (reply.attributes & protocol::DIRECTORY) != 0 };
    reply.result = token as i64;
    return reply;
}

fn node_change(workspace: const Workspace&, root: u64, request: protocol::Request,
               path: const u8[:], other: const u8[:]) -> i64 {
    let mkdir = request.operation == protocol::MKDIR;
    let rename = request.operation == protocol::RENAME;
    if path.len == 0 { return if mkdir { protocol::ALREADY_EXISTS } else { protocol::DENIED }; }
    let allowed = if mkdir { 0 } else if rename { protocol::RENAME_NOREPLACE | protocol::RENAME_DIRECTORY } else { 1 };
    if (request.flags & ~allowed) != 0 { return protocol::INVALID_REQUEST; }
    let directory = if rename { (request.flags & protocol::RENAME_DIRECTORY) != 0 } else { mkdir || request.flags == 1 };
    let options = if directory { DIRECTORY } else if !rename { NON_DIRECTORY } else { 0 as u32 };
    let access = if mkdir { READ_DATA } else { DELETE };
    let handle, problem = open_relative(workspace, root, path, access, if mkdir { FILE_CREATE } else { FILE_OPEN }, options);
    if problem < 0 { return problem; }
    defer knix_win::close_handle(handle);
    let stat = metadata(handle);
    if stat.result < 0 { return stat.result; }
    if mkdir { return 0; }
    var status: u64[2] = [0; 2];
    if !rename {
        return error(set_disposition(handle, status[0], DELETE_POSIX, 4, FILE_DISPOSITION_INFORMATION_EX));
    }
    if other.len == 0 { return protocol::DENIED; }
    let target, target_problem = base_handle(workspace, request.target);
    if target_problem < 0 { return target_problem; }
    var end = other.len;
    while end > 0 && other[end - 1] != 47 { end -= 1; }
    var parent = target;
    if end > 0 {
        let native, failure = open_relative(workspace, target, other[..end - 1], TRAVERSE, FILE_OPEN, DIRECTORY);
        if failure < 0 { return failure; }
        parent = native;
    }
    defer { if end > 0 { knix_win::close_handle(parent); } }
    let parent_info = metadata(parent);
    if parent_info.result < 0 { return parent_info.result; }
    var wide: u16[protocol::MAX_PATH] = [0; protocol::MAX_PATH];
    let units = host_name(other[end..], wide[..]);
    if units <= 0 { return if units < 0 { units } else { protocol::INVALID_REQUEST }; }
    let length = (units as u64) * 2;
    let flags = if (request.flags & protocol::RENAME_NOREPLACE) != 0 { 0 as u64 } else { RENAME_REPLACE_POSIX };
    let info: u64[3] = [flags, parent, length];
    knix_win::copy_native_words(workspace.scratch, info[0], 24);
    knix_win::copy_native_wide(workspace.scratch + 20, wide[0], length);
    return error(set_rename(handle, status[0], workspace.scratch, (20 + length) as u32, FILE_RENAME_INFORMATION_EX));
}

fn data_transfer(entry: Entry, request: protocol::Request, data: u8[:]) -> protocol::Reply {
    let writing = request.operation == protocol::WRITE;
    let required = if writing { protocol::ACCESS_WRITE } else { protocol::ACCESS_READ };
    if (entry.attributes & protocol::DIRECTORY) != 0 { return protocol::Reply { result: protocol::IS_DIRECTORY }; }
    if (entry.flags & required) == 0 { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
    if request.offset > 0x7fffffffffffffff || request.flags > 1 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
    let append = writing && request.flags == 1;
    let offset = if append { -1 } else { request.offset as i64 };
    if data.len == 0 { return protocol::Reply {}; }
    var status: u64[2] = [0; 2];
    let raw = if writing { write_at(entry.handle, 0, 0, 0, status[0], data[0], data.len as u32, offset, 0) }
              else { read_at(entry.handle, 0, 0, 0, status[0], data[0], data.len as u32, offset, 0) };
    let result = error(raw);
    if result < 0 { return protocol::Reply { result: result }; }
    if status[1] > (data.len as u64) { return protocol::Reply { result: protocol::FAILED }; }
    if append {
        let transferred = status[1];
        var end: u64 = 0;
        let problem = error(query_info(entry.handle, status[0], end, 8, FILE_POSITION_INFORMATION));
        if problem != 0 { return protocol::Reply { result: problem }; }
        return protocol::Reply { result: transferred as i64, size: end };
    }
    return protocol::Reply { result: status[1] as i64, size: request.offset + status[1] };
}

fn directory_entry(workspace: Workspace&, index: i64, cookie: u64, data: u8[:]) -> protocol::Reply {
    let entry = workspace.entries[index];
    if (entry.attributes & protocol::DIRECTORY) == 0 { return protocol::Reply { result: protocol::NOT_DIRECTORY }; }
    var restart: u8 = if workspace.scan_token == entry.token && cookie == entry.cursor { 0 } else { 1 };
    workspace.scan_token = entry.token;
    var cursor = if restart == 0 { entry.cursor } else { 0 };
    let packet_bytes: u32 = 616;
    var wide: u16[256] = [0; 256];
    var status: u64[2] = [0; 2];
    while true {
        let raw = query_directory(entry.handle, 0, 0, 0, status[0], workspace.scratch, packet_bytes,
                                  FILE_ID_BOTH_DIRECTORY_INFORMATION, 1, 0, restart);
        restart = 0;
        let code = raw as! u32;
        if code == 0x80000006 || code == 0xc000000f { return protocol::Reply {}; }
        if raw < 0 { return protocol::Reply { result: error(raw) }; }
        cursor += 1;
        workspace.entries[index].cursor = cursor;
        if cursor <= cookie { continue; }
        let length = min(status[1], packet_bytes) as i64;
        if length < DIRECTORY_NAME_AT { return protocol::Reply { result: protocol::FAILED }; }
        var fields: u64[2] = [0; 2];
        knix_win::read_native_words(fields[0], workspace.scratch + 56, 8);
        knix_win::read_native_words(fields[1], workspace.scratch + 96, 8);
        let attributes = (fields[0] & 0xffffffff) as u32;
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 { continue; }
        let bytes = (fields[0] >> 32) as i64;
        if bytes == 0 || (bytes & 1) != 0 || bytes > length - DIRECTORY_NAME_AT || bytes / 2 > wide.len {
            return protocol::Reply { result: protocol::FAILED };
        }
        if data.len == 0 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
        knix_win::read_native_wide(wide[0], workspace.scratch + (DIRECTORY_NAME_AT as u64), bytes as u64);
        let count = knix_win::wide_to_utf8(65001, 0x80, wide[0], (bytes / 2) as i32, data[0], data.len as i32, 0, 0);
        if count == 0 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
        let inode = if entry.is_root && data[..(count as i64)] == ".." { 0 } else { fields[1] };
        return protocol::Reply { result: count, size: cursor, inode: inode,
            attributes: if (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 { protocol::DIRECTORY } else { 0 } };
    }
    return protocol::Reply { result: protocol::FAILED };
}

fn process(workspace: Workspace&, request: protocol::Request, data: u8[:]) -> protocol::Reply {
    if request.operation == protocol::OPEN ||
       request.operation == protocol::MKDIR ||
       request.operation == protocol::UNLINK ||
       request.operation == protocol::RENAME ||
       (request.operation == protocol::STAT && request.flags == 1) {
        let root, problem = base_handle(workspace, request.token);
        if problem < 0 { return protocol::Reply { result: problem }; }
        if request.path_length > (protocol::MAX_PATH as u64) || request.path_length > (data.len as u64) ||
           (data.len as u64) - request.path_length > (protocol::MAX_PATH as u64) {
            return protocol::Reply { result: protocol::INVALID_REQUEST };
        }
        let length = request.path_length as i64;
        let path = data[..length];
        if request.operation == protocol::OPEN {
            return open_entry(workspace, root, path, request.flags);
        }
        if request.operation == protocol::STAT {
            if request.offset > 1 { return protocol::Reply { result: protocol::INVALID_REQUEST }; }
            let options = if request.offset == 1 { DIRECTORY } else { 0 as u32 };
            let handle, failure = open_relative(workspace, root, path, 0, FILE_OPEN, options);
            if failure < 0 { return protocol::Reply { result: failure }; }
            defer knix_win::close_handle(handle);
            return metadata(handle);
        }
        return protocol::Reply { result: node_change(workspace, root, request, path, data[length..]) };
    }
    let index = token_index(workspace, request.token);
    if index < 0 { return protocol::Reply { result: protocol::INVALID_HANDLE }; }
    let entry = workspace.entries[index];
    if request.operation == protocol::CLOSE {
        knix_win::close_handle(entry.handle);
        workspace.entries[index] = Entry {};
        return protocol::Reply {};
    }
    if request.operation == protocol::STAT { return metadata(entry.handle); }
    if request.operation == protocol::DIRECTORY_ENTRY { return directory_entry(workspace, index, request.offset, data); }
    if request.operation == protocol::READ || request.operation == protocol::WRITE {
        return data_transfer(entry, request, data);
    }
    if request.operation == protocol::SYNC {
        if (entry.flags & protocol::ACCESS_WRITE) == 0 { return protocol::Reply {}; }
        var status: u64[2] = [0; 2];
        return protocol::Reply { result: error(flush(entry.handle, status[0])) };
    }
    if request.operation == protocol::RESIZE {
        if (entry.attributes & protocol::DIRECTORY) != 0 || (entry.flags & protocol::ACCESS_WRITE) == 0 {
            return protocol::Reply { result: protocol::INVALID_REQUEST };
        }
        return protocol::Reply { result: resize(entry.handle, request.offset) };
    }
    return protocol::Reply { result: protocol::UNSUPPORTED };
}

fn serve(workspace: Workspace&, link: protocol::Link) -> bool {
    let request = protocol::read_request(link);
    if request.count > (protocol::IO_LIMIT as u64) {
        return protocol::send_reply(link, protocol::Reply { result: protocol::INVALID_REQUEST });
    }
    var buffer: u8[protocol::IO_LIMIT] = [0; protocol::IO_LIMIT];
    let capacity = request.count as i64;
    let reading = request.operation == protocol::READ ||
                  request.operation == protocol::DIRECTORY_ENTRY;
    let data = link.base + protocol::HEADER_BYTES;
    if capacity > 0 && !reading { knix_win::read_native_bytes(buffer[0], data, capacity as u64); }
    let reply = process(workspace, request, buffer[..capacity]);
    if reading && reply.result > 0 && reply.result <= capacity {
        knix_win::copy_native_bytes(data, buffer[0], reply.result as u64);
    }
    return protocol::send_reply(link, reply);
}
