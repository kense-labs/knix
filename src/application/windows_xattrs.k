import application.file_calls;
import application.windows_code;
import application.windows_paths;
import application.windows_terminals;
import application.windows_workspace_files;
import domain.execution.address_space;
import domain.resources.descriptor_table;
import domain.resources.terminals;
import domain.resources.virtual_files;
import platform.windows_api;
import platform.windows_workspace_transport;
import platform.windows_workspace_xattrs;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_xattr_calls;
namespace paths = knix_windows_paths;
namespace workspace = knix_workspace_files;
namespace protocol = knix_workspace_transport;

let ARGUMENT_BYTES: i64 = 16;
let MAX_ARGUMENT_BYTES: i64 = 4096;

struct Query {
    operation: u64 = 0,
    directory: u64 = knix_io::AT_FDCWD,
    path: u64 = 0,
    name: u64 = 0,
    value: u64 = 0,
    size: u64 = 0,
    flags: u64 = 0,
    at_flags: u64 = 0,
    descriptor: bool = false,
}

fn accepts(number: u64) -> bool {
    return (number >= knix_abi::SYS_SETXATTR && number <= knix_abi::SYS_FREMOVEXATTR) ||
           (number >= knix_abi::SYS_SETXATTRAT && number <= knix_abi::SYS_REMOVEXATTRAT);
}

fn writing(operation: u64) -> bool { return operation == protocol::SET_XATTR || operation == protocol::REMOVE_XATTR; }

fn decode(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
          number: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> Query, i64 {
    let operations: u64[4] = [protocol::SET_XATTR, protocol::GET_XATTR, protocol::LIST_XATTR, protocol::REMOVE_XATTR];
    var query = Query {};
    if number >= knix_abi::SYS_SETXATTRAT {
        query.operation = operations[(number - knix_abi::SYS_SETXATTRAT) as i64];
        query.directory = a & 0xffffffff;
        query.path = b;
        query.at_flags = c & 0xffffffff;
        if (query.at_flags & ~(knix_stat::AT_EMPTY_PATH | knix_stat::AT_SYMLINK_NOFOLLOW)) != 0 {
            return query, knix_abi::ERR_INVAL;
        }
        if query.operation == protocol::LIST_XATTR {
            query.value = d;
            query.size = e;
        } else {
            query.name = d;
            if query.operation != protocol::REMOVE_XATTR {
                if f < (ARGUMENT_BYTES as u64) { return query, knix_abi::ERR_INVAL; }
                if f > (MAX_ARGUMENT_BYTES as u64) { return query, knix_abi::ERR_2BIG; }
                if knix_execution::accessible(memory, knix_execution::GuestAddress { e }, knix_execution::CAN_READ) < f {
                    return query, knix_abi::ERR_FAULT;
                }
                var data: u8[MAX_ARGUMENT_BYTES] = [0; MAX_ARGUMENT_BYTES];
                knix_windows_code::read(code, e, data[..(f as i64)]);
                for i in ARGUMENT_BYTES..(f as i64) { if data[i] != 0 { return query, knix_abi::ERR_2BIG; } }
                query.value = knix_elf::le64(data[..], 0);
                query.size = knix_elf::le32(data[..], 8);
                query.flags = knix_elf::le32(data[..], 12);
            }
        }
    } else {
        let index = number - knix_abi::SYS_SETXATTR;
        query.operation = operations[(index / 3) as i64];
        let form = index % 3;
        query.descriptor = form == 2;
        query.at_flags = if form == 1 { knix_stat::AT_SYMLINK_NOFOLLOW } else { 0 };
        if query.descriptor { query.directory = a & 0xffffffff; }
        else { query.path = a; }
        if query.operation == protocol::LIST_XATTR { query.value = b; query.size = c; }
        else if query.operation == protocol::REMOVE_XATTR { query.name = b; }
        else { query.name = b; query.value = c; query.size = d; }
        if query.operation == protocol::SET_XATTR { query.flags = e & 0xffffffff; }
    }
    if query.operation == protocol::SET_XATTR {
        if query.flags > 3 { return query, knix_abi::ERR_INVAL; }
        if query.size > (protocol::XATTR_VALUE_MAX as u64) { return query, knix_abi::ERR_2BIG; }
    } else if query.flags != 0 { return query, knix_abi::ERR_INVAL; }
    query.size = min(query.size, protocol::XATTR_VALUE_MAX as u64);
    return query, 0;
}

fn mounted_xattr(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                 mount: const workspace::Mount&, query: Query, location: paths::Location, path: const u8[:],
                 name: const u8[:], by_path: bool) -> i64 {
    let prefix = path.len + name.len;
    let size = query.size as i64;
    let input_size = prefix + (if query.operation == protocol::SET_XATTR { size } else { 0 });
    let output_size = if writing(query.operation) { 0 } else { size };
    var input: u8[protocol::XATTR_PACKET_MAX] = [0; protocol::XATTR_PACKET_MAX];
    for byte, i in path { input[i] = byte; }
    for byte, i in name { input[path.len + i] = byte; }
    if input_size > prefix {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { query.value }, knix_execution::CAN_READ) < query.size {
            return knix_abi::ERR_FAULT;
        }
        knix_windows_code::read(code, query.value, input[prefix..input_size]);
    }
    let flags = (if by_path { protocol::LOOKUP_PATH } else { 0 }) |
                (if location.require_directory { protocol::REQUIRE_DIRECTORY } else { 0 });
    let request = protocol::Request { operation: query.operation, token: location.entry.resource as u64,
                    target: query.size, flags: flags, offset: query.flags, count: max(input_size, output_size) as u64,
                    path_length: path.len as u64, extra: name.len as u64 };
    var output: u8[protocol::XATTR_VALUE_MAX] = [0; protocol::XATTR_VALUE_MAX];
    let reply = workspace::call(mount.link, request, input[..input_size], output[..output_size]);
    if output_size == 0 || reply.result <= 0 { return reply.result; }
    let copied = reply.result as u64;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { query.value }, knix_execution::CAN_WRITE) < copied {
        return knix_abi::ERR_FAULT;
    }
    knix_win::copy_native_bytes(query.value, output[0], copied);
    return reply.result;
}

fn operate(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           terminals: const knix_terminals::Terminals&, mount: const workspace::Mount&, query: Query,
           location: paths::Location, path: const u8[:], by_path: bool) -> i64 {
    var name: u8[protocol::XATTR_NAME_MAX + 1] = [0; protocol::XATTR_NAME_MAX + 1];
    var length: i64 = 0;
    if query.operation != protocol::LIST_XATTR {
        length = paths::read_path(memory, code, query.name, name[..]);
        if length == 0 || length == knix_abi::ERR_NAMETOOLONG { return knix_abi::ERR_RANGE; }
        if length < 0 { return length; }
    }
    let entry = location.entry;
    if workspace::mounted(entry.kind) {
        return mounted_xattr(memory, code, mount, query, location, path, name[..length], by_path);
    }
    if entry.kind == .File && entry.resource < 0 { return knix_abi::ERR_NOENT; }
    if by_path && knix_resources::is_terminal(entry.kind) {
        let _, status = knix_windows_terminals::stat_device(terminals, entry.resource);
        if status < 0 { return status; }
    }
    if writing(query.operation) { return knix_abi::ERR_ROFS; }
    if query.operation == protocol::LIST_XATTR { return 0; }
    let kind = knix_windows_xattrs::attribute_namespace(name[..length]);
    let status = knix_windows_xattrs::namespace_access(kind, mount.identity.uid == 0, false);
    if status < 0 { return workspace::linux_result(status); }
    return knix_abi::ERR_NODATA;
}

fn dispatch(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, files: const knix_resources::VirtualFiles&,
            table: const knix_resources::DescriptorTable&, terminals: const knix_terminals::Terminals&,
            mount: const workspace::Mount&, cwd: knix_resources::PathEntry,
            number: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let query, status = decode(memory, code, number, a, b, c, d, e, f);
    if status < 0 { return status; }
    let empty = (query.at_flags & knix_stat::AT_EMPTY_PATH) != 0;
    var path: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH];
    let length = if query.descriptor || (empty && query.path == 0) { 0 }
                 else { paths::read_path(memory, code, query.path, path[..]) };
    if length < 0 { return length; }
    if query.descriptor || (length == 0 && empty && query.directory != knix_io::AT_FDCWD) {
        let description, found = knix_resources::describe(table, knix_resources::GuestFd { query.directory as i64 });
        if !found || (description.status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
        let entry = knix_resources::PathEntry { description.kind, description.resource };
        return operate(memory, code, terminals, mount, query, paths::Location { entry: entry }, "", false);
    }
    var location = paths::Location { entry: cwd };
    if length != 0 || !empty {
        let policy: paths::FinalComponent = if (query.at_flags & knix_stat::AT_SYMLINK_NOFOLLOW) != 0 { .FollowIfDirectory } else { .Follow };
        let resolved, problem = paths::locate(files, mount, table, cwd, query.directory, path[..], length, policy);
        if problem < 0 { return problem; }
        location = resolved;
    }
    defer workspace::close_directory(mount, location.owned);
    return operate(memory, code, terminals, mount, query, location, path[location.start..location.end], true);
}
