import std;
import platform.windows_api;
import platform.windows_console;
import platform.windows_terminal_transport;
import platform.windows_workspace;
import platform.windows_workspace_transport;

namespace knix_windows_admission;

let PATH_CAPACITY: i64 = 32768;
let REPLY_WORDS: i64 = 4;
let SNAPSHOT_HEADER_SIZE: u64 = 112;
let PROTOCOL_VERSION: u64 = 0x4b4e49580000000b;
let OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;
let MAX_OUTPUT_LIMIT: u64 = 64 * 1024 * 1024;
let OUTPUT_HEADER_SIZE: u64 = 16;

let INVALID_HANDLE: u64 = 0xffffffffffffffff;
let READ_ACCESS: u32 = 0x80000000;
let WRITE_ACCESS: u32 = 0x40000000;
let FILE_SHARE_READ: u32 = 1;
let FILE_SHARE_WRITE: u32 = 2;
let OPEN_EXISTING: u32 = 3;
let FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
let FILE_TYPE_DISK: u32 = 1;
let FILE_MAP_READ: u32 = 4;
let FILE_MAP_WRITE: u32 = 2;
let PAGE_READONLY: u32 = 2;
let PAGE_READWRITE: u32 = 4;
let MEM_MAPPED: u32 = 0x40000;

let TOKEN_QUERY: u32 = 8;
let TOKEN_USER: i32 = 1;
let TOKEN_IS_APPCONTAINER: i32 = 29;
let TOKEN_CAPABILITIES: i32 = 30;
let TOKEN_APPCONTAINER_SID: i32 = 31;
let TOKEN_BUFFER_SIZE: u32 = 88;
let ATTRIBUTE_HANDLE_LIST: u64 = 0x20002;
let ATTRIBUTE_MITIGATION_POLICY: u64 = 0x20007;
let ATTRIBUTE_SECURITY_CAPABILITIES: u64 = 0x20009;
let ATTRIBUTE_JOB_LIST: u64 = 0x2000d;
// Block unsigned third-party DLL injection + Win32 extension points in AppContainer workers.
let MITIGATION_BLOCK_NON_MS_DLLS: u64 = 0x0000100100000000;
let EXTENDED_JOB_LIMITS: i32 = 9;
let CREATE_SUSPENDED: u32 = 0x4;
let CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
let EXTENDED_STARTUPINFO_PRESENT: u32 = 0x80000;
let CREATE_NO_WINDOW: u32 = 0x08000000;

fn win_error() -> i64 {
    let code = knix_win::last_error();
    return if code != 0 { code } else { 31 };
}

fn append_ascii(out: u16[:], offset: i64&, text: const u8[:]) {
    for byte in text {
        out[offset] = byte;
        offset += 1;
    }
    out[offset] = 0;
}

fn append_wide(out: u16[:], offset: i64&, text: const u16[:]) {
    for code in text {
        out[offset] = code;
        offset += 1;
    }
    out[offset] = 0;
}

fn append_native_wide(out: u16[:], offset: i64&, text: u64) -> bool {
    let len = knix_win::wide_length(text) as i64;
    if len <= 0 || len >= out.len - offset { return false; }
    knix_win::read_native_wide(out[offset..], text, (len as u64) * 2);
    offset += len;
    out[offset] = 0;
    return true;
}

fn open_image(path: const u8[:], limit: i64, size: i64&) -> u64 {
    if path.len <= 0 || path.len >= PATH_CAPACITY || limit < 0 { return INVALID_HANDLE; }
    for byte in path { if byte == 0 { return INVALID_HANDLE; } }
    var wide: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    if knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, wide[..], wide.len - 1) <= 0 { return INVALID_HANDLE; }
    let file = knix_win::open_file(wide[..], READ_ACCESS, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if file == INVALID_HANDLE { return INVALID_HANDLE; }
    if knix_win::file_type(file) != FILE_TYPE_DISK || knix_win::file_size(file, size) == 0 ||
       size < 0 || size > limit {
        knix_win::close_handle(file);
        return INVALID_HANDLE;
    }
    return file;
}

fn read_image_range(file: u64, size: i64, offset: i64, out: u8[:]) -> bool {
    if offset < 0 || offset > size || out.len > size - offset { return false; }
    var position: i64 = 0;
    if knix_win::seek_file(file, offset, position, 0) == 0 || position != offset { return false; }
    var done: i64 = 0;
    while done < out.len {
        var count: u32 = 0;
        if knix_win::read_bytes(file, out[done], min(65536, out.len - done) as u32, count, 0) == 0 ||
           count == 0 { return false; }
        done += count;
    }
    return true;
}

fn read_image(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
    var size: i64 = 0;
    let file = open_image(path, limit, size);
    if file == INVALID_HANDLE { return false; }
    defer knix_win::close_handle(file);
    image.resize(size, 0);
    var offset: i64 = 0;
    while offset < size {
        let length = min(65536, size - offset) as u32;
        var count: u32 = 0;
        if knix_win::read_bytes(file, image[offset], length, count, 0) == 0 || count == 0 { return false; }
        offset += count;
    }
    return true;
}

fn read_image_cached(path: const u8[:], limit: i64, cached_path: u8[>..]&, cached_meta: u32[6]&,
                     image: u8[>..]&, changed_out: bool&) -> bool {
    changed_out = false;
    if path.len <= 0 || path.len >= PATH_CAPACITY || limit < 0 { return false; }
    for byte in path { if byte == 0 { return false; } }
    var wide: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    if knix_win::utf8_to_wide(65001, 8, path[0], path.len as i32, wide[..], wide.len - 1) <= 0 { return false; }
    let file = knix_win::open_file(wide[..], READ_ACCESS, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if file == INVALID_HANDLE { return false; }
    defer knix_win::close_handle(file);
    var size: i64 = 0;
    if knix_win::file_type(file) != FILE_TYPE_DISK || knix_win::file_size(file, size) == 0 ||
       size < 0 || size > limit { return false; }
    var info: u32[13] = [0; 13];
    let has_info = knix_win::file_information(file, info[..]) != 0;
    if has_info && image.len == size && cached_path[..] == path &&
       cached_meta[0] == info[5] && cached_meta[1] == info[6] && cached_meta[2] == info[7] &&
       cached_meta[3] == info[9] && cached_meta[4] == info[11] && cached_meta[5] == info[12] {
        return true;
    }
    image.resize(size, 0);
    var offset: i64 = 0;
    while offset < size {
        let length = min(65536, size - offset) as u32;
        var count: u32 = 0;
        if knix_win::read_bytes(file, image[offset], length, count, 0) == 0 || count == 0 { return false; }
        offset += count;
    }
    cached_path.clear();
    cached_path.append(path);
    if has_info {
        cached_meta[0] = info[5]; cached_meta[1] = info[6]; cached_meta[2] = info[7];
        cached_meta[3] = info[9]; cached_meta[4] = info[11]; cached_meta[5] = info[12];
    } else {
        for i in 6 { cached_meta[i] = 0; }
    }
    changed_out = true;
    return true;
}

fn appcontainer_token(process: u64, expected: u64) -> bool {
    var token: u64 = 0;
    if knix_win::open_process_token(process, TOKEN_QUERY, token) == 0 { return false; }
    defer knix_win::close_handle(token);
    var present: i32 = 0;
    var returned: u32 = 0;
    var capabilities = knix_win::TokenSid {};
    if knix_win::token_value(token, TOKEN_IS_APPCONTAINER, present, 4, returned) == 0 || present == 0 ||
       knix_win::token_sid(token, TOKEN_CAPABILITIES, capabilities, TOKEN_BUFFER_SIZE, returned) == 0 ||
       (capabilities.sid & 0xffffffff) != 0 { return false; }
    if expected == 0 { return true; }
    var identity = knix_win::TokenSid {};
    return knix_win::token_sid(token, TOKEN_APPCONTAINER_SID, identity, TOKEN_BUFFER_SIZE, returned) != 0 &&
           identity.sid != 0 && knix_win::equal_sid(expected, identity.sid) != 0;
}

fn profile_name(out: u16[:]) -> i64 {
    var random: u8[16] = [0; 16];
    if knix_win::random(0, random[0], 16, 2) != 0 { return 0; }
    var offset: i64 = 0;
    append_ascii(out, offset, "knix.admit.");
    let hex = "0123456789abcdef";
    for byte in random {
        out[offset] = hex[(byte >> 4) as i64];
        out[offset + 1] = hex[(byte & 15) as i64];
        offset += 2;
    }
    out[offset] = 0;
    return offset;
}

fn staging_descriptor(sandbox: u64) -> u64 {
    var token: u64 = 0;
    if knix_win::open_process_token(knix_win::current_process(), TOKEN_QUERY, token) == 0 { return 0; }
    defer knix_win::close_handle(token);
    var owner = knix_win::TokenSid {};
    var returned: u32 = 0;
    if knix_win::token_sid(token, TOKEN_USER, owner, TOKEN_BUFFER_SIZE, returned) == 0 { return 0; }
    var owner_string: u64 = 0;
    if knix_win::sid_string(owner.sid, owner_string) == 0 { return 0; }
    defer knix_win::local_free(owner_string);
    var sandbox_string: u64 = 0;
    if knix_win::sid_string(sandbox, sandbox_string) == 0 { return 0; }
    defer knix_win::local_free(sandbox_string);

    var sddl: u16[512] = [0; 512];
    var offset: i64 = 0;
    append_ascii(sddl[..], offset, "D:P(A;OICI;FA;;;");
    if !append_native_wide(sddl[..], offset, owner_string) { return 0; }
    append_ascii(sddl[..], offset, ")(A;OICI;FA;;;SY)(A;OICI;GRGX;;;");
    if !append_native_wide(sddl[..], offset, sandbox_string) { return 0; }
    append_ascii(sddl[..], offset, ")");
    var descriptor: u64 = 0;
    if knix_win::security_descriptor(sddl[..], 1, descriptor, 0) == 0 { return 0; }
    return descriptor;
}

fn snapshot(image: const u8[:], arguments: const u8[:], files: const u8[:],
            terminal: knix_terminal_transport::Handles, workspace: knix_workspace_transport::Events,
            identity: u64, scheduling: u64, env: const u8[:] = "", cwd: const u8[:] = "",
            worker_timeout_ms: u64 = 4000, output_limit: u64 = OUTPUT_LIMIT) -> u64 {
    let size = SNAPSHOT_HEADER_SIZE + (image.len as u64) + (arguments.len as u64) + (files.len as u64) +
               (env.len as u64) + (cwd.len as u64);
    let section = knix_win::create_file_mapping(INVALID_HANDLE, 0, PAGE_READWRITE, 0, size as u32, 0);
    if section == 0 { return 0; }
    defer knix_win::close_handle(section);
    let view = knix_win::map_view(section, FILE_MAP_WRITE, 0, 0, size);
    if view == 0 { return 0; }
    let header: u64[14] = [PROTOCOL_VERSION, image.len as u64, arguments.len as u64, files.len as u64,
                           terminal.mutex, terminal.wake, workspace.request, workspace.reply, identity, scheduling,
                           env.len as u64, cwd.len as u64, worker_timeout_ms, output_limit];
    knix_win::copy_native_word_slice(view, header[..], SNAPSHOT_HEADER_SIZE);
    var cursor = SNAPSHOT_HEADER_SIZE;
    knix_win::copy_native_bytes(view + cursor, image[0], image.len as u64);
    cursor += image.len as u64;
    if arguments.len != 0 {
        knix_win::copy_native_bytes(view + cursor, arguments[0], arguments.len as u64);
        cursor += arguments.len as u64;
    }
    if files.len != 0 {
        knix_win::copy_native_bytes(view + cursor, files[0], files.len as u64);
        cursor += files.len as u64;
    }
    if env.len != 0 {
        knix_win::copy_native_bytes(view + cursor, env[0], env.len as u64);
        cursor += env.len as u64;
    }
    if cwd.len != 0 {
        knix_win::copy_native_bytes(view + cursor, cwd[0], cwd.len as u64);
    }
    if knix_win::unmap_view(view) == 0 { return 0; }
    var inherited: u64 = 0;
    let process = knix_win::current_process();
    if knix_win::duplicate_handle(process, section, process, inherited, FILE_MAP_READ, 1, 0) == 0 { return 0; }
    return inherited;
}

fn worker_read_input(limit: i64, max_arguments: i64, max_files: i64,
                     image: u8[>..]&, arguments: u8[>..]&, files: u8[>..]&,
                     env: u8[>..]&, cwd: u8[>..]&,
                     terminal: knix_terminal_transport::Handles&, workspace: knix_workspace_transport::Events&,
                     identity: u64&, scheduling: u64&, worker_timeout_ms: u64&, output_limit: u64&) -> bool {
    if !appcontainer_token(knix_win::current_process(), 0) { return false; }
    let section = knix_win::standard_handle(-10);
    let view = knix_win::map_view(section, FILE_MAP_READ, 0, 0, 0);
    if view == 0 { return false; }
    defer knix_win::unmap_view(view);
    var info = knix_win::MemoryInfo {};
    if knix_win::query_memory(view, info, 48) == 0 || info.size < SNAPSHOT_HEADER_SIZE ||
       info.kind != MEM_MAPPED || info.protection != PAGE_READONLY { return false; }
    var header: u64[14] = [0; 14];
    knix_win::read_native_word_slice(header[..], view, SNAPSHOT_HEADER_SIZE);
    let size = header[1];
    let args_size = header[2];
    let files_size = header[3];
    let env_size = header[10];
    let cwd_size = header[11];
    worker_timeout_ms = header[12];
    output_limit = header[13];
    if (header[4] == 0) != (header[5] == 0) || (header[6] == 0) != (header[7] == 0) ||
       (args_size == 0 && (header[4] != 0 || header[6] != 0 || header[9] != 0 || env_size != 0 || cwd_size != 0)) { return false; }
    workspace = knix_workspace_transport::Events { header[6], header[7] };
    terminal = knix_terminal_transport::Handles { header[4], header[5] };
    identity = header[8];
    scheduling = header[9];
    if knix_workspace_transport::owner(identity) == knix_workspace_transport::UNCHANGED_ID ||
       knix_workspace_transport::group(identity) == knix_workspace_transport::UNCHANGED_ID { return false; }
    let available = info.size - SNAPSHOT_HEADER_SIZE;
    if header[0] != PROTOCOL_VERSION || size == 0 || size > available || args_size > available - size ||
       files_size > available - size - args_size || env_size > available - size - args_size - files_size ||
       cwd_size > available - size - args_size - files_size - env_size ||
       (args_size == 0 && files_size != 0) ||
       limit < 0 || size > (limit as u64) || max_arguments < 0 || args_size > (max_arguments as u64) ||
       env_size > (max_arguments as u64) || cwd_size > 4096 ||
       max_files < 0 || files_size > (max_files as u64) ||
       (args_size != 0 && (worker_timeout_ms < 100 || worker_timeout_ms > 259_290_000 ||
                           output_limit < 1024 * 1024 || output_limit > MAX_OUTPUT_LIMIT)) { return false; }
    var cursor = SNAPSHOT_HEADER_SIZE;
    image.resize(size as i64, 0);
    knix_win::read_native_bytes(image[0], view + cursor, size);
    cursor += size;
    arguments.resize(args_size as i64, 0);
    if args_size != 0 { knix_win::read_native_bytes(arguments[0], view + cursor, args_size); cursor += args_size; }
    files.resize(files_size as i64, 0);
    if files_size != 0 { knix_win::read_native_bytes(files[0], view + cursor, files_size); cursor += files_size; }
    env.resize(env_size as i64, 0);
    if env_size != 0 { knix_win::read_native_bytes(env[0], view + cursor, env_size); cursor += env_size; }
    cwd.resize(cwd_size as i64, 0);
    if cwd_size != 0 { knix_win::read_native_bytes(cwd[0], view + cursor, cwd_size); }
    return true;
}

fn worker_reply(reply: const u64[:]) -> bool {
    if reply.len != REPLY_WORDS { return false; }
    var message: u64[1 + REPLY_WORDS] = [PROTOCOL_VERSION, 0, 0, 0, 0];
    for i in REPLY_WORDS { message[i + 1] = reply[i]; }
    var written: u32 = 0;
    let size = (message.len * 8) as u32;
    return knix_win::write_words(knix_win::standard_handle(-11), message[..], size, written, 0) != 0 && written == size;
}

fn worker_environment(out: u16[:]) -> bool {
    var local_name: u16[13] = [0; 13];
    var key: i64 = 0;
    append_ascii(local_name[..], key, "LOCALAPPDATA");
    var offset: i64 = 0;
    append_ascii(out, offset, "LOCALAPPDATA=");
    let local = knix_win::environment_value(local_name[..], out[offset..], (out.len - offset) as u32) as i64;
    if local <= 0 || local >= out.len - offset - 13 { return false; }
    offset += local + 1;
    append_ascii(out, offset, "SystemRoot=");
    let available = out.len - offset - 1;
    let windows = knix_win::windows_directory(out[offset..], available as u32) as i64;
    return windows > 0 && windows < available;
}

fn update_terminal_input(link: knix_terminal_transport::Link, host: knix_windows_console::HostTerminal&) -> bool {
    let window, valid = knix_windows_console::size(host);
    if !valid { return false; }
    var state = knix_terminal_transport::State {};
    if !knix_terminal_transport::lock(link, state) { return false; }
    let capacity = min(knix_terminal_transport::CHUNK, knix_terminal_transport::room(state, true));
    let changed = state.words[knix_terminal_transport::WINDOW] != window;
    let previous_eof = state.words[knix_terminal_transport::INPUT_EOF] != 0;
    knix_win::release_mutex(link.handles.mutex);
    var bytes: u8[knix_terminal_transport::CHUNK] = [0; knix_terminal_transport::CHUNK];
    let read = knix_windows_console::read(host, bytes[..capacity]);
    if read < 0 { return false; }
    if read == 0 && !changed && previous_eof == host.eof { return true; }
    if !knix_terminal_transport::lock(link, state) { return false; }
    knix_terminal_transport::append(link, state, true, bytes[..read]);
    state.words[knix_terminal_transport::WINDOW] = window;
    state.words[knix_terminal_transport::INPUT_EOF] = if host.eof { 1 } else { 0 };
    knix_terminal_transport::save(link, state);
    knix_win::release_mutex(link.handles.mutex);
    return knix_win::signal_event(link.handles.wake) != 0;
}

fn relay_terminal_output(link: knix_terminal_transport::Link) -> bool {
    var bytes: u8[knix_terminal_transport::CHUNK] = [0; knix_terminal_transport::CHUNK];
    for chunk in knix_terminal_transport::CAPACITY / knix_terminal_transport::CHUNK {
        var state = knix_terminal_transport::State {};
        if !knix_terminal_transport::lock(link, state) { return false; }
        let length = knix_terminal_transport::peek(link, state, false, bytes[..]);
        if length > 0 {
            knix_terminal_transport::consume(state, false, length);
            knix_terminal_transport::save(link, state);
        }
        knix_win::release_mutex(link.handles.mutex);
        if length == 0 { break; }
        if knix_win::signal_event(link.handles.wake) == 0 || !relay_stream(1, bytes[..length]) { return false; }
    }
    return true;
}

fn disconnect_terminal(link: knix_terminal_transport::Link) {
    var state = knix_terminal_transport::State {};
    if !knix_terminal_transport::lock(link, state) { return; }
    state.words[knix_terminal_transport::DISCONNECTED] = 1;
    knix_terminal_transport::save(link, state);
    knix_win::release_mutex(link.handles.mutex);
    knix_win::signal_event(link.handles.wake);
}

fn wait_worker<ServeNet>(process: u64, terminal: knix_terminal_transport::Link, host: knix_windows_console::HostTerminal&,
                         link: knix_workspace_transport::Link, workspace: knix_windows_workspace::Workspace&,
                         timeout_ms: u32, serve_net: ServeNet) -> u32 {
    let live = knix_terminal_transport::enabled(terminal);
    if !live && link.base == 0 { return knix_win::wait(process, timeout_ms); }
    let handles: u64[2] = [process, link.events.request];
    let deadline = knix_win::tick_count() + timeout_ms;
    while true {
        let now = knix_win::tick_count();
        if !live && now >= deadline { return 258; }
        let interval = if live { 8 as u32 } else { (deadline - now) as u32 };
        let waited = if link.base == 0 { knix_win::wait(process, interval) }
                     else { knix_win::wait_for_handles(2, handles[..], 0, interval) };
        if waited == 0 { return if !live || relay_terminal_output(terminal) { 0 } else { 0xffffffff }; }
        if waited != 1 && waited != 258 { return waited; }
        if waited == 1 {
            let req = knix_workspace_transport::read_request(link);
            let served = if req.operation >= knix_workspace_transport::NET_OP_BASE {
                serve_net(link)
            } else {
                knix_windows_workspace::serve(workspace, process, link)
            };
            if !served { return 0xffffffff; }
        }
        if live && (!relay_terminal_output(terminal) || !update_terminal_input(terminal, host)) {
            disconnect_terminal(terminal);
            knix_win::wait(process, 1000);
            return 0xffffffff;
        }
    }
    return 0xffffffff;
}

fn launch_worker<ServeNet>(sandbox: u64, directory: const u16[:], executable: const u16[:], input: u64, diagnostics: u64,
                           reply: u64[:], timeout_ms: u32, terminal: knix_terminal_transport::Link,
                           host: knix_windows_console::HostTerminal&, workspace_link: knix_workspace_transport::Link,
                           workspace: knix_windows_workspace::Workspace&, serve_net: ServeNet) -> i64, const u8[:] {
    let inherit = knix_win::SecurityAttributes { inherit: 1 };
    var source: u64 = 0;
    var output: u64 = 0;
    if knix_win::create_pipe(source, output, inherit, 4096) == 0 { return win_error(), "creating reply pipe"; }
    defer knix_win::close_handle(source);
    defer { if output != 0 { knix_win::close_handle(output); } }
    if knix_win::set_handle_information(source, 1, 0) == 0 { return win_error(), "setting reply pipe access"; }
    let job = knix_win::create_job(0, 0);
    if job == 0 { return win_error(), "creating worker job"; }
    var job_to_close = job;
    defer { if job_to_close != 0 { knix_win::close_handle(job_to_close); } }
    let limits = knix_win::JobLimits {};
    if knix_win::set_job_limits(job, EXTENDED_JOB_LIMITS, limits, 144) == 0 { return win_error(), "setting worker job limits"; }

    var bytes: u64 = 0;
    knix_win::initialize_attributes(0, 4, 0, bytes);
    if bytes == 0 { return win_error(), "sizing process attributes"; }
    let heap = knix_win::heap();
    let attributes = knix_win::heap_alloc(heap, 0, bytes);
    if attributes == 0 { return 14, "allocating process attributes"; }
    defer knix_win::heap_free(heap, 0, attributes);
    if knix_win::initialize_attributes(attributes, 4, 0, bytes) == 0 { return win_error(), "initializing process attributes"; }
    defer knix_win::delete_attributes(attributes);

    let capabilities = knix_win::SecurityCapabilities { sid: sandbox };
    var inherited: u64[7] = [input, output, diagnostics, 0, 0, 0, 0];
    var handle_count: i64 = 3;
    if knix_terminal_transport::enabled(terminal) {
        inherited[handle_count] = terminal.handles.mutex;
        inherited[handle_count + 1] = terminal.handles.wake;
        handle_count += 2;
    }
    if workspace_link.base != 0 {
        inherited[handle_count] = workspace_link.events.request;
        inherited[handle_count + 1] = workspace_link.events.reply;
        handle_count += 2;
    }
    let handle_bytes = (handle_count * 8) as u64;
    let job_list: u64[1] = [job];
    let mitigation_policy: u64[1] = [MITIGATION_BLOCK_NON_MS_DLLS];
    if knix_win::set_capabilities(attributes, 0, ATTRIBUTE_SECURITY_CAPABILITIES, capabilities, 24, 0, 0) == 0 ||
       knix_win::set_handle_list(attributes, 0, ATTRIBUTE_HANDLE_LIST, inherited[..], handle_bytes, 0, 0) == 0 ||
       knix_win::set_handle_list(attributes, 0, ATTRIBUTE_JOB_LIST, job_list[..], 8, 0, 0) == 0 {
        return win_error(), "setting worker launch constraints";
    }
    let _ = knix_win::set_handle_list(attributes, 0, ATTRIBUTE_MITIGATION_POLICY, mitigation_policy[..], 8, 0, 0);
    let startup = knix_win::StartupInfo { input: input, output: output, diagnostics: diagnostics, attributes: attributes };
    var process = knix_win::ProcessInformation {};
    var command: u16[64] = [0; 64];
    var cursor: i64 = 0;
    append_ascii(command[..], cursor, "knix.exe --admission-worker");
    var environment: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    if !worker_environment(environment[..]) { return 10, "preparing worker environment"; }
    let process_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW;
    if knix_win::create_process(executable[..], command[..], 0, 0, 1, process_flags, environment[..], directory[..],
                               startup, process) == 0 { return win_error(), "creating AppContainer worker"; }
    defer {
        knix_win::close_handle(job_to_close);
        job_to_close = 0;
        knix_win::wait(process.process, 5000);
        knix_win::close_handle(process.thread);
        knix_win::close_handle(process.process);
    }
    knix_win::close_handle(output);
    output = 0;
    var in_job: i32 = 0;
    if !appcontainer_token(process.process, sandbox) || knix_win::process_in_job(process.process, job, in_job) == 0 ||
       in_job == 0 { return 5, "verifying worker identity and job"; }
    if knix_win::resume_thread(process.thread) == 0xffffffff { return win_error(), "resuming worker"; }
    let waited = wait_worker(process.process, terminal, host, workspace_link, workspace, timeout_ms, serve_net);
    if waited == 0xffffffff && workspace_link.base != 0 { return 31, "servicing writable workspace"; }
    if waited == 0xffffffff && knix_terminal_transport::enabled(terminal) { return 31, "servicing host terminal"; }
    if waited == 258 { return 1460, "waiting for worker"; }
    if waited != 0 { return win_error(), "waiting for worker"; }
    var exit_status: u32 = 0;
    if knix_win::exit_code(process.process, exit_status) == 0 { return win_error(), "reading worker exit status"; }
    if exit_status != 0 { return exit_status, "running worker"; }

    var message: u64[1 + REPLY_WORDS] = [0; 1 + REPLY_WORDS];
    let expected = (message.len * 8) as u32;
    var available: u32 = 0;
    var received: u32 = 0;
    if knix_win::peek_pipe(source, 0, 0, 0, available, 0) == 0 || available != expected ||
       knix_win::read_words(source, message[..], expected, received, 0) == 0 || received != expected ||
       message[0] != PROTOCOL_VERSION { return 13, "validating worker reply"; }
    for i in REPLY_WORDS { reply[i] = message[i + 1]; }
    return 0, "";
}

root struct AppContainerEnv {
    active: bool = false,
    name: u16[44] = [0; 44],
    sandbox: u64 = 0,
    directory: u16[>..] = [],
    staged: u16[>..] = [],
}

fn create_appcontainer_env(ac: AppContainerEnv&) -> i64, const u8[:] {
    ac.active = false;
    ac.sandbox = 0;
    ac.directory.clear();
    ac.staged.clear();
    let name_length = profile_name(ac.name[..]);
    if name_length == 0 { return 31, "generating AppContainer identity"; }
    var sandbox: u64 = 0;
    let profile = knix_win::create_profile(ac.name[..], ac.name[..], ac.name[..], 0, 0, sandbox);
    if profile < 0 { return profile, "creating AppContainer profile"; }
    if sandbox == 0 {
        knix_win::delete_profile(ac.name[..]);
        return 31, "retrieving AppContainer identity";
    }
    var directory: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    var executable: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    var staged: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    var offset = knix_win::temp_path(PATH_CAPACITY as u32, directory[..]) as i64;
    let filename = knix_win::module_path(0, executable[..], PATH_CAPACITY as u32) as i64;
    if offset <= 0 || offset + name_length + 12 >= PATH_CAPACITY || filename <= 0 || filename >= PATH_CAPACITY {
        knix_win::free_sid(sandbox);
        knix_win::delete_profile(ac.name[..]);
        return 206, "locating worker staging directory";
    }
    append_wide(directory[..], offset, ac.name[..name_length]);
    let descriptor = staging_descriptor(sandbox);
    if descriptor == 0 {
        knix_win::free_sid(sandbox);
        knix_win::delete_profile(ac.name[..]);
        return 5, "building staging ACL";
    }
    defer knix_win::local_free(descriptor);
    let security = knix_win::SecurityAttributes { descriptor: descriptor };
    if knix_win::create_directory(directory[..], security) == 0 {
        let e = win_error();
        knix_win::free_sid(sandbox);
        knix_win::delete_profile(ac.name[..]);
        return e, "creating worker staging directory";
    }
    var length: i64 = 0;
    append_wide(staged[..], length, directory[..offset]);
    append_ascii(staged[..], length, "\\knix.exe");
    if knix_win::copy_file(executable[..], staged[..], 1) == 0 {
        let e = win_error();
        knix_win::remove_directory(directory[..]);
        knix_win::free_sid(sandbox);
        knix_win::delete_profile(ac.name[..]);
        return e, "staging worker executable";
    }
    if knix_win::set_file_security(staged[..], 0x80000004, descriptor) == 0 {
        let e = win_error();
        knix_win::delete_file(staged[..]);
        knix_win::remove_directory(directory[..]);
        knix_win::free_sid(sandbox);
        knix_win::delete_profile(ac.name[..]);
        return e, "setting worker executable ACL";
    }
    ac.sandbox = sandbox;
    ac.directory.append(directory[..(offset + 1)]);
    ac.staged.append(staged[..(length + 1)]);
    ac.active = true;
    return 0, "";
}

fn destroy_appcontainer_env(ac: AppContainerEnv&) {
    if !ac.active { return; }
    if ac.staged.len > 0 { knix_win::delete_file(ac.staged[..]); }
    if ac.directory.len > 0 { knix_win::remove_directory(ac.directory[..]); }
    if ac.sandbox != 0 { knix_win::free_sid(ac.sandbox); ac.sandbox = 0; }
    knix_win::delete_profile(ac.name[..]);
    ac.directory.clear();
    ac.staged.clear();
    ac.active = false;
}

fn launch_with_env<ServeNet>(ac: const AppContainerEnv&, image: const u8[:], arguments: const u8[:], files: const u8[:], diagnostics: u64,
                             reply: u64[:], timeout_ms: u32, terminal: knix_terminal_transport::Link,
                             host: knix_windows_console::HostTerminal&, workspace_link: knix_workspace_transport::Link,
                             workspace: knix_windows_workspace::Workspace&, scheduling: u64, serve_net: ServeNet,
                             env: const u8[:] = "", cwd: const u8[:] = "", worker_timeout_ms: u64 = 4000,
                             output_limit: u64 = OUTPUT_LIMIT) -> i64, const u8[:] {
    if !ac.active || image.len <= 0 ||
       (image.len as u64) + (arguments.len as u64) + (files.len as u64) + (env.len as u64) + (cwd.len as u64) >
           0xffffffff - SNAPSHOT_HEADER_SIZE ||
       reply.len != REPLY_WORDS || timeout_ms == 0 || timeout_ms == 0xffffffff { return 87, "checking launch arguments"; }
    let input = snapshot(image, arguments, files, terminal.handles, workspace_link.events, workspace.identity, scheduling,
                         env, cwd, worker_timeout_ms, output_limit);
    if input == 0 { return win_error(), "creating read-only image snapshot"; }
    defer knix_win::close_handle(input);
    return launch_worker(ac.sandbox, ac.directory[..], ac.staged[..], input, diagnostics, reply, timeout_ms, terminal, host, workspace_link, workspace, serve_net);
}

fn launch<ServeNet>(image: const u8[:], arguments: const u8[:], files: const u8[:], diagnostics: u64,
                    reply: u64[:], timeout_ms: u32, terminal: knix_terminal_transport::Link,
                    host: knix_windows_console::HostTerminal&, workspace_link: knix_workspace_transport::Link,
                    workspace: knix_windows_workspace::Workspace&, scheduling: u64, serve_net: ServeNet,
                    env: const u8[:] = "", cwd: const u8[:] = "", worker_timeout_ms: u64 = 4000,
                    output_limit: u64 = OUTPUT_LIMIT) -> i64, const u8[:] {
    if image.len <= 0 ||
       (image.len as u64) + (arguments.len as u64) + (files.len as u64) + (env.len as u64) + (cwd.len as u64) >
           0xffffffff - SNAPSHOT_HEADER_SIZE ||
       reply.len != REPLY_WORDS || timeout_ms == 0 || timeout_ms == 0xffffffff { return 87, "checking launch arguments"; }
    var ac = AppContainerEnv {};
    let err, step = create_appcontainer_env(ac);
    if err != 0 { return err, step; }
    defer destroy_appcontainer_env(ac);
    return launch_with_env(ac, image, arguments, files, diagnostics, reply, timeout_ms, terminal, host, workspace_link, workspace, scheduling,
                           serve_net, env, cwd, worker_timeout_ms, output_limit);
}

fn no_net_broker(link: knix_workspace_transport::Link) -> bool {
    return knix_workspace_transport::send_reply(link, knix_workspace_transport::Reply { result: knix_workspace_transport::UNSUPPORTED });
}

fn admit(image: const u8[:], reply: u64[:], timeout_ms: u32) -> i64, const u8[:] {
    let inherit = knix_win::SecurityAttributes { inherit: 1 };
    let nul: u16[4] = [78, 85, 76, 0];
    let diagnostics = knix_win::open_inherited_file(nul[..], WRITE_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                  inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if diagnostics == INVALID_HANDLE { return win_error(), "opening worker diagnostics sink"; }
    defer knix_win::close_handle(diagnostics);
    var host = knix_windows_console::HostTerminal {};
    var workspace = knix_windows_workspace::Workspace {};
    let noop = fn(link: knix_workspace_transport::Link) -> bool { return no_net_broker(link); };
    return launch(image, "", "", diagnostics, reply, timeout_ms, knix_terminal_transport::Link {}, host,
                  knix_workspace_transport::Link {}, workspace, 0, noop);
}

fn run(image: const u8[:], arguments: const u8[:], files: const u8[:], reply: u64[:], output: u8[>..]&,
       timeout_ms: u32, live: bool, workspace_path: const u8[:], identity: u64, scheduling: u64,
       named_dirs: u8[:][:] = [], env: const u8[:] = "", cwd: const u8[:] = "",
       worker_timeout_ms: u64 = 4000, output_limit: u64 = OUTPUT_LIMIT, exclusive_workspace: bool = false, writable_roots: u64 = 0) -> i64, const u8[:] {
    let noop = fn(link: knix_workspace_transport::Link) -> bool { return no_net_broker(link); };
    return run_with_net(image, arguments, files, reply, output, timeout_ms, live, workspace_path, identity, scheduling,
                        false, noop, named_dirs, env, cwd, worker_timeout_ms, output_limit, exclusive_workspace, writable_roots);
}

fn run_with_net<ServeNet>(image: const u8[:], arguments: const u8[:], files: const u8[:], reply: u64[:], output: u8[>..]&,
                          timeout_ms: u32, live: bool, workspace_path: const u8[:], identity: u64, scheduling: u64,
                          net_broker_active: bool, serve_net: ServeNet,
                          named_dirs: u8[:][:] = [], env: const u8[:] = "", cwd: const u8[:] = "",
                          worker_timeout_ms: u64 = 4000, output_limit: u64 = OUTPUT_LIMIT, exclusive_workspace: bool = false, writable_roots: u64 = 0) -> i64, const u8[:] {
    var ac = AppContainerEnv {};
    let err, step = create_appcontainer_env(ac);
    if err != 0 { return err, step; }
    defer destroy_appcontainer_env(ac);
    return run_with_net_env(ac, image, arguments, files, reply, output, timeout_ms, live, workspace_path, identity, scheduling,
                            net_broker_active, serve_net, named_dirs, env, cwd, worker_timeout_ms, output_limit, exclusive_workspace, writable_roots);
}

fn prepare_named_roots(workspace: knix_windows_workspace::Workspace&, dirs: u8[:][:],
                       writable: u64, exclusive: bool) -> i64, const u8[:] {
    let count = dirs.len / 2;
    if dirs.len % 2 != 0 || count > knix_workspace_transport::MAX_RO_ROOTS ||
       writable >> count != 0 { return 87, "invalid directory grants"; }
    for i in count {
        if !knix_windows_workspace::open_named_root(workspace, dirs[i * 2], dirs[i * 2 + 1]) {
            return 5, "opening directory mount";
        }
        if (writable & ((1 as u64) << i)) != 0 {
            if !knix_windows_workspace::lock_root(workspace, exclusive, i) {
                return WORKSPACE_BUSY, "locking directory mount";
            }
        }
    }
    workspace.writable_roots = writable;
    return 0, "";
}

fn run_with_net_env<ServeNet>(ac: const AppContainerEnv&, image: const u8[:], arguments: const u8[:], files: const u8[:], reply: u64[:], output: u8[>..]&,
                              timeout_ms: u32, live: bool, workspace_path: const u8[:], identity: u64, scheduling: u64,
                              net_broker_active: bool, serve_net: ServeNet,
                              named_dirs: u8[:][:] = [], env: const u8[:] = "", cwd: const u8[:] = "",
                              worker_timeout_ms: u64 = 4000, output_limit: u64 = OUTPUT_LIMIT, exclusive_workspace: bool = false, writable_roots: u64 = 0) -> i64, const u8[:] {
    let writable = workspace_path.len != 0;
    var workspace = knix_windows_workspace::Workspace { identity: identity };
    defer knix_windows_workspace::release(workspace);
    if writable { let ws_err, ws_step = prepare_workspace(workspace, workspace_path, exclusive_workspace); if ws_err != 0 { return ws_err, ws_step; } }
    let mount_error, mount_step = prepare_named_roots(workspace, named_dirs, writable_roots, exclusive_workspace);
    if mount_error != 0 { return mount_error, mount_step; }
    let broker = writable || workspace.ro_count > 0 || net_broker_active;
    let size = output_mapping_size(live, broker, output_limit);
    let section = knix_win::create_file_mapping(INVALID_HANDLE, 0, PAGE_READWRITE, 0, size as u32, 0);
    if section == 0 { return win_error(), "creating guest output section"; }
    defer knix_win::close_handle(section);
    let process = knix_win::current_process();
    var inherited: u64 = 0;
    if knix_win::duplicate_handle(process, section, process, inherited, FILE_MAP_WRITE, 1, 0) == 0 {
        return win_error(), "granting worker output section";
    }
    defer knix_win::close_handle(inherited);
    var host = knix_windows_console::HostTerminal {};
    var terminal = knix_terminal_transport::Link {};
    var live_view: u64 = 0;
    var workspace_link = knix_workspace_transport::Link {};
    defer {
        knix_windows_console::restore(host);
        if terminal.handles.wake != 0 { knix_win::close_handle(terminal.handles.wake); }
        if terminal.handles.mutex != 0 { knix_win::close_handle(terminal.handles.mutex); }
        if workspace_link.events.request != 0 { knix_win::close_handle(workspace_link.events.request); }
        if workspace_link.events.reply != 0 { knix_win::close_handle(workspace_link.events.reply); }
        if live_view != 0 { knix_win::unmap_view(live_view); }
    }
    let security = knix_win::SecurityAttributes { inherit: 1 };
    if live || broker {
        live_view = knix_win::map_view(section, FILE_MAP_WRITE, 0, 0, size);
        if live_view == 0 { return win_error(), "mapping worker transport"; }
    }
    if broker {
        workspace_link.base = live_view + output_mapping_size(live, false, output_limit);
        workspace_link.events.request = knix_win::create_inherited_event(security, 0, 0, 0);
        workspace_link.events.reply = knix_win::create_inherited_event(security, 0, 0, 0);
        if workspace_link.events.request == 0 || workspace_link.events.reply == 0 {
            return win_error(), "creating workspace notifications";
        }
    }
    if live {
        terminal.base = live_view + output_limit;
        terminal.handles.mutex = knix_win::create_mutex(security, 0, 0);
        if terminal.handles.mutex == 0 { return win_error(), "creating terminal lock"; }
        terminal.handles.wake = knix_win::create_inherited_event(security, 0, 0, 0);
        if terminal.handles.wake == 0 { return win_error(), "creating terminal notification"; }
        if !knix_windows_console::configure(host) || !update_terminal_input(terminal, host) {
            return win_error(), "preparing host terminal";
        }
    }
    let status, step = launch_with_env(ac, image, arguments, files, inherited, reply, timeout_ms, terminal, host, workspace_link, workspace, scheduling,
                                       serve_net, env, cwd, worker_timeout_ms, output_limit);
    let persisted = knix_windows_workspace::flush_mappings(workspace);
    if status == 0 && persisted < 0 { return 31, "persisting workspace mappings"; }
    if status != 0 || reply[0] != 0 { return status, step; }
    if reply[2] > output_limit || reply[1] > 255 || (reply[3] != 0 && (reply[1] != 125 || reply[2] != 0)) {
        return 13, "checking guest output range";
    }
    if reply[2] == 0 { return 0, ""; }
    let view = knix_win::map_view(section, FILE_MAP_READ, 0, 0, reply[2]);
    if view == 0 { return win_error(), "reading guest output section"; }
    defer knix_win::unmap_view(view);
    output.resize(reply[2] as i64, 0);
    knix_win::read_native_bytes(output[0], view, reply[2]);
    return 0, "";
}

fn output_mapping_size(live: bool, writable: bool, output_limit: u64 = OUTPUT_LIMIT) -> u64 {
    return output_limit + (if live { knix_terminal_transport::MAPPING_BYTES } else { 0 }) +
           (if writable { knix_workspace_transport::MAPPING_BYTES } else { 0 });
}

fn worker_output(live: bool, writable: bool, output_limit: u64 = OUTPUT_LIMIT) -> u64 {
    return knix_win::map_view(knix_win::standard_handle(-12), FILE_MAP_WRITE, 0, 0, output_mapping_size(live, writable, output_limit));
}

fn worker_output_record(view: u64, used: u64&, fd: u64, size: u64) -> u64 {
    let header: u64[2] = [fd, size];
    knix_win::copy_native_word_slice(view + used, header[..], OUTPUT_HEADER_SIZE);
    let address = view + used + OUTPUT_HEADER_SIZE;
    used += size + OUTPUT_HEADER_SIZE;
    return address;
}

fn relay_stream(fd: u64, bytes: const u8[:]) -> bool {
    let handle = knix_win::standard_handle(if fd == 1 { -11 } else { -12 });
    var offset: i64 = 0;
    while offset < bytes.len {
        var written: u32 = 0;
        if knix_win::write_bytes(handle, bytes[offset], (bytes.len - offset) as u32, written, 0) == 0 || written == 0 {
            return false;
        }
        offset += written;
    }
    return true;
}

let WORKSPACE_BUSY: i64 = -1;

fn prepare_workspace(workspace: knix_windows_workspace::Workspace&, workspace_path: const u8[:],
                     exclusive_workspace: bool) -> i64, const u8[:] {
    if !knix_windows_workspace::open_root(workspace, workspace_path) { return 5, "opening writable workspace"; }
    if !knix_windows_workspace::lock_root(workspace, exclusive_workspace) {
        return WORKSPACE_BUSY, "workspace busy or locking unavailable";
    }
    return 0, "";
}

struct PersistentAppContainer {
    alive: bool = false,
    process: u64 = 0,
    job: u64 = 0,
    req_w: u64 = 0,
    rep_r: u64 = 0,
    out_section: u64 = 0,
    out_view: u64 = 0,
    ws_req_ev: u64 = 0,
    ws_rep_ev: u64 = 0,
    rep_done_ev: u64 = 0,
    sent_gen: u64 = 0,
}

fn pac_write_all(handle: u64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let chunk = min(65536, data.len - off) as u32;
        var put: u32 = 0;
        if knix_win::write_bytes(handle, data[off], chunk, put, 0) == 0 || put == 0 { return false; }
        off += put;
    }
    return true;
}

fn destroy_persistent_ac(pac: PersistentAppContainer&) {
    if pac.req_w != 0 { knix_win::close_handle(pac.req_w); pac.req_w = 0; }
    if pac.process != 0 {
        if knix_win::wait(pac.process, 500) != 0 {
            if pac.job != 0 { knix_win::close_handle(pac.job); pac.job = 0; }
            knix_win::terminate_process(pac.process, 137);
            knix_win::wait(pac.process, 500);
        }
        knix_win::close_handle(pac.process);
        pac.process = 0;
    }
    if pac.job != 0 { knix_win::close_handle(pac.job); pac.job = 0; }
    if pac.rep_r != 0 { knix_win::close_handle(pac.rep_r); pac.rep_r = 0; }
    if pac.out_view != 0 { knix_win::unmap_view(pac.out_view); pac.out_view = 0; }
    if pac.out_section != 0 { knix_win::close_handle(pac.out_section); pac.out_section = 0; }
    if pac.ws_req_ev != 0 { knix_win::close_handle(pac.ws_req_ev); pac.ws_req_ev = 0; }
    if pac.ws_rep_ev != 0 { knix_win::close_handle(pac.ws_rep_ev); pac.ws_rep_ev = 0; }
    if pac.rep_done_ev != 0 { knix_win::close_handle(pac.rep_done_ev); pac.rep_done_ev = 0; }
    pac.alive = false;
    pac.sent_gen = 0;
}

fn start_persistent_ac(ac: const AppContainerEnv&, pac: PersistentAppContainer&) -> i64, const u8[:] {
    if pac.alive { return 0, ""; }
    destroy_persistent_ac(pac);
    if !ac.active { return 87, "checking AppContainer env"; }
    let inherit = knix_win::SecurityAttributes { inherit: 1 };
    var req_r: u64 = 0; var req_w: u64 = 0;
    var rep_r: u64 = 0; var rep_w: u64 = 0;
    if knix_win::create_pipe(req_r, req_w, inherit, 65536) == 0 ||
       knix_win::create_pipe(rep_r, rep_w, inherit, 4096) == 0 {
        if req_r != 0 { knix_win::close_handle(req_r); }
        if req_w != 0 { knix_win::close_handle(req_w); }
        if rep_r != 0 { knix_win::close_handle(rep_r); }
        if rep_w != 0 { knix_win::close_handle(rep_w); }
        return win_error(), "creating persistent AC pipes";
    }
    defer {
        if req_r != 0 { knix_win::close_handle(req_r); }
        if rep_w != 0 { knix_win::close_handle(rep_w); }
    }
    if knix_win::set_handle_information(req_w, 1, 0) == 0 ||
       knix_win::set_handle_information(rep_r, 1, 0) == 0 {
        knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return win_error(), "setting persistent AC pipe access";
    }
    let size = output_mapping_size(false, true, OUTPUT_LIMIT);
    let section = knix_win::create_file_mapping(INVALID_HANDLE, 0, PAGE_READWRITE, 0, size as u32, 0);
    if section == 0 {
        knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return win_error(), "creating persistent AC output section";
    }
    let proc = knix_win::current_process();
    var inh_sec: u64 = 0;
    if knix_win::duplicate_handle(proc, section, proc, inh_sec, FILE_MAP_WRITE, 1, 0) == 0 {
        knix_win::close_handle(section); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return win_error(), "duplicating persistent AC output section";
    }
    defer knix_win::close_handle(inh_sec);
    let view = knix_win::map_view(section, FILE_MAP_WRITE, 0, 0, size);
    let ws_req = knix_win::create_inherited_event(inherit, 0, 0, 0);
    let ws_rep = knix_win::create_inherited_event(inherit, 0, 0, 0);
    let rep_done = knix_win::create_inherited_event(inherit, 0, 0, 0);
    let job = knix_win::create_job(0, 0);
    let limits = knix_win::JobLimits {};
    if view == 0 || ws_req == 0 || ws_rep == 0 || rep_done == 0 || job == 0 ||
       knix_win::set_job_limits(job, EXTENDED_JOB_LIMITS, limits, 144) == 0 {
        if view != 0 { knix_win::unmap_view(view); }
        knix_win::close_handle(section);
        if ws_req != 0 { knix_win::close_handle(ws_req); }
        if ws_rep != 0 { knix_win::close_handle(ws_rep); }
        if rep_done != 0 { knix_win::close_handle(rep_done); }
        if job != 0 { knix_win::close_handle(job); }
        knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return win_error(), "preparing persistent AC resources";
    }
    var bytes: u64 = 0;
    knix_win::initialize_attributes(0, 4, 0, bytes);
    let heap = knix_win::heap();
    let attributes = if bytes > 0 { knix_win::heap_alloc(heap, 0, bytes) } else { 0 };
    if attributes == 0 || knix_win::initialize_attributes(attributes, 4, 0, bytes) == 0 {
        if attributes != 0 { knix_win::heap_free(heap, 0, attributes); }
        knix_win::unmap_view(view); knix_win::close_handle(section);
        knix_win::close_handle(ws_req); knix_win::close_handle(ws_rep); knix_win::close_handle(rep_done);
        knix_win::close_handle(job); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return win_error(), "initializing persistent AC attributes";
    }
    defer {
        knix_win::delete_attributes(attributes);
        knix_win::heap_free(heap, 0, attributes);
    }
    let capabilities = knix_win::SecurityCapabilities { sid: ac.sandbox };
    var inherited: u64[6] = [req_r, rep_w, inh_sec, ws_req, ws_rep, rep_done];
    let job_list: u64[1] = [job];
    let mitigation_policy: u64[1] = [MITIGATION_BLOCK_NON_MS_DLLS];
    if knix_win::set_capabilities(attributes, 0, ATTRIBUTE_SECURITY_CAPABILITIES, capabilities, 24, 0, 0) == 0 ||
       knix_win::set_handle_list(attributes, 0, ATTRIBUTE_HANDLE_LIST, inherited[..], 48, 0, 0) == 0 ||
       knix_win::set_handle_list(attributes, 0, ATTRIBUTE_JOB_LIST, job_list[..], 8, 0, 0) == 0 {
        knix_win::unmap_view(view); knix_win::close_handle(section);
        knix_win::close_handle(ws_req); knix_win::close_handle(ws_rep); knix_win::close_handle(rep_done);
        knix_win::close_handle(job); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return win_error(), "setting persistent AC launch constraints";
    }
    let _ = knix_win::set_handle_list(attributes, 0, ATTRIBUTE_MITIGATION_POLICY, mitigation_policy[..], 8, 0, 0);
    let startup = knix_win::StartupInfo { input: req_r, output: rep_w, diagnostics: inh_sec, attributes: attributes };
    var pi = knix_win::ProcessInformation {};
    var command: u16[64] = [0; 64];
    var cursor: i64 = 0;
    append_ascii(command[..], cursor, "knix.exe --admission-worker-loop");
    var environment: u16[PATH_CAPACITY] = [0; PATH_CAPACITY];
    if !worker_environment(environment[..]) {
        knix_win::unmap_view(view); knix_win::close_handle(section);
        knix_win::close_handle(ws_req); knix_win::close_handle(ws_rep); knix_win::close_handle(rep_done);
        knix_win::close_handle(job); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return 10, "preparing persistent AC environment";
    }
    let pflags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW;
    if knix_win::create_process(ac.staged[..], command[..], 0, 0, 1, pflags, environment[..], ac.directory[..],
                                startup, pi) == 0 {
        let e = win_error();
        knix_win::unmap_view(view); knix_win::close_handle(section);
        knix_win::close_handle(ws_req); knix_win::close_handle(ws_rep); knix_win::close_handle(rep_done);
        knix_win::close_handle(job); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return e, "creating persistent AppContainer worker";
    }
    var in_job: i32 = 0;
    if !appcontainer_token(pi.process, ac.sandbox) || knix_win::process_in_job(pi.process, job, in_job) == 0 || in_job == 0 {
        knix_win::terminate_process(pi.process, 125);
        knix_win::close_handle(pi.thread); knix_win::close_handle(pi.process);
        knix_win::unmap_view(view); knix_win::close_handle(section);
        knix_win::close_handle(ws_req); knix_win::close_handle(ws_rep); knix_win::close_handle(rep_done);
        knix_win::close_handle(job); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return 5, "verifying persistent AC token and job";
    }
    if knix_win::resume_thread(pi.thread) == 0xffffffff {
        let e = win_error();
        knix_win::terminate_process(pi.process, 125);
        knix_win::close_handle(pi.thread); knix_win::close_handle(pi.process);
        knix_win::unmap_view(view); knix_win::close_handle(section);
        knix_win::close_handle(ws_req); knix_win::close_handle(ws_rep); knix_win::close_handle(rep_done);
        knix_win::close_handle(job); knix_win::close_handle(req_w); knix_win::close_handle(rep_r);
        return e, "resuming persistent AC worker";
    }
    knix_win::close_handle(pi.thread);
    pac.alive = true;
    pac.process = pi.process;
    pac.job = job;
    pac.req_w = req_w;
    pac.rep_r = rep_r;
    pac.out_section = section;
    pac.out_view = view;
    pac.ws_req_ev = ws_req;
    pac.ws_rep_ev = ws_rep;
    pac.rep_done_ev = rep_done;
    pac.sent_gen = 0;
    return 0, "";
}

fn run_with_persistent_ac<ServeNet>(ac: const AppContainerEnv&, pac: PersistentAppContainer&, image: const u8[:], image_gen: u64,
                                    arguments: const u8[:], files: const u8[:], reply: u64[:], output: u8[>..]&,
                                    timeout_ms: u32, workspace_path: const u8[:], identity: u64, scheduling: u64,
                                    net_broker_active: bool, serve_net: ServeNet,
                                    named_dirs: u8[:][:] = [], env: const u8[:] = "", cwd: const u8[:] = "",
                                    worker_timeout_ms: u64 = 4000, output_limit: u64 = OUTPUT_LIMIT,
                                    exclusive_workspace: bool = false, writable_roots: u64 = 0,
                                    cancel_pipe: u64 = 0) -> i64, const u8[:] {
    if output_limit != OUTPUT_LIMIT {
        return run_with_net_env(ac, image, arguments, files, reply, output, timeout_ms, false, workspace_path, identity, scheduling,
                                net_broker_active, serve_net, named_dirs, env, cwd, worker_timeout_ms, output_limit, exclusive_workspace, writable_roots);
    }
    let writable = workspace_path.len != 0;
    var workspace = knix_windows_workspace::Workspace { identity: identity };
    defer knix_windows_workspace::release(workspace);
    if writable { let ws_err, ws_step = prepare_workspace(workspace, workspace_path, exclusive_workspace); if ws_err != 0 { return ws_err, ws_step; } }
    let mount_error, mount_step = prepare_named_roots(workspace, named_dirs, writable_roots, exclusive_workspace);
    if mount_error != 0 { return mount_error, mount_step; }
    let st_err, st_step = start_persistent_ac(ac, pac);
    if st_err != 0 { return st_err, st_step; }
    let broker = writable || workspace.ro_count > 0 || net_broker_active;
    var workspace_link = knix_workspace_transport::Link {};
    if broker {
        workspace_link.base = pac.out_view + output_mapping_size(false, false, OUTPUT_LIMIT);
        workspace_link.events.request = pac.ws_req_ev;
        workspace_link.events.reply = pac.ws_rep_ev;
    }
    let send_img = pac.sent_gen != image_gen;
    let img_len: u64 = if send_img { image.len as u64 } else { 0 };
    let header: u64[14] = [PROTOCOL_VERSION, img_len, arguments.len as u64, files.len as u64,
                           pac.rep_done_ev, 0,
                           if broker { pac.ws_req_ev } else { 0 },
                           if broker { pac.ws_rep_ev } else { 0 },
                           workspace.identity, scheduling,
                           env.len as u64, cwd.len as u64, worker_timeout_ms, output_limit];
    var hdr_wr: u32 = 0;
    if knix_win::write_words(pac.req_w, header[..], SNAPSHOT_HEADER_SIZE as u32, hdr_wr, 0) == 0 ||
       hdr_wr != (SNAPSHOT_HEADER_SIZE as u32) ||
       (send_img && !pac_write_all(pac.req_w, image)) ||
       (arguments.len != 0 && !pac_write_all(pac.req_w, arguments)) ||
       (files.len != 0 && !pac_write_all(pac.req_w, files)) ||
       (env.len != 0 && !pac_write_all(pac.req_w, env)) ||
       (cwd.len != 0 && !pac_write_all(pac.req_w, cwd)) {
        destroy_persistent_ac(pac);
        return win_error(), "sending persistent AC request";
    }
    pac.sent_gen = image_gen;

    let handles: u64[3] = [pac.process, pac.rep_done_ev, pac.ws_req_ev];
    let nh: u32 = if broker { 3 } else { 2 };
    let deadline = knix_win::tick_count() + timeout_ms;
    var ok_done = false;
    while true {
        let now = knix_win::tick_count();
        if now >= deadline {
            destroy_persistent_ac(pac);
            return 1460, "waiting for persistent AC worker";
        }
        var interval = (deadline - now) as u32;
        if cancel_pipe != 0 && interval > 50 { interval = 50; }
        let waited = knix_win::wait_for_handles(nh, handles[..], 0, interval);
        if waited == 1 { ok_done = true; break; }
        if waited == 258 && cancel_pipe != 0 {
            var avail: u32 = 0;
            if knix_win::peek_pipe(cancel_pipe, 0, 0, 0, avail, 0) == 0 {
                destroy_persistent_ac(pac);
                return 995, "cancelled by parent pipe";
            }
            continue;
        }
        if waited == 2 && broker {
            let req = knix_workspace_transport::read_request(workspace_link);
            let served = if req.operation >= knix_workspace_transport::NET_OP_BASE {
                serve_net(workspace_link)
            } else {
                knix_windows_workspace::serve(workspace, pac.process, workspace_link)
            };
            if !served {
                destroy_persistent_ac(pac);
                return 31, "servicing persistent AC workspace";
            }
            continue;
        }
        destroy_persistent_ac(pac);
        if waited == 258 { return 1460, "waiting for persistent AC worker"; }
        return 31, "waiting for persistent AC worker";
    }
    if !ok_done { destroy_persistent_ac(pac); return 31, "waiting for persistent AC worker"; }
    var message: u64[1 + REPLY_WORDS] = [0; 1 + REPLY_WORDS];
    let expected = (message.len * 8) as u32;
    var received: u32 = 0;
    if knix_win::read_words(pac.rep_r, message[..], expected, received, 0) == 0 ||
       received != expected || message[0] != PROTOCOL_VERSION {
        destroy_persistent_ac(pac);
        return 13, "validating persistent AC reply";
    }
    for i in REPLY_WORDS { reply[i] = message[i + 1]; }
    let persisted = knix_windows_workspace::flush_mappings(workspace);
    if persisted < 0 { return 31, "persisting workspace mappings"; }
    if reply[3] != 0 { destroy_persistent_ac(pac); return 0, ""; }
    if reply[0] != 0 { return 0, ""; }
    if reply[2] > output_limit || reply[1] > 255 {
        destroy_persistent_ac(pac);
        return 13, "checking guest output range";
    }
    if reply[2] == 0 { return 0, ""; }
    output.resize(reply[2] as i64, 0);
    knix_win::read_native_bytes(output[0], pac.out_view, reply[2]);
    return 0, "";
}
