import knix_core.platform.windows_api;
import os;
import std;

namespace knix_fixture_host_terminal;

extern "kernel32.dll" {
    fn set_std_handle(which: i32, handle: u64) -> i32 = "SetStdHandle";
    fn create_test_process(image: u64, command: u64, process_security: u64, thread_security: u64,
                           inherit: i32, flags: u32, environment: u64, directory: u64,
                           startup: const knix_win::StartupInfo&, process: knix_win::ProcessInformation&) -> i32 = "CreateProcessW";
    fn set_pseudoconsole(list: u64, flags: u32, kind: u64, console: u64, size: u64,
                        previous: u64, returned: u64) -> i32 = "UpdateProcThreadAttribute";
    fn create_pseudoconsole(size: u32, input: u64, output: u64, flags: u32, console: u64&) -> i32 = "CreatePseudoConsole";
    fn resize_pseudoconsole(console: u64, size: u32) -> i32 = "ResizePseudoConsole";
    fn close_pseudoconsole(console: u64) = "ClosePseudoConsole";
}

let HANDLE_LIST: u64 = 0x20002;
let PSEUDOCONSOLE: u64 = 0x20016;
let EXTENDED_STARTUP: u32 = 0x80000;
let NO_WINDOW: u32 = 0x08000000;

fn read(handle: u64, transcript: u8[>..]&) -> bool {
    var available: u32 = 0;
    if knix_win::peek_pipe(handle, 0, 0, 0, available, 0) == 0 { return knix_win::last_error() == 109; }
    var bytes: u8[4096] = [0; 4096];
    while available > 0 {
        var copied: u32 = 0;
        let length = min(available, 4096);
        if knix_win::read_bytes(handle, bytes[0], length, copied, 0) == 0 || copied == 0 { return false; }
        transcript.append(bytes[..(copied as i64)]);
        if transcript.len > 256 * 1024 { return false; }
        available -= copied;
    }
    return true;
}

fn includes(bytes: const u8[:], needle: const u8[:]) -> bool {
    if bytes.len < needle.len { return false; }
    for index in bytes.len - needle.len + 1 {
        if bytes[index..index + needle.len] == needle { return true; }
    }
    return false;
}

fn launch(knix: const u8[:], program: const u8[:], console: u64, input: u64, output: u64,
          process: knix_win::ProcessInformation&) -> bool {
    let is_console = console != 0;
    let command = str("\"", knix, "\" run --tty -- \"", program, "\"", if is_console { " console" } else { "" }, "\0");
    var wide: u16[4096] = [0; 4096];
    var executable: u16[4096] = [0; 4096];
    let image = str(knix, "\0");
    if knix_win::utf8_to_wide(65001, 8, command[0], command.len as i32, wide[..], 4096) <= 0 ||
       knix_win::utf8_to_wide(65001, 8, image[0], image.len as i32, executable[..], 4096) <= 0 { return false; }
    var needed: u64 = 0;
    knix_win::initialize_attributes(0, 1, 0, needed);
    if needed == 0 { return false; }
    let heap = knix_win::heap();
    let attributes = knix_win::heap_alloc(heap, 0, needed);
    if attributes == 0 { return false; }
    defer knix_win::heap_free(heap, 0, attributes);
    if knix_win::initialize_attributes(attributes, 1, 0, needed) == 0 { return false; }
    defer knix_win::delete_attributes(attributes);
    var startup = knix_win::StartupInfo { attributes: attributes };
    var flags = EXTENDED_STARTUP;
    if is_console {
        startup.flags = 0;
        if set_pseudoconsole(attributes, 0, PSEUDOCONSOLE, console, 8, 0, 0) == 0 { return false; }
    } else {
        let handles: u64[2] = [input, output];
        if knix_win::set_handle_list(attributes, 0, HANDLE_LIST, handles[..], 16, 0, 0) == 0 { return false; }
        startup.input = input;
        startup.output = output;
        startup.diagnostics = output;
        flags |= NO_WINDOW;
    }
    if is_console {
        // Let the pseudoconsole supply the child handles instead of the test runner's redirected streams.
        let standard: i32[3] = [-10, -11, -12];
        let previous: u64[3] = [knix_win::standard_handle(-10), knix_win::standard_handle(-11), knix_win::standard_handle(-12)];
        defer { for which, index in standard { set_std_handle(which, previous[index]); } }
        for which in standard { if set_std_handle(which, 0) == 0 { return false; } }
        return create_test_process(knix_win::wide_ptr(executable[..]), knix_win::wide_ptr(wide[..]), 0, 0, 0, flags, 0, 0, startup, process) != 0;
    }
    return create_test_process(knix_win::wide_ptr(executable[..]), knix_win::wide_ptr(wide[..]), 0, 0, 1, flags, 0, 0, startup, process) != 0;
}

fn wait_for_output(process: u64, output: u64, transcript: u8[>..]&, marker: const u8[:], exited: bool) -> bool {
    let deadline = knix_win::tick_count() + 12000;
    while knix_win::tick_count() < deadline {
        if !read(output, transcript) { return false; }
        let waited = knix_win::wait(process, 10);
        if waited == 0 {
            let drain_deadline = min(deadline, knix_win::tick_count() + 1000);
            while true {
                if !read(output, transcript) { return false; }
                if includes(transcript[..], marker) { return true; }
                if knix_win::tick_count() >= drain_deadline { return false; }
                sleep_ms(10);
            }
        }
        if waited != 258 { return false; }
        if !exited && includes(transcript[..], marker) { return true; }
    }
    return false;
}

fn check(knix: const u8[:], program: const u8[:], console: bool, closed_output: bool = false) -> bool {
    var read_end: u64 = 0;
    var write_end: u64 = 0;
    var output: u64 = 0;
    var child_output: u64 = 0;
    var pseudo: u64 = 0;
    var process = knix_win::ProcessInformation {};
    defer {
        if process.process != 0 {
            if knix_win::wait(process.process, 0) == 258 {
                knix_win::terminate_process(process.process, 125);
                knix_win::wait(process.process, 1000);
            }
            knix_win::close_handle(process.thread);
            knix_win::close_handle(process.process);
        }
        if write_end != 0 { knix_win::close_handle(write_end); }
        if output != 0 { knix_win::close_handle(output); }
        if pseudo != 0 { close_pseudoconsole(pseudo); }
        if read_end != 0 { knix_win::close_handle(read_end); }
        if child_output != 0 { knix_win::close_handle(child_output); }
    }
    let security = knix_win::SecurityAttributes { inherit: if console { 0 } else { 1 } };
    if knix_win::create_pipe(read_end, write_end, security, 16384) == 0 ||
       knix_win::create_pipe(output, child_output, security, 16384) == 0 ||
       knix_win::set_handle_information(write_end, 1, 0) == 0 ||
       knix_win::set_handle_information(output, 1, 0) == 0 { return false; }
    if console && create_pseudoconsole(83 | (27 << 16), read_end, child_output, 0, pseudo) != 0 { return false; }
    if !launch(knix, program, pseudo, read_end, child_output, process) { return false; }
    knix_win::close_handle(read_end);
    knix_win::close_handle(child_output);
    read_end = 0;
    child_output = 0;
    var transcript: u8[>..] = [];
    let ready = wait_for_output(process.process, output, transcript, "KNIX_LIVE_READY", false);
    if !ready {
        var status: u32 = 0;
        knix_win::exit_code(process.process, status);
        write_stderr(str("live terminal missed its prompt in ", if console { "ConPTY" } else { "redirected stdio" },
                         " (status ", status, ")\n", transcript[..], "\n"));
        return false;
    }
    if console {
        if resize_pseudoconsole(pseudo, 103 | (34 << 16)) != 0 { return false; }
    } else if closed_output {
        knix_win::close_handle(output);
        output = 0;
    } else if knix_win::wait(process.process, 4500) != 258 { return false; }
    let input: const u8[:] = if console { "\x03h\xc3\xa9llo\r" } else { "hello\r" };
    var sent: u32 = 0;
    if knix_win::write_bytes(write_end, input[0], input.len as u32, sent, 0) == 0 || sent != input.len { return false; }
    if !console {
        knix_win::close_handle(write_end);
        write_end = 0;
        if closed_output {
            var status: u32 = 0;
            return knix_win::wait(process.process, 12000) == 0 &&
                   knix_win::exit_code(process.process, status) != 0 && status == 125;
        }
        // The payload exceeds both terminal queues and the host output pipe.
        if knix_win::wait(process.process, 120) != 258 { return false; }
    }
    let done = wait_for_output(process.process, output, transcript, "KNIX_LIVE_PASSED", true);
    var status: u32 = 0;
    if !done || knix_win::exit_code(process.process, status) == 0 || status != 42 {
        knix_win::exit_code(process.process, status);
        write_stderr(str("live terminal test failed in ", if console { "ConPTY" } else { "redirected stdio" },
                         " (status ", status, ")\n", transcript[..min(transcript.len, 2000)], "\n"));
        return false;
    }
    if console { return true; }
    var large: i64 = 0;
    for byte in transcript { if byte == 65 { large += 1; } }
    // The transcript also contains the A in READY and the A in PASSED.
    return large == 163842;
}
