import platform.windows_api;

namespace knix_windows_gate;

let TRAP_OFFSET: u64 = 64;
let CONTEXT_REGISTER_OFFSET: u64 = 120;
let CONTEXT_EFLAGS_OFFSET: u64 = 68;
let CONTEXT_XMM_OFFSET: u64 = 416;
let REGISTER_WORDS: i64 = 17;
let RAX: i64 = 0;
let RCX: i64 = 1;
let RDX: i64 = 2;
let RSP: i64 = 4;
let RSI: i64 = 6;
let RDI: i64 = 7;
let R11: i64 = 11;
let RIP: i64 = 16;

enum OpenError { None, Resources, Thread }

struct Gate {
    code: u64 = 0,
    mailbox: u64 = 0,
    ready: u64 = 0,
    resume: u64 = 0,
    thread: u64 = 0,
    handler: u64 = 0,
    exit_thread: u64 = 0,
}

fn procedure(module: u64, name: const u8[:]) -> u64 {
    return knix_win::procedure(module, name[0]);
}

fn open(gate: Gate&) -> OpenError {
    let kernel32: u16[13] = [107, 101, 114, 110, 101, 108, 51, 50, 46, 100, 108, 108, 0];
    let kernel = knix_win::module_handle(kernel32[0]);
    if kernel == 0 { return .Resources; }
    gate.exit_thread = procedure(kernel, "ExitThread\x00");
    gate.code = knix_win::virtual_alloc(0, 4096, 0x3000, 4);
    gate.mailbox = knix_win::virtual_alloc(0, 4096, 0x3000, 4);
    gate.ready = knix_win::create_event(0, 0, 0, 0);
    gate.resume = knix_win::create_event(0, 0, 0, 0);
    if gate.exit_thread == 0 || gate.code == 0 || gate.mailbox == 0 || gate.ready == 0 || gate.resume == 0 { return .Resources; }
    // The thread starts at the generated gate after the code page has been sealed.
    gate.thread = knix_win::create_thread(0, 0, gate.code, 0, 4, 0);
    if gate.thread == 0 { return .Thread; }
    return .None;
}

fn close(gate: const Gate&) {
    if gate.thread != 0 && knix_win::wait(gate.thread, 0) != 0 {
        if knix_win::terminate_thread(gate.thread, 125) == 0 || knix_win::wait(gate.thread, 1000) != 0 {
            knix_win::exit_process(125);
        }
    }
    if gate.handler != 0 { knix_win::remove_exception_handler(gate.handler); }
    if gate.thread != 0 { knix_win::close_handle(gate.thread); }
    if gate.resume != 0 { knix_win::close_handle(gate.resume); }
    if gate.ready != 0 { knix_win::close_handle(gate.ready); }
    if gate.mailbox != 0 { knix_win::virtual_free(gate.mailbox, 0, 0x8000); }
    if gate.code != 0 { knix_win::virtual_free(gate.code, 0, 0x8000); }
}

fn movabs(bytes: u8[>..]&, reg: u8, value: u64) {
    bytes.push(0x48 | (reg >> 3));
    bytes.push(0xb8 + (reg & 7));
    for i in 8 { bytes.push(((value >> (i * 8)) & 255) as u8); }
}

fn start(gate: Gate&, entry: u64, lower: u64, upper: u64) -> bool {
    let kernel32: u16[13] = [107, 101, 114, 110, 101, 108, 51, 50, 46, 100, 108, 108, 0];
    let kernel = knix_win::module_handle(kernel32[0]);
    if kernel == 0 { return false; }
    let set_event = procedure(kernel, "SetEvent\x00");
    let wait_event = procedure(kernel, "WaitForSingleObject\x00");
    if set_event == 0 || wait_event == 0 { return false; }

    var bytes: u8[>..] = [];
    // Keep native RSP for exception delivery. The K dispatcher owns Linux RSP.
    bytes.append("\x31\xc0\x31\xc9\x31\xd2\x31\xdb\x31\xed\x31\xf6\x31\xff");
    for reg in 8 { bytes.append([0x45, 0x31, (0xc0 + reg * 9) as u8]); }
    bytes.append("\xff\x25\x00\x00\x00\x00"); // JMP through an immutable RIP-relative entry literal.
    for i in 8 { bytes.push(((entry >> (i * 8)) & 255) as u8); }
    bytes.resize(TRAP_OFFSET as i64, 0xcc);

    // Win64 VEH receives EXCEPTION_POINTERS in RCX. Forward only guest addresses.
    bytes.append("\x48\x8b\x01\x48\x8b\x40\x10"); // RAX = ExceptionRecord->ExceptionAddress.
    movabs(bytes, 2, lower);
    bytes.append("\x48\x39\xd0\x72\x00"); // CMP RAX,RDX; JB continue_search.
    let below = bytes.len - 1;
    movabs(bytes, 2, upper);
    bytes.append("\x48\x39\xd0\x73\x00"); // CMP RAX,RDX; JAE continue_search.
    let above = bytes.len - 1;
    movabs(bytes, 2, gate.mailbox);
    bytes.append("\x48\x89\x0a\x48\x83\xec\x28"); // Publish RCX and reserve Win64 shadow space.
    movabs(bytes, 1, gate.ready);
    movabs(bytes, 0, set_event);
    bytes.append("\xff\xd0"); // SetEvent(ready).
    movabs(bytes, 1, gate.resume);
    bytes.append("\xba\xff\xff\xff\xff"); // Infinite wait, bounded by the broker's job lifetime.
    movabs(bytes, 0, wait_event);
    bytes.append("\xff\xd0");
    // Return -1 (CONTINUE_EXECUTION) on a signaled result or zero (CONTINUE_SEARCH).
    bytes.append("\x85\xc0\x0f\x94\xc0\x0f\xb6\xc0\xf7\xd8\x48\x83\xc4\x28\xc3");
    let search = bytes.len;
    bytes.append("\x31\xc0\xc3");
    if search - below - 1 > 127 { return false; }
    bytes[below] = (search - below - 1) as u8;
    bytes[above] = (search - above - 1) as u8;
    knix_win::copy_native_bytes(gate.code, bytes[0], bytes.len as u64);
    var previous: u32 = 0;
    if knix_win::virtual_protect(gate.code, 4096, 0x20, previous) == 0 ||
       knix_win::flush_instructions(knix_win::current_process(), gate.code, bytes.len as u64) == 0 { return false; }
    gate.handler = knix_win::add_exception_handler(1, gate.code + TRAP_OFFSET);
    return gate.handler != 0 && knix_win::resume_thread(gate.thread) != 0xffffffff;
}
