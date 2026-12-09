import platform.windows_api;

namespace knix_windows_gate;

let CONTEXT_REGISTER_OFFSET: u64 = 120;
let CONTEXT_EFLAGS_OFFSET: u64 = 68;
let CONTEXT_MXCSR_OFFSET: u64 = 52;
let CONTEXT_SAVED_MXCSR_OFFSET: u64 = 280;
let CONTEXT_XMM_OFFSET: u64 = 416;
let REGISTER_WORDS: i64 = 17;
let RAX: i64 = 0;
let RCX: i64 = 1;
let RDX: i64 = 2;
let RBX: i64 = 3;
let RSP: i64 = 4;
let RBP: i64 = 5;
let RSI: i64 = 6;
let RDI: i64 = 7;
let R8: i64 = 8;
let R9: i64 = 9;
let R10: i64 = 10;
let R11: i64 = 11;
let RIP: i64 = 16;

extern fn knix_windows_sse_scalar(key: u32, registers: u64&) -> i32;

enum OpenError { None, Resources, Thread }

struct Gate {
    code: u64 = 0,
    mailbox: u64 = 0,
    ready: u64 = 0,
    resume: u64 = 0,
    thread: u64 = 0,
    handler: u64 = 0,
    finish: u64 = 0,
}

fn procedure(module: u64, name: const u8[:]) -> u64 {
    return knix_win::procedure(module, name[0]);
}

fn open(gate: Gate&) -> OpenError {
    gate.code = knix_win::virtual_alloc(0, 4096, 0x3000, 4);
    gate.mailbox = knix_win::virtual_alloc(0, 4096, 0x3000, 4);
    gate.ready = knix_win::create_event(0, 0, 0, 0);
    gate.resume = knix_win::create_event(0, 0, 0, 0);
    if gate.code == 0 || gate.mailbox == 0 || gate.ready == 0 || gate.resume == 0 { return .Resources; }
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

fn thread_vectors(bytes: u8[>..]&, restore: bool) {
    let move: u8 = if restore { 0x10 } else { 0x11 };
    for slot in 10 {
        let reg = slot + 6;
        if reg >= 8 { bytes.push(0x44); }
        bytes.append([0x0f, move, (0x84 | ((reg & 7) << 3)) as u8, 0x24, (slot * 16) as u8, 0, 0, 0]);
    }
}

// Set only before launch or while the carrier is parked in this handler.
fn set_ranges(gate: const Gate&, ranges: const u64[:]) -> bool {
    if ranges.len == 0 || ranges.len > 66 || ranges.len % 2 != 0 { return false; }
    let count = (ranges.len / 2) as u64;
    knix_win::copy_native_words(gate.mailbox + 16, ranges[0], (ranges.len * 8) as u64);
    knix_win::copy_native_words(gate.mailbox + 8, count, 8);
    return true;
}

fn start(gate: Gate&, entry: u64, ranges: const u64[:], fast_handler: u64 = 0) -> bool {
    if !set_ranges(gate, ranges) { return false; }
    let kernel32: u16[13] = [107, 101, 114, 110, 101, 108, 51, 50, 46, 100, 108, 108, 0];
    let kernel = knix_win::module_handle(kernel32[0]);
    if kernel == 0 { return false; }
    let signal_and_wait = procedure(kernel, "SignalObjectAndWait\x00");
    if signal_and_wait == 0 { return false; }

    var bytes: u8[>..] = [];
    // Keep native RSP for exception delivery. The K dispatcher owns Linux RSP.
    bytes.append("\x53\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57"); // Save nonvolatile GPRs.
    bytes.append("\x48\x81\xec\xb0\x00\x00\x00"); // Reserve slots for XMM6 through XMM15 and MXCSR.
    thread_vectors(bytes, false);
    bytes.append("\x0f\xae\x9c\x24\xa0\x00\x00\x00"); // Save the thread launcher's MXCSR.
    bytes.append("\xc7\x84\x24\xa4\x00\x00\x00\x80\x1f\x00\x00\x0f\xae\x94\x24\xa4\x00\x00\x00"); // Install the guest reset MXCSR.
    bytes.append("\x31\xc0\x31\xc9\x31\xd2\x31\xdb\x31\xed\x31\xf6\x31\xff");
    for reg in 8 { bytes.append([0x45, 0x31, (0xc0 + reg * 9) as u8]); }
    for reg in 16 {
        if reg >= 8 { bytes.push(0x45); }
        bytes.append([0x0f, 0x57, (0xc0 + (reg & 7) * 9) as u8]);
    }
    bytes.append("\xff\x25\x00\x00\x00\x00"); // JMP through an immutable RIP-relative entry literal.
    for i in 8 { bytes.push(((entry >> (i * 8)) & 255) as u8); }

    // An exit resumes here after Windows has finished exception delivery.
    gate.finish = gate.code + (bytes.len as u64);
    thread_vectors(bytes, true);
    bytes.append("\x0f\xae\x94\x24\xa0\x00\x00\x00"); // Restore the thread launcher's MXCSR.
    bytes.append("\x48\x81\xc4\xb0\x00\x00\x00\x41\x5f\x41\x5e\x41\x5d\x41\x5c\x5f\x5e\x5d\x5b\xc3");

    // Win64 VEH receives EXCEPTION_POINTERS in RCX. Check the active guest ranges.
    let handler_offset = bytes.len as u64;
    bytes.append("\x48\x8b\x01\x48\x8b\x40\x10"); // RAX = ExceptionRecord->ExceptionAddress.
    movabs(bytes, 2, gate.mailbox + 8);
    bytes.append("\x4c\x8b\x02\x48\x83\xc2\x08"); // Load the range count into R8 and advance to the first pair.
    let compare = bytes.len;
    bytes.append("\x48\x3b\x02\x72\x06\x48\x3b\x42\x08\x72\x00"); // Lower and exclusive upper bounds.
    let matched = bytes.len - 1;
    bytes.append("\x48\x83\xc2\x10\x49\xff\xc8\x75\x00"); // Advance to next pair and decrement R8.
    bytes[bytes.len - 1] = (compare - bytes.len) as! u8;
    bytes.append("\x31\xc0\xc3"); // CONTINUE_SEARCH.
    bytes[matched] = (bytes.len - matched - 1) as u8;
    // Save RBX (aligns RSP to 16 bytes), reserve Win64 shadow space, and preserve EXCEPTION_POINTERS*.
    bytes.append("\x53\x48\x83\xec\x20\x48\x89\xcb");
    var slow_jump: i64 = -1;
    if fast_handler != 0 {
        movabs(bytes, 0, fast_handler);
        bytes.append("\xff\xd0"); // CALL fast_handler(RCX = EXCEPTION_POINTERS*)
        bytes.append("\x85\xc0\x74\x00"); // TEST EAX, EAX; JZ slow_path
        slow_jump = bytes.len - 1;
        bytes.append("\xb8\xff\xff\xff\xff\x48\x83\xc4\x20\x5b\xc3"); // MOV EAX, -1 (CONTINUE_EXECUTION); epilogue
    }
    if slow_jump >= 0 { bytes[slow_jump] = (bytes.len - slow_jump - 1) as u8; }
    movabs(bytes, 2, gate.mailbox);
    bytes.append("\x48\x89\x1a"); // Publish RBX (EXCEPTION_POINTERS*) to gate.mailbox.
    movabs(bytes, 1, gate.ready);
    movabs(bytes, 2, gate.resume);
    bytes.append("\x41\xb8\xff\xff\xff\xff\x45\x31\xc9"); // Infinite wait without APC delivery.
    movabs(bytes, 0, signal_and_wait);
    bytes.append("\xff\xd0");
    // Return -1 (CONTINUE_EXECUTION) on a signaled result or zero (CONTINUE_SEARCH).
    bytes.append("\x85\xc0\x0f\x94\xc0\x0f\xb6\xc0\xf7\xd8\x48\x83\xc4\x20\x5b\xc3");
    knix_win::copy_native_bytes(gate.code, bytes[0], bytes.len as u64);
    var previous: u32 = 0;
    if knix_win::virtual_protect(gate.code, 4096, 0x20, previous) == 0 ||
       knix_win::flush_instructions(knix_win::current_process(), gate.code, bytes.len as u64) == 0 { return false; }
    gate.handler = knix_win::add_exception_handler(1, gate.code + handler_offset);
    return gate.handler != 0 && knix_win::resume_thread(gate.thread) != 0xffffffff;
}
