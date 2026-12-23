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

extern fn knix_windows_sse_scalar(key: u32, registers: u64[3]&) -> i32;

enum OpenError { None, Resources, Thread }

struct Gate {
    code: u64 = 0,
    mailbox: u64 = 0,
    ready: u64 = 0,
    resume: u64 = 0,
    thread: u64 = 0,
    handler: u64 = 0,
    finish: u64 = 0,
    exit_stub: u64 = 0,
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
    knix_win::copy_native_word_slice(gate.mailbox + 16, ranges[..], (ranges.len * 8) as u64);
    knix_win::copy_native_words(gate.mailbox + 8, count, 8);
    return true;
}

fn start(gate: Gate&, entry: u64, ranges: const u64[:], fast_handler: u64 = 0) -> bool {
    if !set_ranges(gate, ranges) { return false; }
    let kernel32: u16[13] = [107, 101, 114, 110, 101, 108, 51, 50, 46, 100, 108, 108, 0];
    let kernel = knix_win::module_handle(kernel32[..]);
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

fn push_le32(bytes: u8[>..]&, value: u32) {
    bytes.push((value & 255) as u8);
    bytes.push(((value >> 8) & 255) as u8);
    bytes.push(((value >> 16) & 255) as u8);
    bytes.push(((value >> 24) & 255) as u8);
}

fn patch_le32(bytes: u8[>..]&, pos: i64, value: u32) {
    bytes[pos] = (value & 255) as u8;
    bytes[pos + 1] = ((value >> 8) & 255) as u8;
    bytes[pos + 2] = ((value >> 16) & 255) as u8;
    bytes[pos + 3] = ((value >> 24) & 255) as u8;
}

fn emit_rsp_store_rax(bytes: u8[>..]&, offset: u32) {
    if offset < 128 {
        bytes.append([0x48, 0x89, 0x44, 0x24, offset as u8]);
    } else {
        bytes.append([0x48, 0x89, 0x84, 0x24]);
        push_le32(bytes, offset);
    }
}

fn emit_sfi_gprs(bytes: u8[>..]&, load: bool) {
    let op: u8 = if load { 0x8b } else { 0x89 };
    for r in 16 {
        if r == 4 { continue; } // Keep carrier thread's native Win64 RSP.
        let rex: u8 = if r >= 8 { 0x4c } else { 0x48 };
        let mrm: u8 = (0x84 | ((r & 7) << 3)) as u8;
        bytes.append([rex, op, mrm, 0x24]);
        push_le32(bytes, (CONTEXT_REGISTER_OFFSET + (r as u64) * 8) as u32);
    }
}

fn emit_sfi_xmms(bytes: u8[>..]&, load: bool) {
    let op: u8 = if load { 0x10 } else { 0x11 }; // movups (zero penalty when aligned, safe regardless of alignment)
    for r in 16 {
        if r >= 8 { bytes.push(0x44); }
        let mrm: u8 = (0x84 | ((r & 7) << 3)) as u8;
        bytes.append([0x0f, op, mrm, 0x24]);
        push_le32(bytes, (CONTEXT_XMM_OFFSET + (r as u64) * 16) as u32);
    }
}

fn install_sfi(gate: Gate&, entry: u64, sp: u64, step_fn: u64, veh_fn: u64,
               code_cache: u64, code_cache_size: u64, code_table: u64) -> bool {
    var bytes: u8[>..] = [];
    // Win64 CreateThread enters with RSP % 16 == 8. Push 8 GPRs (64B) -> 8 mod 16; sub 0xb8 (184B) -> 0 mod 16.
    bytes.append("\x53\x55\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57");
    bytes.append("\x48\x81\xec\xb8\x00\x00\x00");
    thread_vectors(bytes, false);
    bytes.append("\x0f\xae\x9c\x24\xa0\x00\x00\x00"); // Save launcher MXCSR at [rsp + 0xa0].
    // Allocate 768-byte SfiFrame (16-byte aligned) and zero it.
    bytes.append("\x48\x81\xec\x00\x03\x00\x00");
    bytes.append("\xfc\x31\xc0\xb9\x60\x00\x00\x00\x48\x89\xe7\xf3\x48\xab");
    // Initialize SfiFrame fields.
    movabs(bytes, 0, sp);
    emit_rsp_store_rax(bytes, 0x00); // OFF_GUEST_RSP
    bytes.append("\xc7\x44\x24\x34\x80\x1f\x00\x00"); // MXCSR = 0x1f80 at +52
    bytes.append("\xc7\x84\x24\x18\x01\x00\x00\x80\x1f\x00\x00"); // SAVED_MXCSR = 0x1f80 at +280
    bytes.append("\xc7\x44\x24\x44\x02\x02\x00\x00"); // EFLAGS = 0x202 at +68
    movabs(bytes, 0, entry);
    emit_rsp_store_rax(bytes, (CONTEXT_REGISTER_OFFSET + 16 * 8) as u32); // RIP = entry
    emit_rsp_store_rax(bytes, 0x128); // OFF_EXIT_GUEST_IP = entry
    // Patch exit_stub address once known below.
    let exit_stub_imm_pos = bytes.len + 2;
    movabs(bytes, 0, 0);
    emit_rsp_store_rax(bytes, 0x68); // OFF_EXIT_STUB
    movabs(bytes, 0, step_fn);
    emit_rsp_store_rax(bytes, 0x110); // OFF_STEP_FN
    movabs(bytes, 0, code_table);
    emit_rsp_store_rax(bytes, 0x138); // OFF_CODE_TABLE

    // .Ldispatch:
    let dispatch_offset = bytes.len;
    bytes.append("\x48\x89\xe1"); // mov rcx, rsp (frame_ptr)
    bytes.append("\x48\x83\xec\x20"); // sub rsp, 32 (Win64 shadow space)
    bytes.append("\x48\x8b\x81\x10\x01\x00\x00"); // mov rax, [rcx + 0x110] (OFF_STEP_FN)
    bytes.append("\xff\xd0"); // call rax
    bytes.append("\x48\x83\xc4\x20"); // add rsp, 32
    emit_rsp_store_rax(bytes, 0x100); // OFF_HOST_TARGET = rax
    bytes.append("\x48\x85\xc0\x0f\x84"); // test rax, rax; jz .Lfinish
    let jz_finish_pos = bytes.len;
    push_le32(bytes, 0);
    bytes.append("\x0f\xae\x54\x24\x34"); // ldmxcsr [rsp + 52]
    emit_sfi_xmms(bytes, true);
    bytes.append("\x8b\x44\x24\x44\x50\x9d"); // mov eax, [rsp + 68]; push rax; popfq
    emit_sfi_gprs(bytes, true);
    bytes.append("\xff\xa4\x24\x00\x01\x00\x00"); // jmp qword ptr [rsp + 0x100]

    // .Lexit_from_code:
    let exit_stub_offset = bytes.len;
    gate.exit_stub = gate.code + (exit_stub_offset as u64);
    for i in 8 { bytes[exit_stub_imm_pos + i] = ((gate.exit_stub >> (i * 8)) & 255) as u8; }
    emit_sfi_gprs(bytes, false);
    bytes.append("\x9c\x58\x89\x44\x24\x44"); // pushfq; pop rax; mov [rsp + 68], eax
    emit_sfi_xmms(bytes, false);
    bytes.append("\x0f\xae\x5c\x24\x34"); // stmxcsr [rsp + 52]
    bytes.append("\x8b\x44\x24\x34\x89\x84\x24\x18\x01\x00\x00"); // mirror MXCSR to +280
    bytes.append("\xfc\xe9"); // cld; jmp .Ldispatch
    let jmp_dispatch_pos = bytes.len;
    push_le32(bytes, (dispatch_offset - (jmp_dispatch_pos + 4)) as! u32);

    // .Lfinish:
    let finish_offset = bytes.len;
    gate.finish = gate.code + (finish_offset as u64);
    patch_le32(bytes, jz_finish_pos, (finish_offset - (jz_finish_pos + 4)) as! u32);
    bytes.append("\x48\x8b\x44\x24\x78"); // mov rax, [rsp + 120] (exit code)
    bytes.append("\x48\x81\xc4\x00\x03\x00\x00"); // add rsp, 768
    thread_vectors(bytes, true);
    bytes.append("\x0f\xae\x94\x24\xa0\x00\x00\x00"); // Restore launcher MXCSR.
    bytes.append("\x48\x81\xc4\xb8\x00\x00\x00\x41\x5f\x41\x5e\x41\x5d\x41\x5c\x5f\x5e\x5d\x5b\xc3");

    // .Lveh_handler (ONLY for hardware faults inside CodeCache):
    let handler_offset = bytes.len as u64;
    bytes.append("\x48\x8b\x01\x48\x8b\x40\x10"); // rax = ExceptionRecord->ExceptionAddress
    movabs(bytes, 2, code_cache);
    bytes.append("\x48\x29\xd0"); // sub rax, code_cache
    movabs(bytes, 2, code_cache_size);
    bytes.append("\x48\x39\xd0\x72\x03\x31\xc0\xc3"); // cmp rax, size; jb match; xor eax, eax; ret
    bytes.append("\x53\x48\x83\xec\x20\xfc"); // push rbx; sub rsp, 32; cld
    movabs(bytes, 0, veh_fn);
    bytes.append("\xff\xd0\x48\x83\xc4\x20\x5b\xc3");

    if bytes.len > 4096 { return false; }
    knix_win::copy_native_bytes(gate.code, bytes[0], bytes.len as u64);
    var previous: u32 = 0;
    if knix_win::virtual_protect(gate.code, 4096, 0x20, previous) == 0 ||
       knix_win::flush_instructions(knix_win::current_process(), gate.code, bytes.len as u64) == 0 { return false; }
    gate.handler = knix_win::add_exception_handler(1, gate.code + handler_offset);
    return gate.handler != 0;
}

fn resume(gate: const Gate&) -> bool {
    return knix_win::resume_thread(gate.thread) != 0xffffffff;
}
