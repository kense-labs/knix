import std;
import os;
import application.windows_admission;
import domain.execution.address_space;
import platform.windows_admission;
import platform.windows_api;
import platform.windows_gate;
import shim.initial_stack;
import shim.linux_x86_64.syscall;
import shim.x86_64.user_mode;

namespace knix_windows_run;

let UNSUPPORTED_CODE: u64 = 258;
let INVALID_ARGUMENTS: u64 = 259;
let FAILED_IMAGE_MAPPING: u64 = 1;
let FAILED_STREAM_MAPPING: u64 = 2;
let FAILED_GATE_RESOURCES: u64 = 3;
let FAILED_GUEST_THREAD: u64 = 4;
let FAILED_THREAD_CONTEXT: u64 = 5;
let FAILED_NATIVE_STACK: u64 = 6;
let FAILED_INITIAL_STACK: u64 = 7;
let FAILED_GUEST_START: u64 = 8;
let FAILED_GUEST_DISPATCH: u64 = 9;

fn failure_reason(code: u64) -> const u8[:] {
    if code == FAILED_IMAGE_MAPPING { return "mapping guest image"; }
    if code == FAILED_STREAM_MAPPING { return "mapping guest streams"; }
    if code == FAILED_GATE_RESOURCES { return "creating native thread resources"; }
    if code == FAILED_GUEST_THREAD { return "creating native guest thread"; }
    if code == FAILED_THREAD_CONTEXT { return "reading native thread context"; }
    if code == FAILED_NATIVE_STACK { return "checking native thread stack"; }
    if code == FAILED_INITIAL_STACK { return "building Linux initial stack"; }
    if code == FAILED_GUEST_START { return "entering native guest"; }
    return "dispatching native guest";
}

fn exit_guest(gate: const knix_windows_gate::Gate&, context: u64, regs: u64[:], status: u32) -> i64 {
    regs[knix_windows_gate::RCX] = status;
    regs[knix_windows_gate::RIP] = gate.exit_thread;
    regs[knix_windows_gate::RSP] = gate.stack_top - 40;
    knix_win::copy_native_words(context + knix_windows_gate::CONTEXT_REGISTER_OFFSET, regs[0], (regs.len * 8) as u64);
    if knix_win::signal_event(gate.resume) == 0 || knix_win::wait(gate.thread, 1000) != 0 { return -1; }
    var actual: u32 = 0;
    if knix_win::thread_exit_code(gate.thread, actual) == 0 || actual != status { return -1; }
    return status;
}

fn write_guest_stream(plan: const knix_execution::LoadPlan&, stack: knix_execution::PageRange,
                      output: u64, used: u64&, fd: u64, address: u64, length: u64) -> i64 {
    if fd != 1 && fd != 2 { return knix_abi::ERR_BADF; }
    if length == 0 { return 0; }
    let room = knix_windows_admission::OUTPUT_LIMIT - used;
    let overhead = knix_windows_admission::OUTPUT_HEADER_SIZE;
    if room <= overhead { return knix_abi::ERR_FBIG; }
    let size = min(length, room - overhead);
    let readable = knix_execution::access_with_stack(plan, knix_execution::GuestAddress { address },
                                                       knix_execution::CAN_READ, stack);
    let copied = min(size, readable);
    if copied == 0 { return knix_abi::ERR_FAULT; }
    knix_windows_admission::worker_write(output, used, fd, address, copied);
    return copied as i64;
}

fn dispatch(gate: const knix_windows_gate::Gate&, plan: const knix_execution::LoadPlan&,
             stack: knix_execution::PageRange, code_start: u64, marks: const u8[:], output: u64, used: u64&) -> i64 {
    let handles: u64[2] = [gate.ready, gate.thread];
    let deadline = knix_win::tick_count() + 4000;
    while true {
        let now = knix_win::tick_count();
        if now >= deadline { return 124; }
        let event = knix_win::wait_for_handles(2, handles[0], 0, (deadline - now) as u32);
        if event == 258 { return 124; }
        if event != 0 { return -1; }
        var exception_pointers: u64[2] = [0; 2];
        var packet: u64 = 0;
        knix_win::read_native_words(packet, gate.mailbox, 8);
        if packet == 0 { return -1; }
        knix_win::read_native_words(exception_pointers[0], packet, 16);
        let context = exception_pointers[1];
        if context == 0 || exception_pointers[0] == 0 { return -1; }
        var exception: u64 = 0;
        knix_win::read_native_words(exception, exception_pointers[0], 8);
        var regs: u64[knix_windows_gate::REGISTER_WORDS] = [0; knix_windows_gate::REGISTER_WORDS];
        let register_address = context + knix_windows_gate::CONTEXT_REGISTER_OFFSET;
        let register_bytes = (regs.len * 8) as u64;
        knix_win::read_native_words(regs[0], register_address, register_bytes);
        let ip = regs[knix_windows_gate::RIP];
        let code = exception & 0xffffffff;
        if code != 0xc000001d || ip < code_start || ip - code_start >= (marks.len as u64) ||
           marks[(ip - code_start) as i64] != knix_x64_user::SYSCALL {
            let status: u32 = if code == 0xc0000005 { 139 } else if code == 0xc0000094 { 136 } else { 132 };
            return exit_guest(gate, context, regs[..], status);
        }

        let operation = regs[knix_windows_gate::RAX] & 0xffffffff;
        if operation == knix_abi::SYS_EXIT || operation == knix_abi::SYS_EXIT_GROUP {
            return exit_guest(gate, context, regs[..], knix_abi::exit_status(regs[knix_windows_gate::RDI]) as u32);
        }
        var result = knix_abi::ERR_NOSYS;
        if operation == knix_abi::SYS_WRITE {
            result = write_guest_stream(plan, stack, output, used, regs[knix_windows_gate::RDI] & 0xffffffff,
                                       regs[knix_windows_gate::RSI], regs[knix_windows_gate::RDX]);
        } else if operation == knix_abi::SYS_GETPID || operation == knix_abi::SYS_GETTID {
            result = 1;
        }
        var flags: u64 = 0;
        knix_win::read_native_words(flags, context + knix_windows_gate::CONTEXT_EFLAGS_OFFSET, 4);
        regs[knix_windows_gate::RAX] = result as u64;
        regs[knix_windows_gate::RIP] = ip + 2;
        regs[knix_windows_gate::RCX] = ip + 2;
        regs[knix_windows_gate::R11] = flags;
        knix_win::copy_native_words(register_address, regs[0], register_bytes);
        if knix_win::signal_event(gate.resume) == 0 { return -1; }
    }
    return -1;
}

fn map_image(image: const u8[:], plan: const knix_execution::LoadPlan&) -> u64 {
    var lower = knix_execution::USER_END;
    var upper: u64 = 0;
    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        lower = min(lower, range.start & ~65535);
        upper = max(upper, range.limit);
    }
    if lower >= upper || upper - lower > knix_execution::MAX_MAPPED_BYTES { return 0; }
    let reserve = knix_win::virtual_alloc(lower, upper - lower, 0x2000, 1);
    if reserve == 0 { return 0; }
    var complete = false;
    defer { if !complete { knix_win::virtual_free(reserve, 0, 0x8000); } }
    if reserve != lower { return 0; }
    for segment in plan.segments {
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        let length = range.limit - range.start;
        if knix_win::virtual_alloc(range.start, length, 0x1000, 4) != range.start { return 0; }
        if segment.file_size != 0 {
            knix_win::copy_native_bytes(segment.address.value, image[segment.file_offset as i64], segment.file_size);
        }
        var protection: u32 = 1;
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 { protection = 0x20; }
        else if (segment.permissions & knix_execution::CAN_WRITE) != 0 { protection = 4; }
        else if (segment.permissions & knix_execution::CAN_READ) != 0 { protection = 2; }
        var previous: u32 = 0;
        if knix_win::virtual_protect(range.start, length, protection, previous) == 0 { return 0; }
        if protection == 0x20 && knix_win::flush_instructions(knix_win::current_process(), range.start, length) == 0 { return 0; }
    }
    complete = true;
    return reserve;
}

fn execute(image: u8[:], packed_args: u8[:], reply: u64[:]) {
    var plan = knix_execution::LoadPlan {};
    reply[0] = knix_windows_image::static_plan(image, plan) as u64;
    if reply[0] != 0 { return; }

    var code = knix_execution::LoadSegment {};
    for candidate in plan.segments {
        if (candidate.permissions & knix_execution::CAN_EXEC) == 0 { continue; }
        if code.memory_size != 0 { reply[0] = UNSUPPORTED_CODE; return; }
        code = candidate;
    }
    var marks: u8[>..] = [];
    let start = code.file_offset as i64;
    let end = start + (code.file_size as i64);
    if code.file_size == 0 || code.file_size != code.memory_size || plan.entry.value < code.address.value ||
       !knix_x64_user::prepare(image[start..end], (plan.entry.value - code.address.value) as i64, marks) {
        reply[0] = UNSUPPORTED_CODE;
        return;
    }

    var argv: u8[:][>..] = [];
    var begin: i64 = 0;
    for i in packed_args.len {
        if packed_args[i] != 0 { continue; }
        if argv.len == knix_stack::MAX_ARG_COUNT { reply[0] = INVALID_ARGUMENTS; return; }
        argv.push(packed_args[begin..i]);
        begin = i + 1;
    }
    let stack_size = knix_stack::stack_size(argv);
    if begin != packed_args.len || stack_size == 0 || (stack_size as u64) > knix_windows_gate::GUEST_STACK_WINDOW {
        reply[0] = INVALID_ARGUMENTS;
        return;
    }

    reply[1] = 125;
    reply[3] = FAILED_IMAGE_MAPPING;
    let mapped = map_image(image, plan);
    if mapped == 0 { return; }
    defer knix_win::virtual_free(mapped, 0, 0x8000);
    reply[3] = FAILED_STREAM_MAPPING;
    let output = knix_windows_admission::worker_output();
    if output == 0 { return; }
    defer knix_win::unmap_view(output);
    var gate = knix_windows_gate::Gate {};
    defer knix_windows_gate::close(gate);
    let gate_error = knix_windows_gate::open(gate);
    if gate_error != .None {
        reply[3] = if gate_error == .Resources { FAILED_GATE_RESOURCES }
                   else if gate_error == .Thread { FAILED_GUEST_THREAD }
                   else if gate_error == .Context { FAILED_THREAD_CONTEXT }
                   else { FAILED_NATIVE_STACK };
        return;
    }

    reply[3] = FAILED_INITIAL_STACK;
    var data: u8[>..] = [];
    data.resize(stack_size, 0);
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) { return; }
    let sp = knix_stack::build_into(argv[..], plan, entropy[..], gate.stack_top, data[..]);
    if sp == 0 || sp < gate.stack_top - knix_windows_gate::GUEST_STACK_WINDOW { return; }
    knix_win::copy_native_bytes(sp, data[0], data.len as u64);
    let base = code.address.value;
    reply[3] = FAILED_GUEST_START;
    if !knix_windows_gate::start(gate, plan.entry.value, sp, base, base + code.file_size) { return; }
    var used: u64 = 0;
    let stack = knix_execution::PageRange { sp, gate.stack_top };
    let status = dispatch(gate, plan, stack, base, marks[..], output, used);
    if status < 0 { reply[3] = FAILED_GUEST_DISPATCH; return; }
    reply[1] = status as u64;
    reply[2] = used;
    reply[3] = 0;
}
