import platform.linux_memory;
import platform.linux_ptrace;
import platform.linux_signal;
import platform.linux_trace;

namespace knix_linux_syscall;

// Word indices in Linux NT_PRSTATUS, checked by the C ABI bindings.
let REGISTER_WORDS: i64 = knix_ptrace::REGISTER_WORDS;
let X86_INSTRUCTION: i64 = 16;
let X86_STACK: i64 = 19;
let X86_RETURN: i64 = 10;
let X86_ORIGINAL_CALL: i64 = 15;
let X86_FLAGS: i64 = 18;
let X86_FS_BASE: i64 = 21;
let X86_GS_BASE: i64 = 22;
let X86_INITIAL_FLAGS: u64 = 0x202;
let NO_SYSCALL: u64 = 0xffffffffffffffff;
let X86_ARGUMENTS: i64[6] = [14, 13, 12, 7, 9, 8];
let ARM_INSTRUCTION: i64 = 32;
let ARM_STACK: i64 = 31;
let ARM_CALL: i64 = 8;
let X86_SYSCALL: u8[2] = [0x0f, 0x05];
let ARM_SYSCALL: u8[4] = [0x01, 0x00, 0x00, 0xd4];

fn start(pid: i32, arm64: bool, entry: u64, stack: u64) -> i32 {
    let options = knix_ptrace::set_options(pid);
    if options < 0 { return options; }
    var registers: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    if arm64 {
        registers[ARM_INSTRUCTION] = entry;
        registers[ARM_STACK] = stack;
    } else {
        let read = knix_ptrace::read_registers(pid, arm64, registers);
        if read < 0 { return read; }
        for i in X86_ORIGINAL_CALL { registers[i] = 0; }
        registers[X86_INSTRUCTION] = entry;
        registers[X86_STACK] = stack;
        registers[X86_ORIGINAL_CALL] = NO_SYSCALL;
        registers[X86_FLAGS] = X86_INITIAL_FLAGS;
        registers[X86_FS_BASE] = 0;
        registers[X86_GS_BASE] = 0;
    }
    let written = knix_ptrace::write_registers(pid, arm64, registers);
    if written < 0 { return written; }
    return if arm64 { knix_ptrace::clear_tls(pid) } else { 0 };
}

fn reply(pid: i32, arm64: bool, value: i64, restart: i32) -> i32 {
    if !arm64 {
        return knix_ptrace::poke_user(pid, (X86_RETURN * 8) as u64, value as! u64);
    }
    if restart < 0 {
        return knix_ptrace::write_return_arm64(pid, value as! u64);
    }
    var registers: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let read = knix_ptrace::read_registers(pid, arm64, registers);
    if read < 0 { return read; }
    if (registers[ARM_CALL] as! u32) != (restart as u32) { return knix_linux_trace::ERR_PROTO; }
    if knix_linux_trace::using_arm64_sysemu() {
        // Under AArch64 PTRACE_SYSEMU, x0 still holds orig_x0; rewind PC to svc #0 for restart.
        if registers[ARM_INSTRUCTION] < 4 { return knix_linux_trace::ERR_PROTO; }
        registers[ARM_INSTRUCTION] -= 4;
        return knix_ptrace::write_registers(pid, arm64, registers);
    }
    // Legacy PTRACE_SYSCALL fallback restores syscallno so the kernel handles ERESTARTSYS.
    let status = knix_ptrace::set_syscall_number(pid, restart);
    if status < 0 { return status; }
    registers[0] = value as! u64;
    return knix_ptrace::write_registers(pid, arm64, registers);
}

fn rewind(pid: i32, arm64: bool) -> i32 {
    var registers: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let read = knix_ptrace::read_registers(pid, arm64, registers);
    if read < 0 { return read; }
    if arm64 {
        if registers[ARM_INSTRUCTION] < 4 { return knix_linux_trace::ERR_PROTO; }
        registers[ARM_INSTRUCTION] -= 4;
    } else {
        if registers[X86_INSTRUCTION] < 2 { return knix_linux_trace::ERR_PROTO; }
        registers[X86_INSTRUCTION] -= 2;
        registers[X86_RETURN] = registers[X86_ORIGINAL_CALL];
    }
    return knix_ptrace::write_registers(pid, arm64, registers);
}

fn set_fs(pid: i32, address: u64) -> i32 {
    var registers: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let read = knix_ptrace::read_registers(pid, false, registers);
    if read < 0 { return read; }
    registers[X86_FS_BASE] = address;
    return knix_ptrace::write_registers(pid, false, registers);
}

fn advance(pid: i32, deadline: i64, status: i32&) -> i32 {
    loop {
        let resumed = knix_linux_trace::resume_syscall(pid);
        if resumed < 0 { return resumed; }
        let waited = knix_linux_trace::wait(pid, deadline, status);
        if waited < 0 { return waited; }
        if !knix_linux_trace::stopped(status) || knix_linux_trace::trace_event(status) != 0 ||
           knix_linux_trace::stop_signal(status) != knix_linux_signal::STOP ||
           !knix_linux_signal::is_interrupt(pid) { break; }
    }
    return 0;
}

fn syscall_stop(pid: i32, arm64: bool, deadline: i64, info: knix_linux_trace::SyscallInfo&) -> i32 {
    var status: i32 = 0;
    let result = advance(pid, deadline, status);
    if result < 0 { return result; }
    if !knix_linux_trace::is_syscall_stop(status) { return knix_linux_trace::ERR_PROTO; }
    return knix_linux_trace::read_syscall(pid, arm64, info);
}

fn enter(pid: i32, arm64: bool, call: u64, args: const u64[:], deadline: i64,
         saved: u64[REGISTER_WORDS]&) -> i32 {
    if args.len != 6 { return knix_linux_trace::ERR_INVAL; }
    let read = knix_ptrace::read_registers(pid, arm64, saved);
    if read < 0 { return read; }
    let ip = if arm64 { ARM_INSTRUCTION } else { X86_INSTRUCTION };
    let instruction = saved[ip];
    let opcode = if arm64 { ARM_SYSCALL[..] } else { X86_SYSCALL[..] };
    if instruction < (opcode.len as u64) || (arm64 && (instruction & 3) != 0) {
        return knix_linux_trace::ERR_PROTO;
    }
    let address = instruction - (opcode.len as u64);
    var bytes: u8[4] = [0; 4];
    if knix_linux_memory::read(pid, address, bytes[..opcode.len]) != opcode.len ||
       bytes[..opcode.len] != opcode { return knix_linux_trace::ERR_PROTO; }

    var registers: u64[REGISTER_WORDS] = saved;
    registers[ip] = address;
    if arm64 {
        registers[ARM_CALL] = call;
        for i in args.len { registers[i] = args[i]; }
    } else {
        registers[X86_RETURN] = call;
        registers[X86_ORIGINAL_CALL] = NO_SYSCALL;
        for i in args.len { registers[X86_ARGUMENTS[i]] = args[i]; }
    }
    let written = knix_ptrace::write_registers(pid, arm64, registers);
    if written < 0 { return written; }

    var info = knix_linux_trace::SyscallInfo {};
    var result = syscall_stop(pid, arm64, deadline, info);
    if result == knix_linux_trace::SYSCALL_EXIT { result = syscall_stop(pid, arm64, deadline, info); }
    if result < 0 { return result; }
    if result != knix_linux_trace::SYSCALL_ENTRY || info.instruction != instruction ||
       info.number != call || info.args[..] != args { return knix_linux_trace::ERR_PROTO; }
    return 0;
}

fn run(pid: i32, arm64: bool, call: u64, args: const u64[:], deadline: i64,
       restore: bool, out: i64&) -> i32 {
    var saved: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let entered = enter(pid, arm64, call, args, deadline, saved);
    if entered < 0 { return entered; }
    var info = knix_linux_trace::SyscallInfo {};
    let result = syscall_stop(pid, arm64, deadline, info);
    if result < 0 { return result; }
    if result != knix_linux_trace::SYSCALL_EXIT { return knix_linux_trace::ERR_PROTO; }
    out = info.value;
    // The kernel restores registers from the signal frame on rt_sigreturn.
    return if restore { knix_ptrace::write_registers(pid, arm64, saved) } else { 0 };
}

fn prepare_child(child: i32, arm64: bool, stack: u64, saved: const u64[:], deadline: i64) -> i32 {
    var status: i32 = 0;
    let waited = knix_linux_trace::wait(child, deadline, status);
    if waited < 0 { return waited; }
    if !knix_linux_trace::stopped(status) || knix_linux_trace::stop_signal(status) != knix_linux_signal::STOP {
        return knix_linux_trace::ERR_PROTO;
    }
    let options = knix_ptrace::set_options(child);
    if options < 0 { return options; }
    var registers: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let read = knix_ptrace::read_registers(child, arm64, registers);
    if read < 0 { return read; }
    let ip = if arm64 { ARM_INSTRUCTION } else { X86_INSTRUCTION };
    let sp = if arm64 { ARM_STACK } else { X86_STACK };
    let value = if arm64 { 0 } else { X86_RETURN };
    let expected_sp = if stack == 0 { saved[sp] } else { stack };
    if registers[ip] != saved[ip] || registers[sp] != expected_sp || registers[value] != 0 {
        return knix_linux_trace::ERR_PROTO;
    }
    // Preserve the kernel-created stack, TLS, and child result while restoring guest arguments.
    if arm64 {
        for i in 1..6 { registers[i] = saved[i]; }
    } else {
        for index in X86_ARGUMENTS { registers[index] = saved[index]; }
    }
    return knix_ptrace::write_registers(child, arm64, registers);
}

fn clone(pid: i32, arm64: bool, call: u64, args: const u64[:], stack: u64, deadline: i64, out: i64&) -> i32 {
    var saved: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let entered = enter(pid, arm64, call, args, deadline, saved);
    if entered < 0 { return entered; }
    var status: i32 = 0;
    let waited = advance(pid, deadline, status);
    if waited < 0 { return waited; }
    var child: u64 = 0;
    var info = knix_linux_trace::SyscallInfo {};
    var result: i32 = 0;
    if knix_linux_trace::stopped(status) && knix_linux_trace::trace_event(status) == knix_linux_trace::CLONE_STOP {
        let message = knix_ptrace::event_message(pid, child);
        if message < 0 { return message; }
        if child == 0 || child > 0x7fffffff { return knix_linux_trace::ERR_PROTO; }
        let prepared = prepare_child(child as i32, arm64, stack, saved[..], deadline);
        if prepared < 0 { return prepared; }
        result = syscall_stop(pid, arm64, deadline, info);
    } else {
        if !knix_linux_trace::is_syscall_stop(status) { return knix_linux_trace::ERR_PROTO; }
        result = knix_linux_trace::read_syscall(pid, arm64, info);
    }
    if result < 0 { return result; }
    if result != knix_linux_trace::SYSCALL_EXIT ||
       (if child != 0 { info.value != (child as i64) } else { info.value >= 0 }) {
        return knix_linux_trace::ERR_PROTO;
    }
    out = info.value;
    return knix_ptrace::write_registers(pid, arm64, saved);
}

fn exit_thread(pid: i32, arm64: bool, call: u64, code: i32, deadline: i64) -> i32 {
    let args: u64[6] = [code as! u64, 0, 0, 0, 0, 0];
    var saved: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let entered = enter(pid, arm64, call, args[..], deadline, saved);
    if entered < 0 { return entered; }
    var status: i32 = 0;
    let waited = advance(pid, deadline, status);
    if waited < 0 { return waited; }
    if !knix_linux_trace::stopped(status) || knix_linux_trace::trace_event(status) != knix_linux_trace::EXIT_STOP {
        return knix_linux_trace::ERR_PROTO;
    }
    let reaped = knix_linux_trace::reap_exit(pid, status);
    if reaped < 0 { return reaped; }
    return if (status & 127) == 0 && knix_linux_trace::stop_signal(status) == code { 0 }
           else { knix_linux_trace::ERR_PROTO };
}
