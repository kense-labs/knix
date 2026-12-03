import platform.native;

namespace knix_linux_trace;

extern fn knix_trace_resume(pid: i32, delivery: i32) -> i32;
extern fn knix_trace_continue(pid: i32) -> i32;
extern fn knix_trace_wait(pid: i32, deadline: i64, status: i32&) -> i32;
extern fn knix_trace_interrupt(group: i32, pid: i32) -> i32;
extern fn knix_trace_event_message(pid: i32, message: u64&) -> i32;
extern fn knix_trace_signal(pid: i32) -> i32;
extern fn knix_trace_set_syscall_number(pid: i32, number: i32) -> i32;
extern fn knix_trace_resume_syscall(pid: i32) -> i32;
extern fn knix_trace_syscall_info(pid: i32, info: SyscallInfo&) -> i32;

struct SyscallInfo {
    instruction: u64 = 0,
    number: u64 = 0,
    args: u64[6] = [0; 6],
    value: i64 = 0,
}

let ERR_INVAL: i32 = -22;
let ERR_SRCH: i32 = -3;
let ERR_PROTO: i32 = -71;
let ERR_TIMEDOUT: i32 = -110;
let SYSCALL_STOP: i32 = 5 | 0x80;
let SYSCALL_ENTRY: i32 = 1;
let SYSCALL_EXIT: i32 = 2;
let SIGNAL_STOP: i32 = 19;
let CLONE_STOP: u32 = 3;
let EXIT_STOP: u32 = 6;
let SIGNAL_SYS: u64 = 31;

fn stopped(status: i32) -> bool { return (status & 255) == 127; }
fn stop_signal(status: i32) -> i32 { return (status >> 8) & 255; }
fn trace_event(status: i32) -> u32 { return (status as! u32) >> 16; }

fn terminated(status: i32) -> bool { return (status & 127) != 127; }

fn is_syscall_stop(status: i32) -> bool { return stopped(status) && stop_signal(status) == SYSCALL_STOP; }

fn reap_exit(pid: i32, status: i32&) -> i32 {
    var message: u64 = 0;
    let result = knix_trace_event_message(pid, message);
    if result < 0 { return result; }
    status = message as! i32;
    return knix_trace_continue(pid);
}

fn exit_status(status: i32, frame: u64[:]) -> i32 {
    if !terminated(status) { return ERR_PROTO; }
    let signal = (status & 127) as u64;
    frame[0] = if signal == 0 { stop_signal(status) as u64 } else { 128 + signal };
    frame[1] = if signal == 0 { 0 } else { 1 };
    return 2;
}

fn next(group: i32, pid: i32, deadline: i64, frame: u64[:], delivery: i32, quantum_ms: i32,
        needs_syscall_exit: bool) -> i32 {
    if group <= 0 || pid <= 0 || frame.len != 7 || delivery < 0 || delivery > 64 || quantum_ms < 0 { return ERR_INVAL; }
    let now = knix_platform::knix_monotonic_ms();
    if now < 0 { return now as i32; }
    if now >= deadline { return ERR_TIMEDOUT; }
    let resumed = knix_trace_resume(pid, delivery);
    if resumed < 0 { return resumed; }

    var status: i32 = 0;
    let stop_at = if quantum_ms > 0 && quantum_ms < deadline - now { now + quantum_ms } else { deadline };
    var result = knix_trace_wait(pid, stop_at, status);
    if result == ERR_TIMEDOUT && stop_at < deadline {
        let interrupted = knix_trace_interrupt(group, pid);
        if interrupted < 0 && interrupted != ERR_SRCH { return interrupted; }
        result = knix_trace_wait(pid, deadline, status);
    }
    if result < 0 { return result; }
    if terminated(status) { return exit_status(status, frame); }
    if !stopped(status) {
        frame[0] = 125;
        return 3;
    }
    let event = trace_event(status);
    let signal_number = stop_signal(status);
    if event == EXIT_STOP {
        let reaped = reap_exit(pid, status);
        return if reaped < 0 { reaped } else { exit_status(status, frame) };
    }
    if signal_number != SYSCALL_STOP {
        frame[0] = 128 + (signal_number as u64);
        if event != 0 { return 3; }
        let signal = knix_trace_signal(pid);
        if signal == ERR_INVAL { return 3; }
        if signal < 0 { return signal; }
        if signal == 1 { return 5; }
        frame[0] = signal_number as u64;
        return 4;
    }

    var info = SyscallInfo {};
    result = knix_trace_syscall_info(pid, info);
    if result < 0 { return result; }
    if result != SYSCALL_ENTRY {
        frame[0] = 128 + SIGNAL_SYS;
        return 3;
    }
    frame[0] = info.number;
    for i in info.args.len { frame[i + 1] = info.args[i]; }
    if !needs_syscall_exit { return 1; }

    // AArch64 suppresses the kernel call at entry and reports the frame after its exit stop.
    result = knix_trace_set_syscall_number(pid, -1);
    if result < 0 { return result; }
    result = knix_trace_resume_syscall(pid);
    if result < 0 { return result; }
    result = knix_trace_wait(pid, deadline, status);
    if result < 0 { return result; }
    if terminated(status) { return exit_status(status, frame); }
    if !is_syscall_stop(status) { return ERR_PROTO; }
    result = knix_trace_syscall_info(pid, info);
    if result < 0 { return result; }
    return if result == SYSCALL_EXIT { 1 } else { ERR_PROTO };
}
