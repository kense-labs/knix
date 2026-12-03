import platform.native;

namespace knix_linux_trace;

extern fn knix_trace_resume(pid: i32, delivery: i32) -> i32;
extern fn knix_trace_continue(pid: i32) -> i32;
extern fn knix_trace_observe(pid: i32, blocking: i32, status: i32&) -> i32;
extern fn knix_trace_begin_wait() -> i32;
extern fn knix_trace_end_wait() -> i32;
extern fn knix_trace_pause(notifications: i32, nanoseconds: i64) -> i32;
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
let ERR_INTR: i32 = -4;
let ERR_AGAIN: i32 = -11;
let ERR_PROTO: i32 = -71;
let ERR_TIMEDOUT: i32 = -110;
let SYSCALL_STOP: i32 = 5 | 0x80;
let SYSCALL_ENTRY: i32 = 1;
let SYSCALL_EXIT: i32 = 2;
let SIGNAL_STOP: i32 = 19;
let SIGNAL_KILL: i32 = 9;
let CLONE_STOP: u32 = 3;
let EXIT_STOP: u32 = 6;
let SIGNAL_SYS: u64 = 31;
let WAIT_PAUSE_NS: i64 = 1000000;

fn stopped(status: i32) -> bool { return (status & 255) == 127; }
fn stop_signal(status: i32) -> i32 { return (status >> 8) & 255; }
fn trace_event(status: i32) -> u32 { return (status as! u32) >> 16; }

fn terminated(status: i32) -> bool { return (status & 127) != 127; }

fn is_syscall_stop(status: i32) -> bool { return stopped(status) && stop_signal(status) == SYSCALL_STOP; }

fn wait(pid: i32, deadline: i64, status: i32&) -> i32 {
    // Block SIGCHLD before the first check so an intervening stop stays observable.
    let blocked_here = knix_trace_begin_wait();
    let result = wait_until(pid, deadline, status, blocked_here);
    if blocked_here != 0 {
        let restored = knix_trace_end_wait();
        if result == 0 && restored < 0 { return restored; }
    }
    return result;
}

fn wait_until(pid: i32, deadline: i64, status: i32&, notifications: i32) -> i32 {
    var mode = notifications;
    var observed = knix_trace_observe(pid, 0, status);
    while observed != pid {
        if observed < 0 && observed != ERR_INTR { return observed; }
        let now = knix_platform::knix_monotonic_ms();
        if now < 0 { return now as i32; }
        if now >= deadline { return ERR_TIMEDOUT; }
        // Recheck periodically if Linux delivers SIGCHLD to another host thread.
        let pause = knix_trace_pause(mode, WAIT_PAUSE_NS);
        if pause < 0 && pause != ERR_AGAIN && pause != ERR_INTR { mode = 0; }
        observed = knix_trace_observe(pid, 0, status);
    }
    return 0;
}

fn observe_retry(pid: i32, blocking: i32, status: i32&) -> i32 {
    var observed = knix_trace_observe(pid, blocking, status);
    while observed == ERR_INTR { observed = knix_trace_observe(pid, blocking, status); }
    return observed;
}

fn drain(pid: i32) {
    var status: i32 = 0;
    var observed = observe_retry(pid, 1, status);
    while observed > 0 {
        if stopped(status) { knix_trace_continue(observed); }
        observed = observe_retry(pid, 1, status);
    }
}

fn stop(pid: i32) {
    if pid <= 0 { return; }
    var status: i32 = 0;
    let observed = observe_retry(pid, 0, status);
    if observed == 0 || (observed == pid && stopped(status)) {
        knix_platform::knix_native_signal(pid, 0, SIGNAL_KILL);
        if observed == pid { knix_trace_continue(pid); }
    }
    drain(-pid);
    drain(pid);
}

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
    var result = wait(pid, stop_at, status);
    if result == ERR_TIMEDOUT && stop_at < deadline {
        let interrupted = knix_trace_interrupt(group, pid);
        if interrupted < 0 && interrupted != ERR_SRCH { return interrupted; }
        result = wait(pid, deadline, status);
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
    result = wait(pid, deadline, status);
    if result < 0 { return result; }
    if terminated(status) { return exit_status(status, frame); }
    if !is_syscall_stop(status) { return ERR_PROTO; }
    result = knix_trace_syscall_info(pid, info);
    if result < 0 { return result; }
    return if result == SYSCALL_EXIT { 1 } else { ERR_PROTO };
}
