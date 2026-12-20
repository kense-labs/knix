import std;
import os;
import platform.host_file;
import platform.linux_audit;
import platform.linux_file;
import platform.linux_host_signal;
import platform.linux_kernel;
import platform.linux_ptrace;
import platform.linux_signal;
import platform.native;

namespace knix_linux_trace;

// Linux ptrace_syscall_info through the final syscall entry argument.
struct PtraceSyscallRecord {
    operation: u8 = 0,
    pad 3,
    architecture: u32 = 0,
    instruction: u64 = 0,
    stack_pointer: u64 = 0,
    payload: u64[7] = [0; 7],
}

struct SyscallInfo {
    instruction: u64 = 0,
    number: u64 = 0,
    args: u64[6] = [0; 6],
    value: i64 = 0,
}

let ERR_INVAL: i32 = -22;
let ERR_IO: i32 = -5;
let ERR_SRCH: i32 = -3;
let ERR_INTR: i32 = -4;
let ERR_AGAIN: i32 = -11;
let ERR_PROTO: i32 = -71;
let ERR_TIMEDOUT: i32 = -110;
let SYSCALL_STOP: i32 = 5 | 0x80;
let SYSCALL_ENTRY: i32 = 1;
let SYSCALL_EXIT: i32 = 2;
let ENTRY_BYTES: i64 = 80;
let EXIT_VALUE_BYTES: i64 = 32;
let CLONE_STOP: u32 = 3;
let EXIT_STOP: u32 = 6;
let SIGNAL_SYS: u64 = 31;
let WAIT_PAUSE_NS: i64 = 1000000;
let WAIT_ALL_THREADS: u64 = 0x40000000;
let WAIT_NONBLOCKING: u64 = 1;
let SIGCHLD: i32 = 17;
let SIGCHLD_MASK: u64 = 1 << (SIGCHLD - 1);
let SIGALRM: i32 = 14;
let SIGALRM_MASK: u64 = 1 << (SIGALRM - 1);
let SA_RESTORER: u64 = 0x04000000;
let SUPPRESS_CHILD_STOPS: u64 = 1 | 2; // SA_NOCLDSTOP | SA_NOCLDWAIT.

var g_session_notifications: bool = false;
var g_alarm_armed: bool = false;
var g_alarm_deadline: i64 = 0;
var g_previous_alarm: knix_linux_host_signal::Action = knix_linux_host_signal::Action {};
var g_arm64_sysemu: bool = true;

fn using_arm64_sysemu() -> bool {
    return g_arm64_sysemu;
}

fn stopped(status: i32) -> bool { return (status & 255) == 127; }
fn stop_signal(status: i32) -> i32 { return (status >> 8) & 255; }
fn trace_event(status: i32) -> u32 { return (status as! u32) >> 16; }

fn terminated(status: i32) -> bool { return (status & 127) != 127; }

fn is_syscall_stop(status: i32) -> bool { return stopped(status) && stop_signal(status) == SYSCALL_STOP; }

fn continue_task(pid: i32) -> i32 { return knix_ptrace::resume(pid, knix_ptrace::CONT, 0); }

fn resume_syscall(pid: i32) -> i32 { return knix_ptrace::resume(pid, knix_ptrace::SYSCALL, 0); }

fn decode_syscall(size: i64, architecture: u32, record: const PtraceSyscallRecord&, info: SyscallInfo&) -> i32 {
    if size < 0 { return size as i32; }
    if size < EXIT_VALUE_BYTES || record.architecture != architecture { return 0; }
    if record.operation == SYSCALL_ENTRY && size >= ENTRY_BYTES {
        info = SyscallInfo { instruction: record.instruction, number: record.payload[0] };
        for i in info.args.len { info.args[i] = record.payload[i + 1]; }
        return SYSCALL_ENTRY;
    }
    if record.operation == SYSCALL_EXIT {
        info = SyscallInfo { value: record.payload[0] as! i64 };
        return SYSCALL_EXIT;
    }
    return 0;
}

fn read_syscall(pid: i32, arm64: bool, info: SyscallInfo&) -> i32 {
    var record: PtraceSyscallRecord[1] = [PtraceSyscallRecord {}];
    let data = bytes_of(record);
    let size = knix_ptrace::with_data(knix_ptrace::GET_SYSCALL_INFO, pid, data.len as u64, data);
    let architecture = if arm64 { knix_linux_audit::AARCH64 } else { knix_linux_audit::X86_64 };
    return decode_syscall(size, architecture, record[0], info);
}

fn block_child_notifications() -> bool {
    var disposition: knix_linux_host_signal::Action[1] = [knix_linux_host_signal::Action {}];
    let action_address = knix_linux_kernel::buffer_address(bytes_of(disposition));
    if knix_linux_host_signal::action(SIGCHLD, 0, action_address) < 0 || disposition[0].handler != 0 ||
       (disposition[0].flags & SUPPRESS_CHILD_STOPS) != 0 { return false; }

    let mask: u64[1] = [SIGCHLD_MASK];
    var previous: u64[1] = [0];
    let mask_address = knix_linux_kernel::buffer_address(bytes_of(mask));
    let previous_address = knix_linux_kernel::buffer_address(bytes_of(previous));
    return knix_linux_host_signal::change_mask(knix_linux_host_signal::BLOCK, mask_address, previous_address) == 0 &&
           (previous[0] & SIGCHLD_MASK) == 0;
}

fn set_real_timer(delay_ms: i64, interval_us: i64) -> i64 {
    let sec = delay_ms / 1000;
    let usec = (delay_ms % 1000) * 1000;
    let value: i64[4] = [0, interval_us, sec, usec];
    let address = knix_linux_kernel::buffer_address(bytes_of(value));
    return knix_linux_kernel::invoke(knix_linux_kernel::number(38, 103), 0, address, 0);
}

fn begin_child_notifications(deadline: i64 = 0) -> bool {
    g_session_notifications = block_child_notifications();
    g_alarm_armed = false;
    g_alarm_deadline = 0;
    if deadline > 0 {
        let now = knix_platform::knix_monotonic_ms();
        if now >= 0 {
            let x86 = knix_linux_kernel::machine() == knix_linux_kernel::X86_64;
            let next: knix_linux_host_signal::Action[1] = [knix_linux_host_signal::Action {
                handler: knix_linux_kernel::alarm_handler_addr(),
                flags: if x86 { SA_RESTORER } else { 0 },
                restorer: if x86 { knix_linux_kernel::sigreturn_addr() } else { 0 },
            }];
            var prev: knix_linux_host_signal::Action[1] = [knix_linux_host_signal::Action {}];
            if knix_linux_host_signal::action(SIGALRM, knix_linux_kernel::buffer_address(bytes_of(next)),
                                              knix_linux_kernel::buffer_address(bytes_of(prev))) == 0 {
                let unmask: u64[1] = [SIGALRM_MASK];
                knix_linux_host_signal::change_mask(knix_linux_host_signal::UNBLOCK,
                                                    knix_linux_kernel::buffer_address(bytes_of(unmask)));
                let delay = min(max(1, deadline - now), 2_592_000_000);
                if set_real_timer(delay, 10000) == 0 {
                    g_previous_alarm = prev[0];
                    g_alarm_deadline = deadline;
                    g_alarm_armed = true;
                } else {
                    knix_linux_host_signal::action(SIGALRM, knix_linux_kernel::buffer_address(bytes_of(prev)));
                }
            }
        }
    }
    return g_session_notifications;
}

fn end_child_notifications(active: bool) {
    if g_alarm_armed {
        set_real_timer(0, 0);
        let prev: knix_linux_host_signal::Action[1] = [g_previous_alarm];
        knix_linux_host_signal::action(SIGALRM, knix_linux_kernel::buffer_address(bytes_of(prev)));
        g_alarm_armed = false;
        g_alarm_deadline = 0;
    }
    if !active { return; }
    g_session_notifications = false;
    pause(true, 0);
    let mask: u64[1] = [SIGCHLD_MASK];
    let address = knix_linux_kernel::buffer_address(bytes_of(mask));
    knix_linux_host_signal::change_mask(knix_linux_host_signal::UNBLOCK, address);
}

fn wait(pid: i32, deadline: i64, status: i32&, slice_end_ns: i64 = 0,
        session_notifications: bool = false, now_ms: i64 = -1) -> i32 {
    // Block SIGCHLD before the first check so an intervening stop stays observable.
    let session = session_notifications || g_session_notifications;
    let blocked_here = if session { false } else { block_child_notifications() };
    let result = wait_until(pid, deadline, status, session || blocked_here, slice_end_ns, now_ms);
    if blocked_here {
        let mask: u64[1] = [SIGCHLD_MASK];
        let address = knix_linux_kernel::buffer_address(bytes_of(mask));
        let restored = knix_linux_host_signal::change_mask(knix_linux_host_signal::UNBLOCK, address);
        if result == 0 && restored < 0 { return restored; }
    }
    return result;
}

fn observe(pid: i32, blocking: i32, status: i32&) -> i32 {
    var result: i32[1] = [0];
    let address = knix_linux_kernel::buffer_address(bytes_of(result));
    let options = WAIT_ALL_THREADS | (if blocking != 0 { 0 } else { WAIT_NONBLOCKING });
    let observed = knix_linux_kernel::invoke(knix_linux_kernel::number(61, 260), pid as! u64, address, options) as i32;
    if observed > 0 { status = result[0]; }
    return observed;
}

fn pause(notifications: bool, duration_ns: i64) -> i64 {
    let interval: i64[2] = [0, duration_ns];
    let duration = knix_linux_kernel::buffer_address(bytes_of(interval));
    if !notifications { return knix_linux_kernel::invoke(knix_linux_kernel::number(35, 101), duration); }

    let mask: u64[1] = [SIGCHLD_MASK];
    let address = knix_linux_kernel::buffer_address(bytes_of(mask));
    return knix_linux_kernel::invoke(knix_linux_kernel::number(128, 137), address, 0, duration,
                                     knix_linux_host_signal::MASK_BYTES);
}

fn wait_until(pid: i32, deadline: i64, status: i32&, notifications: bool, slice_end_ns: i64,
              now_ms: i64 = -1) -> i32 {
    if g_alarm_armed && slice_end_ns == 0 && deadline == g_alarm_deadline {
        while true {
            let observed = observe(pid, 1, status);
            if observed == pid { return 0; }
            if observed < 0 && observed != ERR_INTR { return observed; }
            let current = knix_platform::knix_monotonic_ms();
            if current < 0 { return current as i32; }
            if current >= deadline { return ERR_TIMEDOUT; }
        }
    }
    var mode = notifications;
    var current_ms = now_ms;
    var observed = observe(pid, 0, status);
    while observed != pid {
        if observed < 0 && observed != ERR_INTR { return observed; }
        if current_ms < 0 {
            current_ms = knix_platform::knix_monotonic_ms();
            if current_ms < 0 { return current_ms as i32; }
        }
        if current_ms >= deadline { return ERR_TIMEDOUT; }
        var duration = WAIT_PAUSE_NS;
        if slice_end_ns != 0 {
            let left = slice_end_ns - clock_ns();
            if left <= 0 { return ERR_TIMEDOUT; }
            if left < duration { duration = left; }
        }
        // Recheck periodically if Linux delivers SIGCHLD to another host thread.
        let waited = pause(mode, duration);
        if waited < 0 && waited != ERR_AGAIN && waited != ERR_INTR { mode = false; }
        current_ms = -1;
        observed = observe(pid, 0, status);
    }
    return 0;
}

fn observe_retry(pid: i32, blocking: i32, status: i32&) -> i32 {
    var observed = observe(pid, blocking, status);
    while observed == ERR_INTR { observed = observe(pid, blocking, status); }
    return observed;
}

fn drain(pid: i32) {
    var status: i32 = 0;
    var observed = observe_retry(pid, 1, status);
    while observed > 0 {
        if stopped(status) { continue_task(observed); }
        observed = observe_retry(pid, 1, status);
    }
}

fn stop_task(pid: i32) {
    if pid <= 0 { return; }
    var status: i32 = 0;
    let observed = observe_retry(pid, 0, status);
    if observed == 0 || (observed == pid && stopped(status)) {
        knix_linux_signal::send(pid, 0, knix_linux_signal::KILL);
        if observed == pid { continue_task(pid); }
    }
    drain(pid);
}

fn stop(pid: i32) {
    if pid <= 0 { return; }
    var status: i32 = 0;
    let observed = observe_retry(pid, 0, status);
    if observed == 0 || (observed == pid && stopped(status)) {
        knix_linux_signal::send(pid, 0, knix_linux_signal::KILL);
        if observed == pid { continue_task(pid); }
    }
    drain(-pid);
    drain(pid);
}

fn reap_exit(pid: i32, status: i32&) -> i32 {
    var message: u64 = 0;
    let result = knix_ptrace::event_message(pid, message);
    if result < 0 { return result; }
    status = message as! i32;
    return continue_task(pid);
}

fn exit_status(status: i32, frame: u64[:]) -> i32 {
    if !terminated(status) { return ERR_PROTO; }
    let signal = (status & 127) as u64;
    frame[0] = if signal == 0 { stop_signal(status) as u64 } else { 128 + signal };
    frame[1] = if signal == 0 { 0 } else { 1 };
    return 2;
}

fn open_task_runtime(pid: i32) -> i32 {
    var path: u8[..32] = [];
    format(path, "/proc/");
    format(path, pid);
    format(path, "/schedstat");
    path.push(0);
    return knix_linux_file::open(path[..], knix_linux_kernel::CLOSE_ON_EXEC);
}

fn task_runtime(fd: i32) -> i64 {
    if fd < 0 { return -1; }
    var data: u8[32] = [0; 32];
    let count = knix_linux_file::read_at(fd, data[..], 0);
    if count < 2 { return -1; }
    var value: i64 = 0;
    for index in count {
        let byte = data[index];
        if byte == ' ' && index > 0 { return value; }
        if byte < '0' || byte > '9' { break; }
        let digit: i64 = byte - '0';
        if value > (0x7fffffffffffffff - digit) / 10 { break; }
        value = value * 10 + digit;
    }
    return -1;
}

fn close_task_runtime(fd: i32) {
    if fd >= 0 { knix_host_file::close(fd); }
}

fn read_thread_cpu_ns(host_pid: i32, tid: i32) -> u64 {
    if host_pid <= 0 || tid <= 0 { return 0; }
    var path: u8[..48] = [];
    format(path, "/proc/");
    format(path, host_pid);
    format(path, "/task/");
    format(path, tid);
    format(path, "/schedstat");
    path.push(0);
    var fd = knix_linux_file::open(path[..], knix_linux_kernel::CLOSE_ON_EXEC);
    if fd < 0 { fd = open_task_runtime(tid); }
    if fd < 0 { return 0; }
    let ns = task_runtime(fd);
    close_task_runtime(fd);
    return if ns > 0 { ns as u64 } else { 0 };
}

fn next(group: i32, pid: i32, deadline: i64, frame: u64[:], delivery: i32, quantum_ms: i32,
        arm64: bool, slice_ns: i64 = 0, session_notifications: bool = false, now_ms: i64 = -1) -> i32 {
    if group <= 0 || pid <= 0 || frame.len != 7 || delivery < 0 ||
       delivery > knix_linux_signal::SIGNALS || quantum_ms < 0 { return ERR_INVAL; }
    let now = if now_ms >= 0 { now_ms } else { knix_platform::knix_monotonic_ms() };
    if now < 0 { return now as i32; }
    if now >= deadline { return ERR_TIMEDOUT; }
    let use_sysemu = !arm64 || g_arm64_sysemu;
    var operation = if use_sysemu { knix_ptrace::SYSEMU } else { knix_ptrace::SYSCALL };
    let slice_end_ns = if slice_ns > 0 { clock_ns() + slice_ns } else { 0 };
    var resumed = knix_ptrace::resume(pid, operation, delivery as u64);
    if resumed == ERR_IO && arm64 && g_arm64_sysemu {
        g_arm64_sysemu = false;
        operation = knix_ptrace::SYSCALL;
        resumed = knix_ptrace::resume(pid, operation, delivery as u64);
    }
    if resumed < 0 { return resumed; }

    var status: i32 = 0;
    let stop_at = if quantum_ms > 0 && quantum_ms < deadline - now { now + quantum_ms } else { deadline };
    var result = wait(pid, stop_at, status, slice_end_ns, session_notifications, now);
    if result == ERR_TIMEDOUT && (stop_at < deadline ||
       (slice_end_ns != 0 && knix_platform::knix_monotonic_ms() < deadline)) {
        let interrupted = knix_linux_signal::send(group, pid, knix_linux_signal::STOP);
        if interrupted < 0 && interrupted != ERR_SRCH { return interrupted; }
        result = wait(pid, deadline, status, 0, session_notifications);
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
        let signal = knix_linux_signal::prepare_delivery(pid);
        if signal == ERR_INVAL { return 3; }
        if signal < 0 { return signal; }
        if signal == 1 { return 5; }
        frame[0] = signal_number as u64;
        return 4;
    }

    var info = SyscallInfo {};
    result = read_syscall(pid, arm64, info);
    if result < 0 { return result; }
    if result != SYSCALL_ENTRY {
        frame[0] = 128 + SIGNAL_SYS;
        return 3;
    }
    frame[0] = info.number;
    for i in info.args.len { frame[i + 1] = info.args[i]; }
    if operation == knix_ptrace::SYSEMU { return 1; }

    // Legacy pre-5.3 AArch64 fallback suppresses the kernel call at entry and waits for exit.
    result = knix_ptrace::set_syscall_number(pid, -1);
    if result < 0 { return result; }
    result = resume_syscall(pid);
    if result < 0 { return result; }
    result = wait(pid, deadline, status, 0, session_notifications, now);
    if result < 0 { return result; }
    if terminated(status) { return exit_status(status, frame); }
    if !is_syscall_stop(status) { return ERR_PROTO; }
    result = read_syscall(pid, arm64, info);
    if result < 0 { return result; }
    return if result == SYSCALL_EXIT { 1 } else { ERR_PROTO };
}
