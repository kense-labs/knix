import os;
import platform.native;

namespace knix_linux_signal;

let STOP: i32 = 19;
let KILL: i32 = 9;
let SI_USER: i32 = 0;
let SI_QUEUE: i32 = -1;
let SI_TKILL: i32 = -6;
let SIGNALS: i32 = 64;
let PENDING_BATCH: i64 = 32;
let PENDING_BATCHES: i64 = 8;
let PEEK_SHARED: u32 = 1;
let ERR_INVAL: i32 = -22;
let ERR_PROTO: i32 = -71;

// Linux siginfo_t layout for x86-64 and AArch64, checked by the native bindings.
// The union words are interpreted as sender data only for sender-origin codes.
struct Info {
    number: i32 = 0,
    errno_value: i32 = 0,
    code: i32 = 0,
    padding: i32 = 0,
    sender: i32 = 0,
    uid: u32 = 0,
    payload: u64 = 0,
    tail: u64[12] = [0; 12],
}

struct PeekRequest {
    offset: u64 = 0,
    flags: u32 = 0,
    count: i32 = 0,
}

enum Delivery { Ordinary, SchedulingStop, Projected }

extern fn knix_trace_read_signal(pid: i32, info: Info&) -> i32;
extern fn knix_trace_write_signal(pid: i32, info: const Info&) -> i32;
extern fn knix_trace_peek_signals(pid: i32, request: const PeekRequest&, signals: Info[PENDING_BATCH]&) -> i64;
extern fn knix_host_signal_process(pid: i32, number: i32) -> i32;
extern fn knix_host_signal_thread(group: i32, thread: i32, number: i32) -> i32;

fn scheduling_stop(info: const Info&, controller: i32) -> bool {
    return info.number == STOP && info.code == SI_TKILL && info.sender == controller;
}

fn project_delivery(info: Info&, controller: i32) -> Delivery {
    if scheduling_stop(info, controller) { return .SchedulingStop; }
    if info.code != SI_USER && info.code != SI_TKILL && info.code != SI_QUEUE { return .Ordinary; }
    let internal = info.sender == controller;
    info.sender = if internal { 1 } else { 0 };
    info.uid = if internal { 1000 } else { 0 };
    if !internal && info.code == SI_QUEUE { info.payload = 0; }
    return .Projected;
}

fn prepare_delivery(pid: i32) -> i32 {
    var info = Info {};
    let status = knix_trace_read_signal(pid, info);
    if status < 0 { return status; }
    let delivery = project_delivery(info, getpid());
    if delivery == .SchedulingStop { return 1; }
    return if delivery == .Projected { knix_trace_write_signal(pid, info) } else { 0 };
}

fn is_interrupt(pid: i32) -> bool {
    var info = Info {};
    return knix_trace_read_signal(pid, info) == 0 && scheduling_stop(info, getpid());
}

fn pending(thread: i32, shared: i32, out: u64&) -> i32 {
    var blocked: u64 = 0;
    let status = knix_platform::knix_native_get_mask(thread, blocked);
    if status < 0 { return status; }
    let controller = getpid();
    var signals: Info[PENDING_BATCH] = [Info {}; PENDING_BATCH];
    out = 0;
    // Bound the scan across the combined standard and realtime queue.
    for batch in PENDING_BATCHES {
        let request = PeekRequest {
            offset: (batch * PENDING_BATCH) as u64,
            flags: if shared != 0 { PEEK_SHARED } else { 0 },
            count: PENDING_BATCH as i32,
        };
        let count = knix_trace_peek_signals(thread, request, signals);
        if count < 0 { return count as i32; }
        if count > PENDING_BATCH { return ERR_PROTO; }
        for info in signals[..count] {
            let number = info.number;
            if number >= 1 && number <= SIGNALS && !scheduling_stop(info, controller) {
                out |= (1 as u64) << (number - 1);
            }
        }
        if count < PENDING_BATCH { break; }
    }
    out &= ~blocked;
    return 0;
}

fn send(pid: i32, thread: i32, number: i32) -> i32 {
    if pid <= 0 || thread < 0 || number < 0 || number > SIGNALS { return ERR_INVAL; }
    return if thread == 0 { knix_host_signal_process(pid, number) }
           else { knix_host_signal_thread(pid, thread, number) };
}
