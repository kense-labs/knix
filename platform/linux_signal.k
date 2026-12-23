import os;
import platform.linux_kernel;
import platform.linux_ptrace;

namespace knix_linux_signal;

let TRAP: i32 = 5;
let STOP: i32 = 19;
let KILL: i32 = 9;
let SI_USER: i32 = 0;
let SI_QUEUE: i32 = -1;
let SI_TKILL: i32 = -6;
let SI_KERNEL: i32 = 128;
let TRAP_BRKPT: i32 = 1;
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

fn scheduling_stop(info: const Info&, controller: i32) -> bool {
    return info.number == STOP && info.code == SI_TKILL && info.sender == controller;
}

fn bootstrap_trap(info: const Info&, arm64: bool) -> bool {
    // Linux reports an AArch64 BRK as TRAP_BRKPT and an x86-64 INT3 as SI_KERNEL.
    let code = if arm64 { TRAP_BRKPT } else { SI_KERNEL };
    return info.number == TRAP && info.code == code;
}

fn read_info(pid: i32, info: Info[1]&) -> i64 {
    return knix_ptrace::with_data(knix_ptrace::GETSIGINFO, pid, 0, bytes_of(info));
}

fn set_info(pid: i32, raw_info: const u8[:]) -> i32 {
    if raw_info.len != 128 { return ERR_INVAL; }
    var copy: u8[128] = [0; 128];
    for i in 128 { copy[i] = raw_info[i]; }
    return knix_ptrace::with_data(knix_ptrace::SETSIGINFO, pid, 0, copy[..]) as i32;
}

fn is_bootstrap_trap(pid: i32, arm64: bool) -> bool {
    var info: Info[1] = [Info {}];
    return read_info(pid, info) == 0 && bootstrap_trap(info[0], arm64);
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
    var info: Info[1] = [Info {}];
    let status = read_info(pid, info);
    if status < 0 { return status as i32; }
    let delivery = project_delivery(info[0], getpid());
    if delivery == .SchedulingStop { return 1; }
    return if delivery == .Projected {
        knix_ptrace::with_data(knix_ptrace::SETSIGINFO, pid, 0, bytes_of(info)) as i32
    } else { 0 };
}

fn is_interrupt(pid: i32) -> bool {
    var info: Info[1] = [Info {}];
    return read_info(pid, info) == 0 && scheduling_stop(info[0], getpid());
}

fn pending(thread: i32, shared: i32, out: u64&) -> i32 {
    var blocked: u64 = 0;
    let status = knix_ptrace::get_mask(thread, blocked);
    if status < 0 { return status; }
    let controller = getpid();
    var signals: Info[PENDING_BATCH] = [Info {}; PENDING_BATCH];
    out = 0;
    // Bound the scan across the combined standard and realtime queue.
    for batch in PENDING_BATCHES {
        let request: PeekRequest[1] = [PeekRequest {
            offset: (batch * PENDING_BATCH) as u64,
            flags: if shared != 0 { PEEK_SHARED } else { 0 },
            count: PENDING_BATCH as i32,
        }];
        let address = knix_linux_kernel::buffer_address(bytes_of(request));
        let count = knix_ptrace::with_data(knix_ptrace::PEEKSIGINFO, thread, address, bytes_of(signals));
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
    return if thread == 0 {
        knix_linux_kernel::invoke(knix_linux_kernel::number(62, 129), pid as u64, number as u64) as i32
    } else {
        knix_linux_kernel::invoke(knix_linux_kernel::number(234, 131), pid as u64, thread as u64, number as u64) as i32
    };
}
