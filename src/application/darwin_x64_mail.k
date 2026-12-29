import shim.elf64;
import shim.linux_clock;
import domain.execution.signal_mask;
import platform.darwin_x64;
import platform.darwin_runtime;

namespace knix_darwin_x64_mail;
namespace mem = knix_execution;
namespace rt = knix_darwin_rt;
namespace host = knix_darwin_x64;

// One record per process in this invocation, inaccessible to the guest.
// The low word is the PID, the high word a mask of standard Linux signals.
// Queuing and removal are conditional on the PID still owning the record.
// A guest-supplied PID is never passed to a host signal operation.
let LIMIT: i64 = 64;
let RESERVED: u64 = 0xffffffff;

struct Inbox {
    base: u64 = 0,
    current: u64 = 0,
    shared: bool = false,
    notified: i32 = 0,
}

fn initialize(box: Inbox&, storage: u64) {
    box.base = storage;
    box.current = storage;
    let _ = host::compare_exchange(storage,0,1);
}

fn reserve(box: const Inbox&) -> u64 {
    for i in LIMIT {
        let record = box.base + (i as u64)*8;
        if host::compare_exchange(record,0,RESERVED) == 0 { return record; }
    }
    return 0;
}

fn publish(record: u64, pid: i32) {
    // Either side of fork can run first. Never clear a signal that arrived
    // after the other side published the PID.
    let _ = host::compare_exchange(record,RESERVED,pid as u64);
}

fn reap(box: const Inbox&, pid: i32) {
    for i in LIMIT {
        let record = box.base + (i as u64)*8;
        var old = host::load_word(record);
        while (old & 0xffffffff) == (pid as u64) {
            // Keep the slot reserved until both wait fields have been
            // cleared. Another fork can claim a free record immediately.
            let prior = host::compare_exchange(record,old,RESERVED);
            if prior == old {
                let _ = host::compare_exchange(record+512,host::load_word(record+512),0);
                let _ = host::compare_exchange(record+1024,host::load_word(record+1024),0);
                publish(record,0);
                return;
            }
            old = prior;
        }
    }
}

fn send(box: const Inbox&, pid: i32, signal: u64) -> i64 {
    if pid <= 0 { return -38; }
    if signal > 64 { return -22; }
    if signal > 31 { return -38; }
    for i in LIMIT {
        let record = box.base + (i as u64)*8;
        var old = host::load_word(record);
        while (old & 0xffffffff) == (pid as u64) {
            if signal == 0 { return 0; }
            let next = old | (mem::signal_bit(signal as i32) << 32);
            let prior = host::compare_exchange(record,old,next);
            if prior == old { return 0; }
            old = prior;
        }
    }
    return -3;
}

fn drain(box: const Inbox&, state: mem::SignalState&, actions: const mem::SignalActions&) {
    if !box.shared { return; }
    var old = host::load_word(box.current);
    while old >> 32 != 0 {
        let prior = host::compare_exchange(box.current,old,old & 0xffffffff);
        if prior != old { old = prior; continue; }
        for i in 31 {
            if ((old >> (32+i)) & 1) != 0 {
                let _ = mem::enqueue_signal(state,actions,mem::PendingSignal {number: (i+1) as i32,process_directed: true});
            }
        }
        break;
    }
}

// Observe the kernel exit event without consuming wait4 status. Publishing
// SIGCHLD before the child actually exits races waitpid(..., WNOHANG).
fn check_child(box: Inbox&, state: mem::SignalState&, actions: const mem::SignalActions&) {
    if !box.shared || (actions.handlers[17] <= 1 && (state.blocked & mem::signal_bit(17)) == 0) { return; }
    var info: i32[32] = [0;32];
    // P_ALL, WNOHANG | WEXITED | WNOWAIT. Darwin siginfo_t stores pid in word 3.
    if host::child_event(0,0,info,0x25) != 0 || info[3] <= 0 || info[3] == box.notified { return; }
    box.notified = info[3];
    let _ = mem::enqueue_signal(state,actions,mem::PendingSignal {
        number: 17, code: info[2] as! u32, sender: info[3], status: info[5] as! u32, process_directed: true
    });
}

// A single-threaded carrier can block in a process-shared futex. Match the
// inherited guest address across fork. Two further arrays in the quota page
// contain the wait address and bitset for each of the 64 process slots.
fn wake(box: const Inbox&, address: u64, bits: u32, limit: i64) -> i64 {
    var count: i64 = 0;
    for i in LIMIT {
        if count >= limit { break; }
        let word = box.base + (i as u64)*8 + 512;
        if host::load_word(word) == address && (host::load_word(word+512) & bits) != 0 &&
           host::compare_exchange(word,address,0) == address { count += 1; }
    }
    return count;
}

fn wait(box: const Inbox&, state: mem::SignalState&, actions: const mem::SignalActions&,
        address: u64, native: u64, bits: u32, expected: u64, timeout_ns: i64) -> i64 {
    let slot = box.current+512;
    let _ = host::compare_exchange(slot+512,host::load_word(slot+512),bits);
    if host::compare_exchange(slot,0,address) != 0 { return -11; }
    defer { let _ = host::compare_exchange(slot,address,0); }
    // Check again after publishing, closing the race with the waker.
    var bytes: u8[4] = [0;4];
    let _ = rt::knix_darwin_read_mem(bytes[0],native,4);
    if knix_elf::le32(bytes[..],0) != (expected & 0xffffffff) { return -11; }
    let start = rt::monotonic_ms();
    let timeout = if timeout_ns < 0 {-1} else {knix_linux_clock::ceil_milliseconds(timeout_ns)};
    while host::load_word(slot) != 0 {
        drain(box,state,actions);
        if (mem::pending_mask(state) & ~state.blocked) != 0 { return -4; }
        if timeout >= 0 && rt::monotonic_ms()-start >= timeout {
            return if host::compare_exchange(slot,address,0) == address {-110} else {0};
        }
        let pause = rt::DarwinTimespec {nsec: 1000000};
        let _ = rt::sys_nanosleep(pause,0);
    }
    return 0;
}
