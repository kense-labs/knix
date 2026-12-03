import application.guest_memory;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import platform.native;
import shim.linux_x86_64.syscall;

namespace knix_threads;

let SHARED: u64 = 0x50f00;
let SET_TLS: u64 = 0x80000;
let PARENT_SET: u64 = 0x100000;
let CHILD_CLEAR: u64 = 0x200000;
let DETACHED: u64 = 0x400000;
let CHILD_SET: u64 = 0x01000000;

fn clone(group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
          frame: const u64[:], deadline: i64) -> i64, i32 {
    let flags = frame[1];
    let parent_tid = frame[3];
    let child_tid = frame[4];
    let tls = frame[5];
    let validated = validate_clone(memory, frame);
    if validated < 0 { return validated, 0; }

    let location = knix_execution::free_thread(group);
    if location < 0 { return knix_abi::ERR_AGAIN, 0; }
    let caller = group.entries[slot].kernel_id;
    var native: i64 = 0;
    let status = knix_platform::knix_native_clone(caller, flags & (SHARED | SET_TLS),
                                                   frame[2], tls, deadline, native);
    if status < 0 { return 0, status; }
    if native < 0 { return native, 0; }

    return publish_clone(group, location, caller, native as i32, flags, parent_tid, child_tid);
}

fn validate_clone(memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> i64 {
    let flags = frame[1];
    if (flags & SHARED) != SHARED ||
       (flags & ~(SHARED | SET_TLS | PARENT_SET | CHILD_CLEAR | DETACHED | CHILD_SET)) != 0 {
        return knix_abi::ERR_INVAL;
    }
    if frame[2] == 0 || frame[2] >= knix_execution::USER_END || !writable(memory, frame[2] - 1, 1) ||
       ((flags & SET_TLS) != 0 && frame[5] != 0 && !writable(memory, frame[5], 1)) ||
       ((flags & PARENT_SET) != 0 && !writable(memory, frame[3], 4)) ||
       ((flags & (CHILD_SET | CHILD_CLEAR)) != 0 && !writable(memory, frame[4], 4)) {
        return knix_abi::ERR_FAULT;
    }
    return 0;
}

fn publish_clone(group: knix_execution::ThreadGroup&, location: i64, caller: i32, worker: i32,
                  flags: u64, parent_tid: u64, child_tid: u64) -> i64, i32 {
    let clear = if (flags & CHILD_CLEAR) != 0 { child_tid } else { 0 };
    let id = knix_execution::add_thread(group, location, worker, clear);
    if ((flags & PARENT_SET) != 0 && !write_tid(caller, parent_tid, id)) ||
       ((flags & CHILD_SET) != 0 && !write_tid(caller, child_tid, id)) {
        return 0, knix_abi::ERR_FAULT as i32;
    }
    return id, 0;
}

fn writable(memory: const knix_execution::GuestMemory&, address: u64, count: u64) -> bool {
    return knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                      knix_execution::CAN_WRITE) >= count;
}

fn write_tid(pid: i32, address: u64, id: i32) -> bool {
    var data: u8[4] = [0; 4];
    for i in 4 { data[i] = (((id as u32) >> (i * 8)) & 255) as u8; }
    return knix_memory::write(pid, address, data[..]) == 4;
}

fn clear_on_exit(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
                 memory: const knix_execution::GuestMemory&) {
    if thread.clear_tid != 0 && writable(memory, thread.clear_tid, 4) {
        if write_tid(thread.kernel_id, thread.clear_tid, 0) {
            let key = knix_execution::FutexKey { thread.clear_tid, false };
            knix_execution::wake_futex(group, key, 0xffffffff, 1);
        }
    }
}
