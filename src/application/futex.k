import os;
import application.clock_calls;
import application.guest_memory;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import platform.native;
import shim.elf64;
import shim.linux_x86_64.syscall;

namespace knix_futex;

let WAIT: u64 = 0;
let WAKE: u64 = 1;
let WAIT_BITSET: u64 = 9;
let WAKE_BITSET: u64 = 10;
let PRIVATE: u64 = 128;
let REALTIME: u64 = 256;

fn write_word(pid: i32, address: u64, word: u32) -> bool {
    var data: u8[4] = [0; 4];
    for i in 4 { data[i] = ((word >> (i * 8)) & 255) as u8; }
    return knix_memory::write(pid, address, data[..]) == 4;
}

fn dispatch(group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
            frame: const u64[:], deadline: i64) -> i64, bool {
    let pid = group.entries[slot].kernel_id;
    let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
    let now = fn() -> i64 { return knix_platform::knix_monotonic_ms(); };
    return dispatch_with_reader(group, slot, memory, frame, deadline, read, now);
}

fn dispatch_with_reader<Read, Clock>(group: knix_execution::ThreadGroup&, slot: i64,
                                    memory: const knix_execution::GuestMemory&, frame: const u64[:],
                                    deadline: i64, read: Read, now: Clock) -> i64, bool {
    let locate = fn(address: u64, private: bool) -> knix_execution::FutexLocation {
        return knix_execution::FutexLocation { key: knix_execution::FutexKey { address, private } };
    };
    let wake = fn(threads: knix_execution::ThreadGroup&, key: knix_execution::FutexKey, bitset: u32, limit: i64) -> i64 {
        return knix_execution::wake_futex(threads, key, bitset, limit);
    };
    return dispatch_with_keys(group, slot, memory, frame, deadline, read, now, locate, wake);
}

fn dispatch_with_keys<Read, Clock, Locate, Wake>(group: knix_execution::ThreadGroup&, slot: i64,
                       memory: const knix_execution::GuestMemory&, frame: const u64[:], deadline: i64,
                       read: Read, now: Clock, locate: Locate, wake: Wake) -> i64, bool {
    let flags = frame[2] & 0xffffffff;
    let command = flags & ~(PRIVATE | REALTIME);
    if command != WAIT && command != WAKE && command != WAIT_BITSET && command != WAKE_BITSET {
        return knix_abi::ERR_NOSYS, false;
    }
    let wall = (flags & REALTIME) != 0;
    if wall && command != WAIT_BITSET { return knix_abi::ERR_NOSYS, false; }

    let address = frame[1];
    if (address & 3) != 0 { return knix_abi::ERR_INVAL, false; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                  knix_execution::CAN_READ) < 4 { return knix_abi::ERR_FAULT, false; }
    let location = locate(address, (flags & PRIVATE) != 0);

    var bitset: u32 = 0xffffffff;
    if command == WAIT_BITSET || command == WAKE_BITSET {
        bitset = (frame[6] & 0xffffffff) as u32;
        if bitset == 0 { return knix_abi::ERR_INVAL, false; }
    }
    let value = (frame[3] & 0xffffffff) as u32;
    if command == WAKE || command == WAKE_BITSET {
        if value > 2147483647 { return knix_abi::ERR_INVAL, false; }
        return wake(group, location.key, bitset, value), false;
    }

    let expires, status = expiration(memory, frame[4], command == WAIT_BITSET, wall, deadline, read, now);
    if status < 0 { return status, false; }

    var word: u8[4] = [0; 4];
    if read(address, word[..]) != 4 { return knix_abi::ERR_FAULT, false; }
    if knix_elf::le32(word[..], 0) != value { return knix_abi::ERR_AGAIN, false; }
    if expires >= 0 && expires <= now() {
        return knix_abi::ERR_TIMEDOUT, false;
    }

    // Only the controller resumes workers. The compare and park are therefore
    // ordered with every write or wake performed by another guest thread.
    knix_execution::park_futex(group, slot, location.key, bitset, expires, location.lease);
    return 0, true;
}

fn expiration<Read, Clock>(memory: const knix_execution::GuestMemory&, address: u64,
                           absolute: bool, wall: bool, deadline: i64, read: Read, now: Clock) -> i64, i64 {
    if address == 0 { return -1, 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                  knix_execution::CAN_READ) < 16 { return -1, knix_abi::ERR_FAULT; }
    var data: u8[16] = [0; 16];
    if read(address, data[..]) != 16 { return -1, knix_abi::ERR_FAULT; }
    let sec = knix_elf::le64(data[..], 0);
    let ns = knix_elf::le64(data[..], 8);
    if sec > 0x7fffffffffffffff || ns >= 1000000000 { return -1, knix_abi::ERR_INVAL; }
    if sec > 9223372036854774 { return -1, 0; }
    let time = (sec as i64) * 1000 + (((ns + 999999) / 1000000) as i64);

    let current = now();
    var interval = time;
    if absolute {
        var origin = current;
        if wall { origin = time_ns() / 1000000; }
        if time <= origin { return current, 0; }
        interval = time - origin;
    }
    if interval == 0 { return current, 0; }
    if interval >= deadline - current { return -1, 0; }
    // Round up by an extra tick for the fractional part of the current clock.
    return current + interval + 1, 0;
}

fn clock_gettime(pid: i32, memory: const knix_execution::GuestMemory&, clock: u64, address: u64) -> i64 {
    let size = knix_clock_calls::TIMESPEC_SIZE;
    var data: u8[knix_clock_calls::TIMESPEC_SIZE] = [0; knix_clock_calls::TIMESPEC_SIZE];
    let status = knix_clock_calls::sample(clock, fn() -> i64 { return clock_ns(); }, data);
    if status != 0 { return status; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                  knix_execution::CAN_WRITE) < (size as u64) { return knix_abi::ERR_FAULT; }
    if knix_memory::write(pid, address, data[..]) != size { return knix_abi::ERR_FAULT; }
    return 0;
}
