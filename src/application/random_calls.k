import os;
import std;
import domain.execution.address_space;
import domain.execution.page_arena;
import shim.linux_x86_64.syscall;

namespace knix_random_calls;

let GRND_NONBLOCK: u64 = 1;
let GRND_RANDOM: u64 = 2;
let GRND_INSECURE: u64 = 4;
let MAX_RW_COUNT: u64 = 0x7fffffff & ~(knix_execution::PAGE_SIZE - 1);
let CHUNK_BYTES: i64 = 4096;

fn getrandom<Write>(memory: const knix_execution::GuestMemory&, address: u64, length: u64,
                    argument: u64, write: Write) -> i64 {
    let flags = argument & 0xffffffff;
    let entropy_modes = GRND_RANDOM | GRND_INSECURE;
    if (flags & ~(GRND_NONBLOCK | entropy_modes)) != 0 || (flags & entropy_modes) == entropy_modes {
        return knix_abi::ERR_INVAL;
    }

    let requested = min(length, MAX_RW_COUNT);
    let start = knix_execution::GuestAddress { address };
    if !knix_execution::within(start, requested, 0, knix_execution::USER_END) { return knix_abi::ERR_FAULT; }
    if requested == 0 { return 0; }
    let writable = knix_execution::accessible(memory, start, knix_execution::CAN_WRITE);
    if writable == 0 { return knix_abi::ERR_FAULT; }

    let limit = min(requested, writable) as i64;
    var storage: u8[CHUNK_BYTES] = [0; CHUNK_BYTES];
    var total: i64 = 0;
    while total < limit {
        let size = min(CHUNK_BYTES, limit - total);
        let data = storage[..size];
        if !random_bytes(data) { return if total == 0 { knix_abi::ERR_IO } else { total }; }
        let written = write(address + (total as u64), data);
        if written == knix_abi::ERR_TIMEDOUT { return written; }
        if written <= 0 {
            if total != 0 { return total; }
            return if written < 0 { written } else { knix_abi::ERR_FAULT };
        }
        total += written;
        if written < size { break; }
    }
    return total;
}
