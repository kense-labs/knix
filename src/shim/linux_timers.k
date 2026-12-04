import shim.elf64;
import shim.linux_clock;

namespace knix_timer_abi;

let SIGEV_SIGNAL: u32 = 0;
let SIGEV_NONE: u32 = 1;
let SIGEV_THREAD: u32 = 2;
let SIGEV_THREAD_ID: u32 = 4;
let EVENT_BYTES: i64 = 64;
let TIMER_BYTES: i64 = knix_linux_clock::TIME_BYTES * 2;

struct Event {
    value: u64 = 0,
    signal: u32 = 0,
    notify: u32 = 0,
    thread: u32 = 0,
}

fn decode_event(bytes: const u8[:]) -> Event {
    return Event { knix_elf::le64(bytes, 0), knix_elf::le32(bytes, 8), knix_elf::le32(bytes, 12), knix_elf::le32(bytes, 16) };
}
