import knix_core from "../../src";
import knix_core.platform.linux_kernel;

namespace knix_robust_fixture;

let ATTRIBUTES: u64 = 64;
let OWNER: u64 = 80;
let RELEASE: u64 = 84;
let MODE: u64 = 88;
let HEAD: u64 = 96;
let PENDING_WORD: u64 = 120;
let PENDING_NEXT: u64 = 128;
let POSIX_MUTEX: u32 = 0;
let PENDING_LOCK: u32 = 1;
let PENDING_UNLOCK: u32 = 2;
let WAITERS: u32 = 0x80000000;
let OWNER_DIED: u32 = 0x40000000;
let HEAD_BYTES: u64 = 24;

extern fn pthread_mutexattr_init(attr: u64) -> i32;
extern fn pthread_mutexattr_setrobust(attr: u64, option: i32) -> i32;
extern fn pthread_mutexattr_setpshared(attr: u64, option: i32) -> i32;
extern fn pthread_mutexattr_destroy(attr: u64) -> i32;
extern fn pthread_mutex_init(mutex: u64, attr: u64) -> i32;
extern fn pthread_mutex_destroy(mutex: u64) -> i32;
extern fn pthread_mutex_consistent(mutex: u64) -> i32;
extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn futex(address: u64, operation: u64, value: u64, timeout: u64 = 0) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(202, 98), address, operation, value, timeout);
}
