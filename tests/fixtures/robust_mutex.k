import knix_core from "../../src";
import knix_core.platform.linux_file;
import knix_core.platform.linux_kernel;
import fixtures from ".";
import fixtures.pthread_api;
import fixtures.robust_state;

extern fn knix_fixture_compare(argument: u64, expected: const u8&) -> i32;

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    let pending = "pending\0";
    let mode = if argc == 1 { knix_robust_fixture::POSIX_MUTEX }
               else if knix_fixture_compare(argv[1], pending[0]) == 0 { knix_robust_fixture::PENDING_LOCK }
               else { knix_robust_fixture::PENDING_UNLOCK };
    let mutex = knix_pthread::knix_fixture_thread_state();
    let owner = mutex + knix_robust_fixture::OWNER;
    let release = mutex + knix_robust_fixture::RELEASE;
    let head = mutex + knix_robust_fixture::HEAD;
    let head_bytes = knix_robust_fixture::HEAD_BYTES;
    if knix_linux_kernel::invoke(knix_linux_kernel::number(273, 99), 0, head_bytes - 1) != -22 { return 10; }
    if mode == knix_robust_fixture::POSIX_MUTEX {
        let attr = mutex + knix_robust_fixture::ATTRIBUTES;
        if knix_robust_fixture::pthread_mutexattr_init(attr) != 0 ||
           knix_robust_fixture::pthread_mutexattr_setrobust(attr, 1) != 0 ||
           knix_robust_fixture::pthread_mutexattr_setpshared(attr, 1) != 0 ||
           knix_robust_fixture::pthread_mutex_init(mutex, attr) != 0 ||
           knix_robust_fixture::pthread_mutexattr_destroy(attr) != 0 { return 11; }
    }
    knix_pthread::knix_fixture_write_word(mutex + knix_robust_fixture::MODE, mode);
    var thread: u64 = 0;
    if !knix_pthread::create(thread, mutex) { return 12; }
    var tid = knix_pthread::knix_fixture_read_word(owner) as! i32;
    while tid == 0 { tid = knix_pthread::knix_fixture_read_word(owner) as! i32; }
    if tid < 0 { return 13; }

    var registration: u64[2] = [0; 2];
    let registration_address = knix_linux_kernel::buffer_address(bytes_of(registration));
    let query = knix_linux_kernel::number(274, 100);
    if knix_linux_kernel::invoke(query, tid as u64, registration_address, registration_address + 8) != 0 ||
       registration[0] == 0 || registration[1] != head_bytes ||
       (mode != knix_robust_fixture::POSIX_MUTEX && registration[0] != head) { return 14; }
    if knix_linux_kernel::invoke(query, 0xffffffffffffffff, registration_address, registration_address + 8) != -3 { return 15; }
    if knix_linux_kernel::invoke(query, tid as u64, 0, registration_address + 8) != -14 { return 16; }

    knix_pthread::knix_fixture_write_word(release, 1);
    knix_robust_fixture::futex(release, 1, 1);
    if mode == knix_robust_fixture::POSIX_MUTEX {
        if knix_pthread::pthread_mutex_lock(mutex) != 130 || knix_robust_fixture::pthread_mutex_consistent(mutex) != 0 ||
           knix_pthread::pthread_mutex_unlock(mutex) != 0 || knix_pthread::pthread_mutex_lock(mutex) != 0 ||
           knix_pthread::pthread_mutex_unlock(mutex) != 0 || knix_robust_fixture::pthread_mutex_destroy(mutex) != 0 {
            return 17;
        }
    } else {
        let timeout: u64[2] = [2, 0];
        let timer = knix_linux_kernel::buffer_address(bytes_of(timeout));
        let before = if mode == knix_robust_fixture::PENDING_LOCK { knix_robust_fixture::WAITERS | (tid as u32) } else { 0 };
        let after = if mode == knix_robust_fixture::PENDING_LOCK { knix_robust_fixture::WAITERS | knix_robust_fixture::OWNER_DIED }
                    else { 0 };
        let word = mutex + knix_robust_fixture::PENDING_WORD;
        if knix_robust_fixture::futex(word, 0, before, timer) != 0 ||
           knix_pthread::knix_fixture_read_word(word) != after { return 18; }
    }
    let message = "guest robust futex recovery passed\n";
    return if knix_linux_file::write(1, message) == message.len { 42 } else { 19 };
}
