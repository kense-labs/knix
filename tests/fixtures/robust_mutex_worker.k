import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import fixtures from ".";
import fixtures.pthread_api;
import fixtures.robust_state;

export fn knix_fixture_worker(mutex: u64) -> u64 {
    let tid = knix_linux_kernel::invoke(knix_linux_kernel::number(186, 178), 0) as u32;
    let mode = knix_pthread::knix_fixture_read_word(mutex + knix_robust_fixture::MODE);
    var error: i64 = 0;
    if mode == knix_robust_fixture::POSIX_MUTEX {
        error = knix_pthread::pthread_mutex_lock(mutex);
    } else {
        let head = mutex + knix_robust_fixture::HEAD;
        let pending = mutex + knix_robust_fixture::PENDING_NEXT;
        let offset: i64 = -8;
        let first = if mode == knix_robust_fixture::PENDING_LOCK { pending } else { head };
        let registration: u64[3] = [first, offset as! u64, pending];
        knix_robust_fixture::knix_fixture_copy_memory(head, knix_linux_kernel::buffer_address(bytes_of(registration)),
                                                     knix_robust_fixture::HEAD_BYTES);
        if mode == knix_robust_fixture::PENDING_LOCK {
            // Exercise a pending entry on a circular list that never reaches the head.
            let links: u64[1] = [pending];
            knix_robust_fixture::knix_fixture_copy_memory(pending, knix_linux_kernel::buffer_address(bytes_of(links)), 8);
            knix_pthread::knix_fixture_write_word(mutex + knix_robust_fixture::PENDING_WORD, knix_robust_fixture::WAITERS | tid);
        }
        error = knix_linux_kernel::invoke(knix_linux_kernel::number(273, 99), head, knix_robust_fixture::HEAD_BYTES);
    }
    knix_pthread::knix_fixture_write_word(mutex + knix_robust_fixture::OWNER, if error == 0 { tid } else { 0xffffffff });
    if error != 0 { return 0; }
    let release = mutex + knix_robust_fixture::RELEASE;
    while knix_pthread::knix_fixture_read_word(release) == 0 { knix_robust_fixture::futex(release, 0, 0); }

    // Give the waiting thread a chance to park while this one still owns the lock.
    let delay: u64[2] = [0, 100000000];
    var timer: u32[1] = [0];
    knix_robust_fixture::futex(knix_linux_kernel::buffer_address(bytes_of(timer)), 0, 0,
                              knix_linux_kernel::buffer_address(bytes_of(delay)));
    knix_linux_kernel::invoke(knix_linux_kernel::number(60, 93), 0);
    return 0;
}
