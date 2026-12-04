namespace knix_pthread;

extern fn knix_fixture_worker_address() -> u64;
extern fn knix_fixture_thread_state() -> u64;
extern fn knix_fixture_read_word(address: u64) -> u32;
extern fn knix_fixture_write_word(address: u64, value: u32);

extern fn pthread_create(thread: u64&, attr: u64, worker: u64, argument: u64) -> i32;
extern fn pthread_join(thread: u64, value: u64&) -> i32;
extern fn pthread_self() -> u64;
extern fn pthread_kill(thread: u64, signal: i32) -> i32;
extern fn pthread_mutex_lock(mutex: u64) -> i32;
extern fn pthread_mutex_unlock(mutex: u64) -> i32;
extern fn pthread_cond_signal(condition: u64) -> i32;
extern fn pthread_cond_wait(condition: u64, mutex: u64) -> i32;

fn create(thread: u64&, argument: u64) -> bool {
    return pthread_create(thread, 0, knix_fixture_worker_address(), argument) == 0;
}
