import knix_core from "../../src";
import knix_core.platform.linux_file;
import fixtures from ".";
import fixtures.pthread_api;
import fixtures.condition_state;

export fn knix_fixture_main(argc: i32) -> i32 {
    let mutex = knix_pthread::knix_fixture_thread_state();
    let condition = mutex + condition_state::CONDITION;
    let started = mutex + condition_state::STARTED;
    let spin = mutex + condition_state::SPIN;
    let step = mutex + condition_state::STEP;
    knix_pthread::knix_fixture_write_word(spin, if argc > 1 { 1 } else { 0 });
    var other: u64 = 0;
    if knix_pthread::pthread_mutex_lock(mutex) != 0 || !knix_pthread::create(other, mutex) { return 96; }
    while knix_pthread::knix_fixture_read_word(started) == 0 || knix_pthread::knix_fixture_read_word(spin) != 0 {}
    while knix_pthread::knix_fixture_read_word(step) == 0 {
        if knix_pthread::pthread_cond_wait(condition, mutex) != 0 { return 97; }
    }
    knix_pthread::knix_fixture_write_word(step, 2);
    if knix_pthread::pthread_cond_signal(condition) != 0 || knix_pthread::pthread_mutex_unlock(mutex) != 0 { return 98; }
    var result: u64 = 0;
    if knix_pthread::pthread_join(other, result) != 0 || result != 79 || condition_state::knix_condition_tls() != 3 {
        return 99;
    }
    let message = "guest pthread condition and join passed\n";
    return if knix_linux_file::write(1, message) == message.len { 42 } else { 100 };
}
