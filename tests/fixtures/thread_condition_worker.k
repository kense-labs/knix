import fixtures from ".";
import fixtures.pthread_api;
import fixtures.condition_state;

export fn knix_fixture_worker(mutex: u64) -> u64 {
    let condition = mutex + condition_state::CONDITION;
    let step = mutex + condition_state::STEP;
    knix_pthread::knix_fixture_write_word(mutex + condition_state::STARTED, 1);
    while knix_pthread::knix_fixture_read_word(mutex + condition_state::SPIN) != 0 {}
    if condition_state::knix_condition_tls() != 3 || knix_pthread::pthread_mutex_lock(mutex) != 0 { return 0; }
    condition_state::knix_condition_set_tls(79);
    knix_pthread::knix_fixture_write_word(step, 1);
    if knix_pthread::pthread_cond_signal(condition) != 0 { return 0; }
    while knix_pthread::knix_fixture_read_word(step) == 1 {
        if knix_pthread::pthread_cond_wait(condition, mutex) != 0 { return 0; }
    }
    if knix_pthread::pthread_mutex_unlock(mutex) != 0 { return 0; }
    return condition_state::knix_condition_tls();
}
