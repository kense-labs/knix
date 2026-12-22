import knix_core;
import deadline_pi_calls;

export fn knix_fixture_worker(argument: u64) -> u64 { return knix_fixture_deadline_pi::run_worker(argument) as u64; }
