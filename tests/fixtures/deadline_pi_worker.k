import knix_core from "../../src";
import deadline_pi_calls;

export fn knix_fixture_worker(argument: u64) -> u64 { return knix_fixture_deadline_pi::run_worker(argument) as u64; }
