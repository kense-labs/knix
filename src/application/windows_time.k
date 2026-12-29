import os;
import std;
import application.thread_calls;
import application.windows_code;
import domain.execution.address_space;
import domain.execution.clock_wait;
import domain.execution.page_arena;
import platform.windows_api;
import shim.linux_clock;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_time;
namespace abi = knix_linux_clock;

let WAIT: i64 = -4099;
// Recheck wall-clock adjustments and time elapsed during host suspension.
let ADJUSTABLE_CLOCK_RECHECK_MS: i64 = 100;

fn guest_clock(id: u64) -> knix_execution::GuestClock, bool {
    if id == abi::REALTIME { return .Realtime, true; }
    if id == abi::BOOTTIME { return .Boottime, true; }
    return .Monotonic, id == abi::MONOTONIC;
}

fn now(clock: knix_execution::GuestClock) -> i64 {
    if clock == .Realtime { return time_ns(); }
    var ticks: u64 = 0;
    if clock == .Boottime { knix_win::interrupt_time(ticks); }
    else { knix_win::unbiased_interrupt_time(ticks); }
    return (min(ticks, (abi::MAX_TIME as u64) / 100) * 100) as i64;
}

fn write_time(memory: const knix_execution::GuestMemory&, address: u64, ns: i64, microseconds: bool = false) -> i64 {
    if !knix_threads::writable(memory, address, abi::TIME_BYTES as u64) { return knix_abi::ERR_FAULT; }
    var bytes: u8[abi::TIME_BYTES] = [0; abi::TIME_BYTES];
    abi::encode_time(bytes[..], ns, microseconds);
    knix_win::copy_native_bytes(address, bytes[0], abi::TIME_BYTES as u64);
    return 0;
}

fn query_clock(id: u64) -> knix_execution::GuestClock, bool {
    if id == abi::REALTIME || id == 5 { return .Realtime, true; }
    if id == abi::BOOTTIME { return .Boottime, true; }
    return .Monotonic, id == abi::MONOTONIC || id == 4 || id == 6;
}

fn clock_gettime(memory: const knix_execution::GuestMemory&, clock: u64, address: u64) -> i64 {
    let source, valid = query_clock(clock & 0xffffffff);
    if !valid { return knix_abi::ERR_INVAL; }
    let time = now(source);
    if time < 0 { return knix_abi::ERR_INVAL; }
    return write_time(memory, address, time);
}

fn clock_getres(memory: const knix_execution::GuestMemory&, clock: u64, address: u64) -> i64 {
    let _, valid = query_clock(clock & 0xffffffff);
    if !valid { return knix_abi::ERR_INVAL; }
    if address == 0 { return 0; }
    return write_time(memory, address, 100);
}

// x86-64 glibc uses time(2) when the guest has no Linux vDSO.
fn time_seconds(memory: const knix_execution::GuestMemory&, address: u64) -> i64 {
    let wall = now(.Realtime);
    if wall < 0 { return knix_abi::ERR_IO; }
    let seconds = wall / abi::NANOS_PER_SECOND;
    if address != 0 {
        if !knix_threads::writable(memory, address, 8) { return knix_abi::ERR_FAULT; }
        let value = seconds as u64;
        knix_win::copy_native_words(address, value, 8);
    }
    return seconds;
}

fn gettimeofday(memory: const knix_execution::GuestMemory&, timeval: u64, timezone: u64) -> i64 {
    if timeval != 0 {
        let time = now(.Realtime);
        if time < 0 { return knix_abi::ERR_IO; }
        let result = write_time(memory, timeval, time, true);
        if result < 0 { return result; }
    }
    if timezone != 0 {
        if !knix_threads::writable(memory, timezone, 8) { return knix_abi::ERR_FAULT; }
        let utc: u64 = 0;
        knix_win::copy_native_words(timezone, utc, 8);
    }
    return 0;
}

fn start_wait(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
              clock: u64, flags: u64, address: u64, remainder: u64,
              wait: knix_execution::ClockWait&) -> i64 {
    let id = clock & 0xffffffff;
    let source, supported = guest_clock(id);
    if !supported {
        return if id < 10 || id == 11 { knix_abi::ERR_OPNOTSUPP } else { knix_abi::ERR_INVAL };
    }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < (abi::TIME_BYTES as u64) {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[abi::TIME_BYTES] = [0; abi::TIME_BYTES];
    knix_windows_code::read(code, address, bytes[..]);
    let value = abi::decode_duration(bytes[..]);
    if value < 0 { return knix_abi::ERR_INVAL; }
    let absolute = (flags & abi::TIMER_ABSTIME) != 0;
    let timer_clock = if !absolute && source == .Realtime { knix_execution::GuestClock.Monotonic } else { source };
    let current = now(timer_clock);
    if current < 0 { return knix_abi::ERR_IO; }
    let deadline = if absolute { value } else { current + min(value, abi::MAX_TIME - current) };
    if deadline <= current { return 0; }
    wait = knix_execution::ClockWait { deadline, timer_clock, if absolute { 0 } else { remainder } };
    return WAIT;
}

fn ready(wait: knix_execution::ClockWait, now_ms: i64, wake: i64&) -> bool {
    let current = now(wait.clock);
    if current < 0 || current >= wait.deadline_ns { return true; }
    wake_at(wait.clock, wait.deadline_ns - current, now_ms, wake);
    return false;
}

fn wake_at(clock: knix_execution::GuestClock, remaining: i64, now_ms: i64, wake: i64&) {
    let delay = abi::ceil_milliseconds(remaining);
    let next = now_ms + (if clock == .Monotonic { delay } else { min(delay, ADJUSTABLE_CLOCK_RECHECK_MS) });
    if next < wake { wake = next; }
}

fn finish_wait(wait: knix_execution::ClockWait&, memory: const knix_execution::GuestMemory&, interrupted: bool) -> i64 {
    let current = now(wait.clock);
    if current >= 0 && current < wait.deadline_ns && !interrupted { return WAIT; }
    let deadline = wait.deadline_ns;
    let remainder = wait.remainder;
    wait = knix_execution::ClockWait {};
    if current < 0 { return knix_abi::ERR_IO; }
    if current >= deadline { return 0; }
    if remainder != 0 {
        let result = write_time(memory, remainder, deadline - current);
        if result < 0 { return result; }
    }
    return knix_abi::ERR_INTR;
}
