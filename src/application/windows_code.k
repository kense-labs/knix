import std;
import domain.execution.address_space;
import platform.windows_api;
import shim.x86_64.code_map;

namespace knix_windows_code;

// The caller has already checked the full guest span against its mapped page permissions.
fn read(code: const knix_x64_code::CodeMap&, address: u64, bytes: u8[:]) {
    var used: i64 = 0;
    while used < bytes.len {
        let source = address + (used as u64);
        let original, length = knix_x64_code::original_window(code, source, (bytes.len - used) as u64);
        if original.len == 0 { knix_win::read_native_bytes(bytes[used], source, length); }
        else { for byte, i in original { bytes[used + i] = byte; } }
        used += length as i64;
    }
}

fn copy_to_native(code: const knix_x64_code::CodeMap&, address: u64, destination: u64, size: u64) {
    var used: u64 = 0;
    while used < size {
        let source = address + used;
        let original, length = knix_x64_code::original_window(code, source, size - used);
        if original.len == 0 { knix_win::copy_native_range(destination + used, source, length); }
        else { knix_win::copy_native_bytes(destination + used, original[0], length); }
        used += length;
    }
}

// The guest is parked in the exception handler while these pages are rewritten.
fn publish(code: const knix_x64_code::CodeMap&, address: u64, length: i64) -> bool {
    let region = knix_x64_code::region_at(code, address);
    var offset = region.offset + ((address - region.address) as i64);
    var next = address;
    let limit = address + (length as u64);
    while next < limit {
        let page = next & ~(knix_execution::PAGE_SIZE - 1);
        let chunk = min(limit, page + knix_execution::PAGE_SIZE) - next;
        var previous: u32 = 0;
        if knix_win::virtual_protect(page, knix_execution::PAGE_SIZE, 4, previous) == 0 { return false; }
        knix_win::copy_native_bytes(next, code.prepared[offset], chunk);
        var writable: u32 = 0;
        if knix_win::virtual_protect(page, knix_execution::PAGE_SIZE, previous, writable) == 0 { return false; }
        next += chunk;
        offset += chunk as i64;
    }
    return knix_win::flush_instructions(knix_win::current_process(), address, length as u64) != 0;
}

// Calls, returns and indirect transfers already cross the dispatcher. Trap backward
// direct branches before a second task can enter a native register-only loop.
fn enable_time_slicing(code: knix_x64_code::CodeMap&) -> bool {
    if code.time_slicing { return true; }
    for region in code.regions {
        if knix_x64_code::trap_backward_branches(code, region) && !publish(code, region.address, region.size) { return false; }
    }
    code.time_slicing = true;
    return true;
}
