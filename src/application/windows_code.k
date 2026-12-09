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

// Under SFI CodeCache execution, guest text pages remain unmodified read-only data.
fn publish(_code: const knix_x64_code::CodeMap&, _address: u64, _length: i64) -> bool {
    return true;
}

// Mark time-slicing active; the SFI CodeCache flushes and emits counted yield checks on backward branches.
fn enable_time_slicing(code: knix_x64_code::CodeMap&) -> bool {
    code.time_slicing = true;
    return true;
}
