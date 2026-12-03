import knix_core from "./src";
import knix_core.adapters.cli;
import knix_core.shim.x86_64.partition;

export fn knix_partition_read(ram: u8[:], address: u64, out: u8[:]) -> i64 {
    var empty: u8[0] = [];
    return knix_partition::copy_guest(ram, address, out, empty[..], false);
}

export fn knix_partition_write(ram: u8[:], address: u64, bytes: const u8[:]) -> i64 {
    var empty: u8[0] = [];
    return knix_partition::copy_guest(ram, address, empty[..], bytes, true);
}

export fn knix_partition_change_pages(ram: u8[:], action: i32, address: u64, length: i64,
                                      permissions: u32, file: i32, contents: const u8[:]) -> i32 {
    if knix_partition::change_pages(ram, action, address, length, permissions, file != 0, contents) { return 0; }
    return -71; // The domain and partition page tables failed to agree.
}

export fn knix_partition_file_hole(ram: const u8[:], address: u64, error_code: u32) -> i32 {
    return if knix_partition::file_hole(ram, address, (error_code & 2) != 0, (error_code & 16) != 0) { 1 } else { 0 };
}

fn main() { exit(knix_cli::main_cli()); }
