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

fn main() { exit(knix_cli::main_cli()); }
