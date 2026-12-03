import domain.policy.grants;
import domain.resources.descriptor_table;
import shim.elf64;
import shim.linux_x86_64.syscall;

namespace knix_io;

let AT_FDCWD: u64 = 0xffffff9c;
let O_NONBLOCK: u64 = 0x800;

fn install_streams(table: knix_resources::DescriptorTable&, grants: knix_policy::GrantSet) {
    for i in 2 {
        let fd = i + 1;
        if knix_policy::permits_stream(grants, fd as u64) {
            knix_resources::install_at(table, knix_resources::GuestFd { fd }, .Stream, fd);
        }
    }
}

fn fd_result(result: i64) -> i64 {
    if result == knix_resources::INVALID_FD { return knix_abi::ERR_BADF; }
    if result == knix_resources::TABLE_FULL { return knix_abi::ERR_MFILE; }
    return result;
}

fn readonly_flags(flags: u64, machine: u16) -> i64 {
    if (flags & 0x243) != 0 { return knix_abi::ERR_ROFS; }
    var largefile: u64 = 0x8000;
    if machine == knix_elf::AARCH64 { largefile = 0x20000; }
    if (flags & ~(0x80000 | largefile)) != 0 { return knix_abi::ERR_INVAL; }
    return 0;
}

fn rooted_path(directory: u64, path: const u8[:]) -> i64 {
    if path.len == 0 { return knix_abi::ERR_NOENT; }
    if path[0] != 47 && (directory & 0xffffffff) != AT_FDCWD { return knix_abi::ERR_BADF; }
    return 0;
}

fn directory_flag(machine: u16) -> u64 { return if machine == knix_elf::AARCH64 { 0x4000 } else { 0x10000 }; }

fn seek_file(table: knix_resources::DescriptorTable&, fd: knix_resources::GuestFd,
             current: u64, size: i64, delta: u64, origin: u64) -> i64 {
    var base: u64 = 0;
    if origin == 1 { base = current; }
    else if origin == 2 { base = size as u64; }
    else if origin != 0 { return knix_abi::ERR_INVAL; }
    let maximum: u64 = 0x7fffffffffffffff;
    if delta > maximum {
        let magnitude = (~delta) + 1;
        if magnitude > base { return knix_abi::ERR_INVAL; }
        base -= magnitude;
    } else {
        if delta > maximum - base { return knix_abi::ERR_OVERFLOW; }
        base += delta;
    }
    knix_resources::seek(table, fd, base);
    return base as i64;
}
