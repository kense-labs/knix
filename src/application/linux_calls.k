import domain.execution.address_space;
import domain.execution.page_arena;
import platform.linux_kernel;
import platform.linux_startup;
import platform.linux_syscall;
import shim.elf64;
import shim.linux_aarch64.syscall;
import shim.linux_x86_64.syscall;

namespace knix_linux_calls;

let MAP_SHARED: u64 = 0x1;
let MAP_PRIVATE: u64 = 0x2;
let MAP_FIXED: u64 = 0x10;
let MAP_ANONYMOUS: u64 = 0x20;
let MAP_FIXED_NOREPLACE: u64 = 0x100000;
let PROT_READ: u64 = 1;
let PROT_WRITE_EXEC: u64 = 6;
let NO_FD: u64 = 0xffffffffffffffff;

fn syscall_number(machine: u16, operation: u64) -> u64 {
    return if machine == knix_elf::AARCH64 { knix_arm64::number(operation) } else { operation };
}

fn run(pid: i32, machine: u16, operation: u64, args: const u64[:], deadline: i64, result: i64&) -> i32 {
    return knix_linux_syscall::run(pid, machine == knix_elf::AARCH64, syscall_number(machine, operation),
                                   args, deadline, operation != knix_abi::SYS_RT_SIGRETURN, result);
}

fn reply(pid: i32, machine: u16, value: i64, restart_call: u64 = knix_abi::SYS_FUTEX) -> i32 {
    let arm64 = machine == knix_elf::AARCH64;
    let restart = if arm64 && (value == knix_abi::RESTART_SYSCALL || value == knix_abi::RESTART_UNCONDITIONALLY) {
        syscall_number(machine, restart_call) as i32
    } else { -1 };
    return knix_linux_syscall::reply(pid, arm64, value, restart);
}

fn rewind(pid: i32, machine: u16) -> i32 {
    return knix_linux_syscall::rewind(pid, machine == knix_elf::AARCH64);
}

fn pages(pid: i32, machine: u16, action: i32, address: u64, length: u64, protection: u64,
         file: i32, offset: u64, replace: i32, deadline: i64, result: i64&, shared: bool = false) -> i32 {
    let mapping = action == knix_execution::MAP_PAGES;
    let in_arena = address >= knix_execution::ARENA_START && address < knix_execution::ARENA_END &&
                   length <= knix_execution::ARENA_END - address;
    let seal_image = action == knix_execution::PROTECT_PAGES && protection == PROT_READ && address >= 65536 &&
                     address < knix_execution::USER_END && length <= knix_execution::USER_END - address &&
                     length <= knix_execution::ARENA_END - knix_execution::ARENA_START;
    if (!in_arena && !seal_image) || length == 0 ||
       ((address | length) & (knix_execution::PAGE_SIZE - 1)) != 0 || protection > 7 ||
       (protection & PROT_WRITE_EXEC) == PROT_WRITE_EXEC ||
       action < knix_execution::MAP_PAGES || action > knix_execution::UNMAP_PAGES ||
       file < -1 || file >= knix_linux_startup::MAX_BACKINGS || offset > 0x7fffffffffffffff ||
       (offset & (knix_execution::PAGE_SIZE - 1)) != 0 || (replace != 0 && replace != 1) ||
       (!mapping && (file != -1 || offset != 0 || replace != 0)) { return knix_abi::ERR_INVAL as i32; }

    let operations = [knix_abi::SYS_MMAP, knix_abi::SYS_MPROTECT, knix_abi::SYS_MUNMAP];
    let fixed = if replace != 0 { MAP_FIXED } else { MAP_FIXED_NOREPLACE };
    let sharing = if shared && file < 0 { MAP_SHARED } else { MAP_PRIVATE };
    let flags = sharing | fixed | (if file < 0 { MAP_ANONYMOUS } else { 0 });
    let fd = if file < 0 { NO_FD } else { knix_linux_startup::BACKING_FD + (file as u64) };
    let args: u64[6] = [address, length, protection, flags, fd, offset];
    let status = run(pid, machine, operations[action], args[..], deadline, result);
    if status < 0 { return status; }
    let expected = if mapping { address as i64 } else { 0 };
    return if result >= 0 && result != expected { knix_abi::ERR_PROTO } else { 0 };
}

fn clone(pid: i32, machine: u16, flags: u64, stack: u64, tls: u64, deadline: i64, result: i64&) -> i32 {
    var args: u64[6] = [flags, stack, 0, 0, 0, 0];
    let arm64 = machine == knix_elf::AARCH64;
    args[if arm64 { 3 } else { 4 }] = tls;
    return knix_linux_syscall::clone(pid, arm64, syscall_number(machine, knix_abi::SYS_CLONE),
                                     args[..], stack, deadline, result);
}

fn fork_process(pid: i32, machine: u16, stack: u64, deadline: i64, result: i64&) -> i32 {
    // Keep the controller as both tracer and reaping parent. With separate
    // parents the trace wait leaves a zombie attached to the guest worker.
    let args: u64[6] = [knix_linux_kernel::CLONE_PARENT as u64, stack, 0, 0, 0, 0];
    return knix_linux_syscall::clone(pid, machine == knix_elf::AARCH64,
                                     syscall_number(machine, knix_abi::SYS_CLONE),
                                     args[..], stack, deadline, result);
}

fn exit_thread(pid: i32, machine: u16, code: i32, deadline: i64) -> i32 {
    return knix_linux_syscall::exit_thread(pid, machine == knix_elf::AARCH64,
                                           syscall_number(machine, knix_abi::SYS_EXIT), code, deadline);
}
