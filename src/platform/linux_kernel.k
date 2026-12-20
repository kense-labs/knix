namespace knix_linux_kernel;

let ERR_NOSYS: i64 = -38;
let INVALID_SYSCALL: u32 = 0xffffffff;
let CLONE_PARENT: u32 = 0x8000;
let CLOSE_ON_EXEC: u64 = 0x80000;
let X86_64: i32 = 62;
let AARCH64: i32 = 183;
let SET_NO_NEW_PRIVS: u64 = 38;

extern fn machine() -> i32 = "knix_linux_machine";
// For synchronous native calls that embed a borrowed buffer address in an ABI record.
extern fn buffer_address(buffer: const u8[:]) -> u64 = "knix_host_buffer_address";
extern fn knix_linux_syscall(number: u32, first: u64, second: u64, third: u64,
                            fourth: u64, fifth: u64, sixth: u64) -> i64;
extern fn load_u64(address: u64) -> u64 = "knix_linux_load_u64";
extern fn store_u64(address: u64, value: u64) = "knix_linux_store_u64";
extern fn copy_bytes(dst: u64, src: u64, len: u64) = "knix_linux_copy_bytes";
extern fn flush_icache(start: u64, len: u64) = "knix_linux_flush_icache";
extern fn alarm_handler_addr() -> u64 = "knix_linux_alarm_handler_addr";
extern fn sigreturn_addr() -> u64 = "knix_linux_sigreturn_addr";
extern fn has_sha2() -> i32 = "knix_arm64_has_sha2";
extern fn sha256_blocks(state_addr: u64, data_addr: u64, blocks: u64) = "knix_arm64_sha256_blocks";

fn number(x86_64: u32, aarch64: u32) -> u32 {
    if machine() == X86_64 { return x86_64; }
    return if machine() == AARCH64 { aarch64 } else { INVALID_SYSCALL };
}

fn invoke(number: u32, first: u64, second: u64 = 0, third: u64 = 0,
          fourth: u64 = 0, fifth: u64 = 0, sixth: u64 = 0) -> i64 {
    if number == INVALID_SYSCALL { return ERR_NOSYS; }
    return knix_linux_syscall(number, first, second, third, fourth, fifth, sixth);
}

fn duplicate(source: i32, target: i32, flags: u64) -> i32 {
    return invoke(number(292, 24), source as u64, target as u64, flags) as i32;
}

fn set_limit(call: u32, resource: u64, limit: u64) -> bool {
    let limits: u64[2] = [limit, limit];
    let address = buffer_address(bytes_of(limits));
    return invoke(call, 0, resource, address) == 0;
}

fn set_no_new_privileges(call: u32) -> bool {
    return invoke(call, SET_NO_NEW_PRIVS, 1) == 0;
}
