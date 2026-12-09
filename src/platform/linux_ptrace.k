import platform.linux_kernel;

namespace knix_ptrace;

let TRACEME: u32 = 0;
let PEEKDATA: u32 = 2;
let POKEDATA: u32 = 5;
let POKEUSER: u32 = 6;
let CONT: u32 = 7;
let GETREGS: u32 = 12;
let SETREGS: u32 = 13;
let SYSCALL: u32 = 24;
let SYSEMU: u32 = 31;
let SETOPTIONS: u32 = 0x4200;
let GETEVENTMSG: u32 = 0x4201;
let GETSIGINFO: u32 = 0x4202;
let SETSIGINFO: u32 = 0x4203;
let GETREGSET: u32 = 0x4204;
let SETREGSET: u32 = 0x4205;
let PEEKSIGINFO: u32 = 0x4209;
let GETSIGMASK: u32 = 0x420a;
let SETSIGMASK: u32 = 0x420b;
let GET_SYSCALL_INFO: u32 = 0x420e;

let NT_PRSTATUS: u64 = 1;
let NT_ARM_TLS: u64 = 0x401;
let NT_ARM_SYSTEM_CALL: u64 = 0x404;
let REGISTER_WORDS: i64 = 34;
let X86_REGISTER_WORDS: i64 = 27;
let ERR_PROTO: i32 = -71;
// PTRACE_O_EXITKILL, PTRACE_O_TRACESYSGOOD, PTRACE_O_TRACECLONE, PTRACE_O_TRACEEXIT.
let TRACE_OPTIONS: u64 = 0x00100049;

fn call(operation: u32, pid: i32, address: u64, data: u64) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(101, 117), operation, pid as! u64, address, data);
}

// The typed callers keep request storage alive until the synchronous ptrace call returns.
fn with_data(operation: u32, pid: i32, address: u64, data: const u8[:]) -> i64 {
    return call(operation, pid, address, knix_linux_kernel::buffer_address(data));
}

fn peek_word(pid: i32, address: u64) -> u64, i64 {
    var result: u64[1] = [0];
    let status = with_data(PEEKDATA, pid, address, bytes_of(result));
    return result[0], status;
}

fn poke_word(pid: i32, address: u64, value: u64) -> i32 {
    return call(POKEDATA, pid, address, value) as i32;
}

fn resume(pid: i32, operation: u32, delivery: u64) -> i32 {
    return call(operation, pid, 0, delivery) as i32;
}

fn set_options(pid: i32) -> i32 {
    return call(SETOPTIONS, pid, 0, TRACE_OPTIONS) as i32;
}

fn event_message(pid: i32, message: u64&) -> i32 {
    var result: u64[1] = [0];
    let status = with_data(GETEVENTMSG, pid, 0, bytes_of(result)) as i32;
    if status == 0 { message = result[0]; }
    return status;
}

fn regset(operation: u32, pid: i32, kind: u64, data: const u8[:]) -> i32 {
    let length = data.len as u64;
    // PTRACE_GETREGSET updates the byte length in this Linux iovec.
    var vector: u64[2] = [knix_linux_kernel::buffer_address(data), length];
    let status = with_data(operation, pid, kind, bytes_of(vector)) as i32;
    if status == 0 && operation == GETREGSET && vector[1] != length { return ERR_PROTO; }
    return status;
}

fn read_registers(pid: i32, arm64: bool, registers: u64[REGISTER_WORDS]&) -> i32 {
    var received: u64[REGISTER_WORDS] = [0; REGISTER_WORDS];
    let status = if arm64 { regset(GETREGSET, pid, NT_PRSTATUS, bytes_of(received)) }
                 else { with_data(GETREGS, pid, 0, bytes_of(received)) as i32 };
    if status == 0 {
        let words = if arm64 { REGISTER_WORDS } else { X86_REGISTER_WORDS };
        for i in words { registers[i] = received[i]; }
    }
    return status;
}

fn write_registers(pid: i32, arm64: bool, registers: const u64[REGISTER_WORDS]&) -> i32 {
    let data = bytes_of(registers);
    return if arm64 { regset(SETREGSET, pid, NT_PRSTATUS, data) }
           else { with_data(SETREGS, pid, 0, data) as i32 };
}

fn poke_user(pid: i32, offset: u64, value: u64) -> i32 {
    return call(POKEUSER, pid, offset, value) as i32;
}

fn write_return_arm64(pid: i32, value: u64) -> i32 {
    let word: u64[1] = [value];
    return regset(SETREGSET, pid, NT_PRSTATUS, bytes_of(word));
}

fn set_syscall_number(pid: i32, number: i32) -> i32 {
    let word: i32[1] = [number];
    return regset(SETREGSET, pid, NT_ARM_SYSTEM_CALL, bytes_of(word));
}

fn clear_tls(pid: i32) -> i32 {
    let words: u64[2] = [0, 0];
    return regset(SETREGSET, pid, NT_ARM_TLS, bytes_of(words));
}

fn get_mask(pid: i32, mask: u64&) -> i32 {
    var words: u64[1] = [0];
    let data = bytes_of(words);
    let status = with_data(GETSIGMASK, pid, data.len as u64, data) as i32;
    if status == 0 { mask = words[0]; }
    return status;
}

fn set_mask(pid: i32, mask: u64) -> i32 {
    let words: u64[1] = [mask];
    let data = bytes_of(words);
    return with_data(SETSIGMASK, pid, data.len as u64, data) as i32;
}
