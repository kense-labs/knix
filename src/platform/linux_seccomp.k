import platform.linux_audit;
import platform.linux_kernel;

namespace knix_seccomp;

struct Instruction {
    code: u16,
    yes: u8,
    no: u8,
    operand: u32,
}

struct Window {
    high: u32 = 0,
    start: u32 = 0,
    length: u32 = 0,
}

struct LinuxAbi {
    architecture: u32 = 0,
    clone: u32 = 0,
    sigaction: u32 = 0,
    sigpending: u32 = 0,
    sigaltstack: u32 = 0,
    sigreturn: u32 = 0,
    exit_call: u32 = 0,
    mmap: u32 = 0,
    mprotect: u32 = 0,
    munmap: u32 = 0,
}

let LOAD_WORD: u16 = 0x20;
let STORE: u16 = 0x02;
let LOAD_MEMORY: u16 = 0x60;
let LOAD_X_MEMORY: u16 = 0x61;
let ADD_X: u16 = 0x0c;
let SUBTRACT: u16 = 0x14;
let JUMP: u16 = 0x05;
let EQUAL: u16 = 0x15;
let GREATER: u16 = 0x25;
let AT_LEAST: u16 = 0x35;
let RETURN: u16 = 0x06;
let TO_X: u16 = 0x07;

let ALLOW: u32 = 0x7fff0000;
let KILL: u32 = 0x80000000;
let FILTER_CAPACITY: i64 = 512;
// Linux CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND, CLONE_THREAD and CLONE_SYSVSEM.
let THREAD_FLAGS: u32 = 0x00050f00;
let CLONE_SETTLS: u32 = 0x00080000;
let CALL_NUMBER: u32 = 0;
let ARCHITECTURE: u32 = 4;
let ADDRESS: u32 = 16;
let LENGTH: u32 = 24;
let PROTECTION: u32 = 32;
let READ_ONLY: u32 = 1;

fn linux_abi(architecture: u32) -> LinuxAbi {
    if architecture == knix_linux_audit::X86_64 {
        return LinuxAbi {
            architecture: knix_linux_audit::X86_64, clone: 56, sigaction: 13, sigpending: 127,
            sigaltstack: 131, sigreturn: 15, exit_call: 60, mmap: 9, mprotect: 10, munmap: 11,
        };
    }
    if architecture == knix_linux_audit::AARCH64 {
        return LinuxAbi {
            architecture: knix_linux_audit::AARCH64, clone: 220, sigaction: 134, sigpending: 136,
            sigaltstack: 132, sigreturn: 139, exit_call: 93, mmap: 222, mprotect: 226, munmap: 215,
        };
    }
    return LinuxAbi {};
}

fn statement(code: u16, operand: u32) -> Instruction {
    return Instruction { code, 0, 0, operand };
}

fn branch(code: u16, operand: u32, yes: u8, no: u8) -> Instruction {
    return Instruction { code, yes, no, operand };
}

fn build(abi: const LinuxAbi&, arena: u64, size: u32, windows: const Window[:],
         filter: Instruction[..FILTER_CAPACITY]&) {
    let allow = statement(RETURN, ALLOW);
    let kill = statement(RETURN, KILL);
    filter.push(statement(LOAD_WORD, ARCHITECTURE));
    filter.push(branch(EQUAL, abi.architecture, 1, 0));
    filter.push(kill);
    filter.push(statement(LOAD_WORD, CALL_NUMBER));
    if abi.architecture == knix_linux_audit::AARCH64 {
        filter.push(branch(EQUAL, 0xffffffff, 0, 1));
        filter.push(allow);
    }

    // Permit clone only into the existing thread group or a controller-parented worker.
    let clone_rules = [
        branch(EQUAL, abi.clone, 0, 9),
        statement(LOAD_WORD, ADDRESS + 4),
        branch(EQUAL, 0, 1, 0),
        kill,
        statement(LOAD_WORD, ADDRESS),
        branch(EQUAL, THREAD_FLAGS, 2, 0),
        branch(EQUAL, THREAD_FLAGS | CLONE_SETTLS, 1, 0),
        branch(EQUAL, knix_linux_kernel::CLONE_PARENT, 0, 1),
        allow,
        kill,
    ];
    filter.append(clone_rules[..]);

    let syscall_rules = [
        branch(EQUAL, abi.sigaction, 4, 0),
        branch(EQUAL, abi.sigpending, 3, 0),
        branch(EQUAL, abi.sigaltstack, 2, 0),
        branch(EQUAL, abi.sigreturn, 1, 0),
        branch(EQUAL, abi.exit_call, 0, 1),
        allow,
        branch(EQUAL, abi.mmap, 3, 0),
        branch(EQUAL, abi.mprotect, 2, 0),
        branch(EQUAL, abi.munmap, 1, 0),
        kill,
        statement(LOAD_WORD, ADDRESS + 4),
        branch(EQUAL, (arena >> 32) as u32, 1, 0),
    ];
    filter.append(syscall_rules[..]);

    let arena_rules = [
        statement(LOAD_WORD, ADDRESS),
        branch(AT_LEAST, size, 0, 1),
        kill,
        statement(STORE, 0),
        statement(LOAD_WORD, LENGTH + 4),
        branch(EQUAL, 0, 1, 0),
        kill,
        statement(LOAD_WORD, LENGTH),
        branch(GREATER, size, 0, 1),
        kill,
        statement(TO_X, 0),
        statement(LOAD_MEMORY, 0),
        statement(ADD_X, 0),
        branch(GREATER, size, 0, 1),
        kill,
        allow,
    ];
    filter.push(statement(JUMP, arena_rules.len));
    filter.append(arena_rules[..]);

    // Outside the arena a writable image window can only become read-only.
    let image_rules = [
        statement(LOAD_WORD, CALL_NUMBER),
        branch(EQUAL, abi.mprotect, 1, 0),
        kill,
        statement(LOAD_WORD, PROTECTION + 4),
        branch(EQUAL, 0, 1, 0),
        kill,
        statement(LOAD_WORD, PROTECTION),
        branch(EQUAL, READ_ONLY, 1, 0),
        kill,
        statement(LOAD_WORD, LENGTH + 4),
        branch(EQUAL, 0, 1, 0),
        kill,
        statement(LOAD_WORD, LENGTH),
        branch(GREATER, size, 0, 1),
        kill,
        statement(STORE, 0),
    ];
    filter.append(image_rules[..]);
    for window in windows {
        let range_rules = [
            statement(LOAD_WORD, ADDRESS + 4),
            branch(EQUAL, window.high, 0, 8),
            statement(LOAD_WORD, ADDRESS),
            branch(AT_LEAST, window.start, 0, 6),
            statement(SUBTRACT, window.start),
            branch(AT_LEAST, window.length, 4, 0),
            statement(LOAD_X_MEMORY, 0),
            statement(ADD_X, 0),
            branch(GREATER, window.length, 1, 0),
            allow,
        ];
        filter.append(range_rules[..]);
    }
    filter.push(kill);
}
