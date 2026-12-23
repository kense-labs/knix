import application.futex;
import application.guest_memory;
import application.linux_calls;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import shim.elf64;
import shim.linux_x86_64.syscall;

namespace knix_threads;

let SHARE_VM: u64 = 0x100;
let CLONE_PIDFD: u64 = 0x1000;
let SHARED: u64 = 0x50f00;
let VFORK: u64 = 0x4000;
let SET_TLS: u64 = 0x80000;
let PARENT_SET: u64 = 0x100000;
let CHILD_CLEAR: u64 = 0x200000;
let DETACHED: u64 = 0x400000;
let CHILD_SET: u64 = 0x01000000;
let CLEAR_SIGHAND: u64 = 0x100000000;
let CLONE_ARGS_MIN: u64 = 64;
let CLONE_ARGS_SIZE: i64 = 88;

struct CloneRequest {
    flags: u64 = 0,
    stack_pointer: u64 = 0,
    parent_tid: u64 = 0,
    child_tid: u64 = 0,
    tls: u64 = 0,
    pidfd: u64 = 0,
}

struct Clone3Arguments {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 0,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    cgroup: u64 = 0,
}

fn decode_clone(pid: i32, memory: const knix_execution::GuestMemory&, frame: const u64[:]) -> CloneRequest, i64 {
    let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
    return decode_request(memory, frame, read);
}

fn decode_request<Read>(memory: const knix_execution::GuestMemory&, frame: const u64[:], read: Read) -> CloneRequest, i64 {
    var request = CloneRequest { frame[1], frame[2], frame[3], frame[4], frame[5],
                                 if (frame[1] & CLONE_PIDFD) != 0 { frame[3] } else { 0 } };
    if frame[0] == knix_abi::SYS_CLONE3 {
        let decoded, status = decode_clone3(memory, frame[1], frame[2], read);
        if status < 0 { return decoded, status; }
        request = decoded;
    } else if (request.flags & CLONE_PIDFD) != 0 && (request.flags & (PARENT_SET | DETACHED)) != 0 {
        return CloneRequest {}, knix_abi::ERR_INVAL;
    }
    return request, validate_clone(memory, request);
}

fn decode_clone3<Read>(memory: const knix_execution::GuestMemory&, address: u64, size: u64, read: Read) -> CloneRequest, i64 {
    let args, status = read_clone3(memory, address, size, read);
    if status < 0 { return CloneRequest {}, status; }
    return thread_clone3(args);
}

fn read_clone3<Read>(memory: const knix_execution::GuestMemory&, address: u64, size: u64, read: Read) -> Clone3Arguments, i64 {
    if size < CLONE_ARGS_MIN { return Clone3Arguments {}, knix_abi::ERR_INVAL; }
    if size > knix_execution::PAGE_SIZE { return Clone3Arguments {}, knix_abi::ERR_2BIG; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < size {
        return Clone3Arguments {}, knix_abi::ERR_FAULT;
    }
    var args: u8[knix_execution::PAGE_SIZE] = [0; knix_execution::PAGE_SIZE];
    let count = size as i64;
    if read(address, args[..count]) != count { return Clone3Arguments {}, knix_abi::ERR_FAULT; }
    if count > CLONE_ARGS_SIZE {
        for byte in args[CLONE_ARGS_SIZE..count] {
            if byte != 0 { return Clone3Arguments {}, knix_abi::ERR_2BIG; }
        }
    }
    return Clone3Arguments {
        knix_elf::le64(args[..], 0), knix_elf::le64(args[..], 8), knix_elf::le64(args[..], 16),
        knix_elf::le64(args[..], 24), knix_elf::le64(args[..], 32), knix_elf::le64(args[..], 40),
        knix_elf::le64(args[..], 48), knix_elf::le64(args[..], 56), knix_elf::le64(args[..], 64),
        knix_elf::le64(args[..], 72), knix_elf::le64(args[..], 80),
    }, 0;
}

fn stack_pointer(args: const Clone3Arguments&) -> u64, bool {
    if args.stack == 0 || args.stack_size == 0 {
        return 0, args.stack == 0 && args.stack_size == 0;
    }
    if !knix_execution::within(knix_execution::GuestAddress { args.stack }, args.stack_size, 0, knix_execution::USER_END - 1) {
        return 0, false;
    }
    return args.stack + args.stack_size, true;
}

fn thread_clone3(args: const Clone3Arguments&) -> CloneRequest, i64 {
    let pointer, valid = stack_pointer(args);
    if (args.flags & DETACHED) != 0 || args.exit_signal != 0 || args.set_tid != 0 || args.set_tid_size != 0 ||
       ((args.flags & CLONE_PIDFD) != 0 && (args.flags & PARENT_SET) != 0 && args.pidfd == args.parent_tid) ||
       !valid || pointer == 0 { return CloneRequest {}, knix_abi::ERR_INVAL; }
    // The declared range can contain guard pages. Validation checks the initial stack pointer.
    return CloneRequest { args.flags, pointer, args.parent_tid, args.child_tid, args.tls, args.pidfd }, 0;
}

fn clone(group: knix_execution::ThreadGroup&, slot: i64, request: CloneRequest, deadline: i64,
         machine: u16) -> i64, i32 {
    let location = knix_execution::free_thread(group);
    if location < 0 { return knix_abi::ERR_AGAIN, 0; }
    let caller = group.entries[slot].kernel_id;
    var native: i64 = 0;
    let status = knix_linux_calls::clone(caller, machine, request.flags & (SHARED | SET_TLS),
                                        request.stack_pointer, request.tls, deadline, native);
    if status < 0 { return 0, status; }
    if native < 0 { return native, 0; }

    let id, published = publish_clone(group, location, caller, native as i32, request);
    if published == 0 { group.entries[location].scheduling = knix_execution::child_scheduling(group.entries[slot].scheduling); }
    return id, published;
}

fn validate_clone(memory: const knix_execution::GuestMemory&, request: CloneRequest) -> i64 {
    let flags = request.flags;
    if (flags & SHARED) != SHARED ||
       (flags & ~(SHARED | CLONE_PIDFD | SET_TLS | PARENT_SET | CHILD_CLEAR | DETACHED | CHILD_SET)) != 0 {
        return knix_abi::ERR_INVAL;
    }
    let stack = request.stack_pointer;
    if stack == 0 || stack >= knix_execution::USER_END || !writable(memory, stack - 1, 1) ||
       ((flags & CLONE_PIDFD) != 0 && !writable(memory, request.pidfd, 4)) ||
       ((flags & SET_TLS) != 0 && request.tls != 0 && !writable(memory, request.tls, 1)) ||
       ((flags & PARENT_SET) != 0 && !writable(memory, request.parent_tid, 4)) ||
       ((flags & (CHILD_SET | CHILD_CLEAR)) != 0 && !writable(memory, request.child_tid, 4)) {
        return knix_abi::ERR_FAULT;
    }
    return 0;
}

fn publish_clone(group: knix_execution::ThreadGroup&, location: i64, caller: i32, worker: i32,
                  request: CloneRequest) -> i64, i32 {
    let flags = request.flags;
    let clear = if (flags & CHILD_CLEAR) != 0 { request.child_tid } else { 0 };
    let id = knix_execution::add_thread(group, location, worker, clear);
    if ((flags & PARENT_SET) != 0 && !knix_futex::write_word(caller, request.parent_tid, id as u32)) ||
       ((flags & CHILD_SET) != 0 && !knix_futex::write_word(caller, request.child_tid, id as u32)) {
        return 0, knix_abi::ERR_FAULT as i32;
    }
    return id, 0;
}

fn writable(memory: const knix_execution::GuestMemory&, address: u64, count: u64) -> bool {
    return knix_execution::accessible(memory, knix_execution::GuestAddress { address },
                                      knix_execution::CAN_WRITE) >= count;
}

fn clear_on_exit(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
                 memory: const knix_execution::GuestMemory&) {
    if thread.clear_tid != 0 && writable(memory, thread.clear_tid, 4) {
        if knix_futex::write_word(thread.kernel_id, thread.clear_tid, 0) {
            let key = knix_execution::FutexKey { thread.clear_tid, false };
            knix_execution::wake_futex(group, key, 0xffffffff, 1);
        }
    }
}
