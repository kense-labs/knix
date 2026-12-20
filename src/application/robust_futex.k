import application.futex;
import application.guest_memory;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import shim.elf64;
import shim.linux_x86_64.syscall;

namespace knix_robust;

let HEAD_SIZE: u64 = 24;
let LIST_LIMIT: i64 = 2048;
let OWNER_MASK: u32 = 0x3fffffff;
let OWNER_DIED: u32 = 0x40000000;
let WAITERS: u32 = 0x80000000;
let PI_TAG: u64 = 1;

fn set_list(thread: knix_execution::GuestThread&, head: u64, length: u64) -> i64 {
    if length != HEAD_SIZE { return knix_abi::ERR_INVAL; }
    thread.robust_head = head;
    return 0;
}

fn get_list(group: const knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
            tid: u64, head_out: u64, size_out: u64) -> i64 {
    let pid = group.entries[slot].kernel_id;
    let write = fn[pid: i32](address: u64, bytes: const u8[:]) -> i64 { return knix_memory::write(pid, address, bytes); };
    return get_list_with_writer(group, slot, memory, tid, head_out, size_out, write);
}

fn get_list_with_writer<Write>(group: const knix_execution::ThreadGroup&, slot: i64,
                               memory: const knix_execution::GuestMemory&, tid: u64,
                               head_out: u64, size_out: u64, write: Write) -> i64 {
    let id = tid & 0xffffffff;
    let target = if id == 0 { slot } else { knix_execution::thread_slot(group, id) };
    if target < 0 { return knix_abi::ERR_SRCH; }
    if !write_field(memory, size_out, HEAD_SIZE, write) ||
       !write_field(memory, head_out, group.entries[target].robust_head, write) { return knix_abi::ERR_FAULT; }
    return 0;
}

fn write_field<Write>(memory: const knix_execution::GuestMemory&, address: u64, value: u64, write: Write) -> bool {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 8 {
        return false;
    }
    var bytes: u8[8] = [0; 8];
    for i in 8 { bytes[i] = ((value >> (i * 8)) & 255) as u8; }
    return write(address, bytes[..]) == 8;
}

fn read_field<Read>(memory: const knix_execution::GuestMemory&, address: u64, out: u8[:], read: Read) -> bool {
    return knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) >=
           (out.len as u64) && read(address, out) == out.len;
}

fn cleanup(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
           memory: const knix_execution::GuestMemory&) {
    let pid = thread.kernel_id;
    let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
    let write = fn[pid: i32](address: u64, value: u32) -> bool { return knix_futex::write_word(pid, address, value); };
    let wake = fn(threads: knix_execution::ThreadGroup&, address: u64) {
        knix_execution::wake_futex(threads, knix_execution::FutexKey { address, false }, 0xffffffff, 1);
    };
    cleanup_with_waker(group, thread, memory, read, write, wake);
}

fn signed_offset(raw: u64) -> i64 {
    if raw <= 0x7fffffffffffffff { return raw as i64; }
    let mag = (~raw) + 1;
    if mag == 0x8000000000000000 { return (-9223372036854775807) - 1; }
    return -(mag as i64);
}

fn cleanup_with_waker<Read, Write, Wake>(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
                                    memory: const knix_execution::GuestMemory&, read: Read, write: Write, wake: Wake) {
    let head = thread.robust_head;
    if head == 0 { return; }
    var header: u8[HEAD_SIZE] = [0; HEAD_SIZE];
    if !read_field(memory, head, header[..], read) { return; }
    let offset = signed_offset(knix_elf::le64(header[..], 8));
    let pending = knix_elf::le64(header[..], 16);
    var next = knix_elf::le64(header[..], 0);
    var link: u8[8] = [0; 8];
    for i in LIST_LIMIT {
        let node = next & ~PI_TAG;
        if node == head { break; }
        let has_link = read_field(memory, node, link[..], read);
        if node != (pending & ~PI_TAG) &&
           !release_owner(group, thread, memory, node, offset, false, (next & PI_TAG) != 0, read, write, wake) { return; }
        if !has_link { return; }
        next = knix_elf::le64(link[..], 0);
    }
    if pending != 0 {
        release_owner(group, thread, memory, pending & ~PI_TAG, offset, true, (pending & PI_TAG) != 0, read, write, wake);
    }
}

fn release_owner<Read, Write, Wake>(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
                              memory: const knix_execution::GuestMemory&, node: u64, offset: i64,
                              pending: bool, priority: bool, read: Read, write: Write, wake: Wake) -> bool {
    var address = node;
    if offset < 0 {
        let distance = (-(offset + 1)) as u64 + 1;
        if distance > node { return false; }
        address -= distance;
    } else {
        let distance = offset as u64;
        if !knix_execution::within(knix_execution::GuestAddress { node }, distance, 0, knix_execution::USER_END - 1) {
            return false;
        }
        address += distance;
    }
    var bytes: u8[4] = [0; 4];
    if (address & 3) != 0 || !read_field(memory, address, bytes[..], read) { return false; }
    let value = knix_elf::le32(bytes[..], 0);
    let owner = value & OWNER_MASK;
    if pending && owner == 0 && !priority {
        wake(group, address);
    } else if owner == (thread.id as u32) {
        // Cleanup runs with every guest thread stopped, so the word cannot change before the write.
        let updated = (value & WAITERS) | OWNER_DIED;
        if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 4 ||
           !write(address, updated) { return false; }
        if (value & WAITERS) != 0 && !priority { wake(group, address); }
    }
    return true;
}
