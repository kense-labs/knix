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
    let id = tid & 0xffffffff;
    let target = if id == 0 { slot } else { knix_execution::thread_slot(group, id) };
    if target < 0 { return knix_abi::ERR_SRCH; }
    let pid = group.entries[slot].kernel_id;
    if !write_field(pid, memory, size_out, HEAD_SIZE) ||
       !write_field(pid, memory, head_out, group.entries[target].robust_head) { return knix_abi::ERR_FAULT; }
    return 0;
}

fn write_field(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, value: u64) -> bool {
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 8 {
        return false;
    }
    var bytes: u8[8] = [0; 8];
    for i in 8 { bytes[i] = ((value >> (i * 8)) & 255) as u8; }
    return knix_memory::write(pid, address, bytes[..]) == 8;
}

fn read_field(pid: i32, memory: const knix_execution::GuestMemory&, address: u64, out: u8[:]) -> bool {
    return knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) >=
           (out.len as u64) && knix_memory::read(pid, address, out) == out.len;
}

fn cleanup(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
           memory: const knix_execution::GuestMemory&) {
    let head = thread.robust_head;
    if head == 0 { return; }
    var header: u8[HEAD_SIZE] = [0; HEAD_SIZE];
    if !read_field(thread.kernel_id, memory, head, header[..]) { return; }
    let offset = knix_elf::le64(header[..], 8) as i64;
    let pending = knix_elf::le64(header[..], 16);
    var next = knix_elf::le64(header[..], 0);
    var link: u8[8] = [0; 8];
    for i in LIST_LIMIT {
        let node = next & ~PI_TAG;
        if node == head { break; }
        let has_link = read_field(thread.kernel_id, memory, node, link[..]);
        if node != (pending & ~PI_TAG) && (next & PI_TAG) == 0 &&
           !release_owner(group, thread, memory, node, offset, false) { return; }
        if !has_link { return; }
        next = knix_elf::le64(link[..], 0);
    }
    if pending != 0 && (pending & PI_TAG) == 0 {
        release_owner(group, thread, memory, pending, offset, true);
    }
}

fn release_owner(group: knix_execution::ThreadGroup&, thread: knix_execution::GuestThread,
                 memory: const knix_execution::GuestMemory&, node: u64, offset: i64, pending: bool) -> bool {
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
    if (address & 3) != 0 || !read_field(thread.kernel_id, memory, address, bytes[..]) { return false; }
    let value = knix_elf::le32(bytes[..], 0);
    let owner = value & OWNER_MASK;
    let key = knix_execution::FutexKey { address, false };
    if pending && owner == 0 {
        knix_execution::wake_futex(group, key, 0xffffffff, 1);
    } else if owner == (thread.id as u32) {
        // Cleanup runs with every guest thread stopped, so the word cannot change before the write.
        let updated = (value & WAITERS) | OWNER_DIED;
        if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 4 ||
           !knix_futex::write_word(thread.kernel_id, address, updated) { return false; }
        if (value & WAITERS) != 0 { knix_execution::wake_futex(group, key, 0xffffffff, 1); }
    }
    return true;
}
