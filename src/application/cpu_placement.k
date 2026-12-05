import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.scheduling;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_cpu_placement;

let MASK_BYTES: i64 = 8;

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_GETCPU || operation == knix_abi::SYS_SCHED_GETAFFINITY ||
           operation == knix_abi::SYS_SCHED_SETAFFINITY;
}

fn write_index<Write>(memory: const knix_execution::GuestMemory&, location: u64, index: u32, write: Write) -> bool {
    if location == 0 { return true; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { location }, knix_execution::CAN_WRITE) < 4 {
        return false;
    }
    var word: u8[4] = [0; 4];
    knix_stat::put_field(word[..], 0, index, word.len);
    return write(location, word[..]) == word.len;
}

fn dispatch<Read, Write>(memory: const knix_execution::GuestMemory&, operation: u64, slot: i64,
                         first: u64, second: u64, third: u64, read: Read, write: Write) -> i64 {
    if operation == knix_abi::SYS_GETCPU {
        let cpu = write_index(memory, first, knix_execution::GUEST_CPU, write);
        let node = write_index(memory, second, knix_execution::GUEST_NUMA_NODE, write);
        return if cpu && node { 0 } else { knix_abi::ERR_FAULT };
    }

    let length = (second & 0xffffffff) as i64;
    let address = knix_execution::GuestAddress { third };
    var mask: u8[MASK_BYTES] = [0; MASK_BYTES];
    if operation == knix_abi::SYS_SCHED_GETAFFINITY {
        if ((length * 8) & 0xffffffff) == 0 || length % MASK_BYTES != 0 { return knix_abi::ERR_INVAL; }
        if slot < 0 { return knix_abi::ERR_SRCH; }
        if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < MASK_BYTES { return knix_abi::ERR_FAULT; }
        knix_stat::put_field(mask[..], 0, knix_execution::GUEST_CPU_MASK, MASK_BYTES);
        return if write(third, mask[..]) == MASK_BYTES { MASK_BYTES } else { knix_abi::ERR_FAULT };
    }

    let size = if length < MASK_BYTES { length } else { MASK_BYTES };
    if size != 0 && (knix_execution::accessible(memory, address, knix_execution::CAN_READ) < (size as u64) ||
                     read(third, mask[..size]) != size) { return knix_abi::ERR_FAULT; }
    if slot < 0 { return knix_abi::ERR_SRCH; }
    return if (knix_elf::le64(mask[..], 0) & knix_execution::GUEST_CPU_MASK) != 0 { 0 } else { knix_abi::ERR_INVAL };
}
