import domain.execution.address_space;
import shim.elf64;

namespace knix_partition;

let PHYSICAL_BASE: u64 = 0x1000000;
let SYSCALL_ENTRY: u64 = 0xffff800000000000;
let GDT_ADDRESS: u64 = SYSCALL_ENTRY + knix_execution::PAGE_SIZE;
let TSS_ADDRESS: u64 = GDT_ADDRESS + knix_execution::PAGE_SIZE;
let PRESENT: u64 = 1;
let WRITE: u64 = 2;
let USER: u64 = 4;
let LARGE_PAGE: u64 = 128;
let NX: u64 = 0x8000000000000000;
let PAGE_MASK: u64 = knix_execution::PAGE_SIZE - 1;
let ADDRESS_MASK: u64 = 0x000ffffffffff000;
let PAGE: i64 = knix_execution::PAGE_SIZE as i64;
let ERR_FAULT: i64 = -14;
let GDT: u64[7] = [0, 0x00af9b000000ffff, 0x00cf93000000ffff, 0x00cff3000000ffff,
                   0x00affb000000ffff, 0x00008b0020000067, TSS_ADDRESS >> 32];
let GDT_LIMIT: u64 = (8 * GDT.len - 1) as u64;

struct PartitionImage {
    ram: u8[>..] = [],
}

fn store_word(ram: u8[:], offset: i64, value: u64) {
    for i in 8 { ram[offset + i] = ((value >> (8 * i)) & 255) as u8; }
}

fn page_index(address: u64, shift: i64) -> i64 { return ((address >> shift) & 511) as i64; }

fn backing_offset(ram: const u8[:], entry: u64) -> i64 {
    let physical = entry & ADDRESS_MASK;
    if physical < PHYSICAL_BASE || physical - PHYSICAL_BASE > (ram.len - PAGE) as u64 { return -1; }
    return (physical - PHYSICAL_BASE) as i64;
}

fn leaf_slot(ram: const u8[:], address: u64, required: u64) -> i64 {
    if ram.len < PAGE { return -1; }
    var table: i64 = 0;
    for level in 3 {
        let entry = knix_elf::le64(ram, table + 8 * page_index(address, 39 - 9 * level));
        if (entry & required) != required || (entry & LARGE_PAGE) != 0 { return -1; }
        table = backing_offset(ram, entry);
        if table < 0 { return -1; }
    }
    return table + 8 * page_index(address, 12);
}

fn copy_guest(ram: u8[:], address: u64, out: u8[:], input: const u8[:], write: bool) -> i64 {
    let length = if write { input.len } else { out.len };
    if length < 0 || address >= knix_execution::USER_END ||
       !knix_execution::within(knix_execution::GuestAddress { address },
                               length as u64, 0, knix_execution::USER_END) { return ERR_FAULT; }
    var required = PRESENT | USER;
    if write { required |= WRITE; }
    var count: i64 = 0;
    while count < length {
        let current = address + count as u64;
        let slot = leaf_slot(ram, current, required);
        if slot < 0 { break; }
        let entry = knix_elf::le64(ram, slot);
        if (entry & required) != required { break; }
        let backing = backing_offset(ram, entry);
        if backing < 0 { break; }
        let offset = (current & PAGE_MASK) as i64;
        var chunk = PAGE - offset;
        if chunk > length - count { chunk = length - count; }
        for i in chunk {
            if write { ram[backing + offset + i] = input[count + i]; }
            else { out[count + i] = ram[backing + offset + i]; }
        }
        count += chunk;
    }
    if count == 0 && length != 0 { return ERR_FAULT; }
    return count;
}

fn map_page(image: PartitionImage&, address: u64, physical: u64, attributes: u64) -> bool {
    var table: i64 = 0;
    for level in 3 {
        let slot = table + 8 * page_index(address, 39 - 9 * level);
        var entry = knix_elf::le64(image.ram, slot);
        if entry == 0 {
            entry = (PHYSICAL_BASE + (image.ram.len as u64)) | PRESENT | WRITE | USER;
            image.ram.resize(image.ram.len + PAGE, 0);
            store_word(image.ram[..], slot, entry);
        }
        table = ((entry & ADDRESS_MASK) - PHYSICAL_BASE) as i64;
    }
    let slot = table + 8 * page_index(address, 12);
    if knix_elf::le64(image.ram, slot) != 0 { return false; }
    store_word(image.ram[..], slot, physical | PRESENT | attributes);
    return true;
}

fn map_region(image: PartitionImage&, range: knix_execution::PageRange,
              attributes: u64, data: const u8[:], start: i64) -> bool {
    let length = (range.limit - range.start) as i64;
    if length <= 0 || start < 0 || start > length || data.len > length - start { return false; }
    let backing = image.ram.len;
    image.ram.resize(backing + length, 0);
    let destination = backing + start;
    for i in data.len { image.ram[destination + i] = data[i]; }
    for i in length / PAGE {
        let offset = (i * PAGE) as u64;
        if !map_page(image, range.start + offset, PHYSICAL_BASE + (backing as u64) + offset, attributes) {
            return false;
        }
    }
    return true;
}

fn build(image: PartitionImage&, plan: const knix_execution::LoadPlan&, elf: const u8[:],
         stack: const u8[:]) -> bool {
    image.ram.clear();
    image.ram.resize(PAGE, 0);

    // OUT 0xf4, AL exits the vCPU at the syscall entry. UD2 terminates any fallthrough.
    let gateway: u8[4] = [0xe6, 0xf4, 0x0f, 0x0b];
    var descriptors: u8[56] = [0; 56];
    for i in GDT.len { store_word(descriptors[..], i * 8, GDT[i]); }
    var tss: u8[104] = [0; 104];
    tss[102] = 104; // The I/O bitmap starts beyond the task segment limit.
    if !map_region(image, knix_execution::page_range(knix_execution::GuestAddress { SYSCALL_ENTRY }, 4),
                   0, gateway[..], 0) ||
       !map_region(image, knix_execution::page_range(knix_execution::GuestAddress { GDT_ADDRESS }, 56),
                   NX, descriptors[..], 0) ||
       !map_region(image, knix_execution::page_range(knix_execution::GuestAddress { TSS_ADDRESS }, 104),
                   NX, tss[..], 0) { return false; }

    for segment in plan.segments {
        if segment.permissions == 0 { continue; }
        if (segment.permissions & knix_execution::CAN_READ) == 0 { return false; }
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        var flags = USER;
        if (segment.permissions & knix_execution::CAN_WRITE) != 0 { flags |= WRITE; }
        if (segment.permissions & knix_execution::CAN_EXEC) == 0 { flags |= NX; }
        let file = segment.file_offset as i64;
        let size = segment.file_size as i64;
        let prefix = if size == 0 { 0 } else { (segment.address.value - range.start) as i64 };
        if !map_region(image, range, flags, elf[file - prefix..file + size], 0) {
            return false;
        }
    }
    return map_region(image, knix_execution::PageRange { knix_execution::STACK_BASE, knix_execution::STACK_TOP },
                      USER | WRITE | NX, stack, (knix_execution::STACK_SIZE as i64) - stack.len);
}
