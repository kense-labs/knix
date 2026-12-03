import domain.execution.address_space;
import domain.execution.page_arena;
import shim.elf64;

namespace knix_partition;

let PHYSICAL_BASE: u64 = 0x1000000;
let SYSCALL_ENTRY: u64 = 0xffff800000000000;
let FLUSH_ENTRY: u64 = SYSCALL_ENTRY + 4;
let REPLY_SLOT: i64 = 32;
let GDT_ADDRESS: u64 = SYSCALL_ENTRY + knix_execution::PAGE_SIZE;
let TSS_ADDRESS: u64 = GDT_ADDRESS + knix_execution::PAGE_SIZE;
let CONTEXT_ADDRESS: u64 = TSS_ADDRESS + knix_execution::PAGE_SIZE;
let SAVE_OFFSET: i64 = 64;
let RESTORE_OFFSET: i64 = 96;
let SAVE_ENTRY: u64 = SYSCALL_ENTRY + (SAVE_OFFSET as u64);
let RESTORE_ENTRY: u64 = SYSCALL_ENTRY + (RESTORE_OFFSET as u64);
let FXSAVE_BYTES: i64 = 512;
let PRESENT: u64 = 1;
let WRITE: u64 = 2;
let USER: u64 = 4;
let LARGE_PAGE: u64 = 128;
let FILE_HOLE: u64 = 512;
let HOST_READ: u64 = 1024;
let NX: u64 = 0x8000000000000000;
let PAGE_MASK: u64 = knix_execution::PAGE_SIZE - 1;
let ADDRESS_MASK: u64 = 0x000ffffffffff000;
let PAGE: i64 = knix_execution::PAGE_SIZE as i64;
let ERR_FAULT: i64 = -14;
let ARENA_BYTES = (knix_execution::ARENA_END - knix_execution::ARENA_START) as i64;
let LEAF_COVERAGE: u64 = 512 * knix_execution::PAGE_SIZE;
let GDT: u64[7] = [0, 0x00af9b000000ffff, 0x00cf93000000ffff, 0x00cff3000000ffff,
                   0x00affb000000ffff, 0x00008b0020000067, TSS_ADDRESS >> 32];
let GDT_LIMIT: u64 = (8 * GDT.len - 1) as u64;

struct PartitionImage {
    reply_offset: u64 = 0,
    context_offset: u64 = 0,
    ram: u8[>..] = [],
}

fn store_word(ram: u8[:], offset: i64, value: u64) {
    for i in 8 { ram[offset + i] = ((value >> (8 * i)) & 255) as u8; }
}

fn store_displacement(ram: u8[:], offset: i64, address: u64) {
    let displacement = address - (SYSCALL_ENTRY + (offset as u64) + 4);
    for i in 4 { ram[offset + i] = ((displacement >> (8 * i)) & 255) as u8; }
}

fn page_index(address: u64, shift: i64) -> i64 { return ((address >> shift) & 511) as i64; }

fn backing_offset(length: i64, entry: u64) -> i64 {
    let physical = entry & ADDRESS_MASK;
    if physical < PHYSICAL_BASE || physical - PHYSICAL_BASE > (length - PAGE) as u64 { return -1; }
    return (physical - PHYSICAL_BASE) as i64;
}

fn load_entry<F>(transfer: F, offset: i64) -> u64 {
    var bytes: u8[8] = [0; 8];
    var empty: u8[0] = [];
    if !transfer(offset, bytes[..], empty[..], false) { return 0; }
    return knix_elf::le64(bytes[..], 0);
}

fn write_entry<F>(transfer: F, offset: i64, entry: u64) -> bool {
    var bytes: u8[8] = [0; 8];
    var empty: u8[0] = [];
    store_word(bytes[..], 0, entry);
    return transfer(offset, empty[..], bytes[..], true);
}

fn leaf_slot<F>(length: i64, transfer: F, address: u64, required: u64) -> i64 {
    if length < PAGE { return -1; }
    var table: i64 = 0;
    for level in 3 {
        let entry = load_entry(transfer, table + 8 * page_index(address, 39 - 9 * level));
        if (entry & required) != required || (entry & LARGE_PAGE) != 0 { return -1; }
        table = backing_offset(length, entry);
        if table < 0 { return -1; }
    }
    return table + 8 * page_index(address, 12);
}

fn copy_guest<F>(ram_length: i64, transfer: F, address: u64, out: u8[:], input: const u8[:], write: bool) -> i64 {
    let length = if write { input.len } else { out.len };
    if length < 0 || address >= knix_execution::USER_END ||
       !knix_execution::within(knix_execution::GuestAddress { address },
                               length as u64, 0, knix_execution::USER_END) { return ERR_FAULT; }
    var required = PRESENT | USER;
    if write { required |= WRITE; }
    var count: i64 = 0;
    while count < length {
        let current = address + count as u64;
        let slot = leaf_slot(ram_length, transfer, current, required);
        if slot < 0 { break; }
        let entry = load_entry(transfer, slot);
        let access = if write { required } else { required | HOST_READ };
        if (entry & access) != access { break; }
        let backing = backing_offset(ram_length, entry);
        if backing < 0 { break; }
        let offset = (current & PAGE_MASK) as i64;
        var chunk = PAGE - offset;
        if chunk > length - count { chunk = length - count; }
        if write {
            if !transfer(backing + offset, out, input[count..count + chunk], true) { break; }
        } else if !transfer(backing + offset, out[count..count + chunk], input, false) { break; }
        count += chunk;
    }
    if count == 0 && length != 0 { return ERR_FAULT; }
    return count;
}

fn allocate_leaf_slot(image: PartitionImage&, address: u64) -> i64 {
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
    return table + 8 * page_index(address, 12);
}

fn map_page(image: PartitionImage&, address: u64, physical: u64, attributes: u64) -> bool {
    let slot = allocate_leaf_slot(image, address);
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

fn page_flags(permissions: u32) -> u64 {
    if permissions == 0 { return 0; }
    var flags = PRESENT | USER;
    if (permissions & knix_execution::CAN_READ) != 0 { flags |= HOST_READ; }
    if (permissions & knix_execution::CAN_WRITE) != 0 { flags |= WRITE; }
    if (permissions & knix_execution::CAN_EXEC) == 0 { flags |= NX; }
    return flags;
}

fn file_hole<F>(ram_length: i64, transfer: F, address: u64, writing: bool, executing: bool) -> bool {
    if address < knix_execution::ARENA_START || address >= knix_execution::ARENA_END { return false; }
    let slot = leaf_slot(ram_length, transfer, address, USER | PRESENT);
    if slot < 0 { return false; }
    let entry = load_entry(transfer, slot);
    return (entry & (FILE_HOLE | USER)) == (FILE_HOLE | USER) &&
           (!writing || (entry & WRITE) != 0) && (!executing || (entry & NX) == 0);
}

// The controller calls this with a domain-validated range while the only vCPU is stopped.
fn change_pages<F>(ram_length: i64, transfer: F, action: i32, start: u64, length: i64, permissions: u32,
                    file: bool, contents: const u8[:]) -> bool {
    let arena = ram_length - ARENA_BYTES;
    if arena < PAGE || length <= 0 || length % PAGE != 0 || start >= knix_execution::USER_END ||
       start % knix_execution::PAGE_SIZE != 0 || length as u64 > knix_execution::USER_END - start ||
       !knix_execution::valid_permissions(permissions) || contents.len > length ||
       action < knix_execution::MAP_PAGES || action > knix_execution::UNMAP_PAGES { return false; }
    let range = knix_execution::PageRange { start, start + length as u64 };
    let runtime = knix_execution::inside_arena(range);
    if !runtime && (action != knix_execution::PROTECT_PAGES || permissions != knix_execution::CAN_READ) {
        return false;
    }
    let flags = page_flags(permissions);
    var page: u8[4096] = [0; 4096];
    var empty: u8[0] = [];
    for i in length / PAGE {
        let offset = i * PAGE;
        let address = start + offset as u64;
        let slot = leaf_slot(arena, transfer, address, USER | PRESENT);
        if slot < 0 { return false; }
        if !runtime {
            let old = load_entry(transfer, slot);
            if (old & (USER | PRESENT | NX)) != (USER | PRESENT | NX) { return false; }
            if !write_entry(transfer, slot, (old & ADDRESS_MASK) | flags) { return false; }
            continue;
        }
        let backing = arena + ((address - knix_execution::ARENA_START) as i64);
        let physical = PHYSICAL_BASE + backing as u64;
        var entry: u64 = 0;
        if action == knix_execution::MAP_PAGES {
            if file && offset >= contents.len {
                entry = physical | FILE_HOLE | (flags & ~PRESENT);
            } else {
                let remaining = contents.len - offset;
                if file {
                    for j in PAGE { page[j] = if j < remaining { contents[offset + j] } else { 0 }; }
                }
                if !transfer(backing, empty[..], page[..], true) { return false; }
                entry = physical | flags;
            }
        } else if action == knix_execution::PROTECT_PAGES {
            let old = load_entry(transfer, slot);
            if (old & ADDRESS_MASK) != physical { return false; }
            let marker = old & FILE_HOLE;
            let access = if marker != 0 { flags & ~PRESENT } else { flags };
            entry = physical | marker | access;
        }
        if !write_entry(transfer, slot, entry) { return false; }
    }
    return true;
}

fn build(image: PartitionImage&, plan: const knix_execution::LoadPlan&, elf: const u8[:],
         stack: const u8[:]) -> bool {
    image.ram.clear();
    image.ram.resize(PAGE, 0);

    // OUT exits the vCPU. On a mapping change, the adapter resumes at MOV CR3,
    // loads the reply from the supervisor page and returns through SYSRETQ.
    let syscall: u8[20] = [0xe6, 0xf4, 0x0f, 0x0b,
                          0x0f, 0x20, 0xd8, 0x0f, 0x22, 0xd8,
                          0x48, 0x8b, 0x05, (REPLY_SLOT - 17) as u8, 0, 0, 0, 0x48, 0x0f, 0x07];
    var gateway: u8[RESTORE_OFFSET + 23] = [0; RESTORE_OFFSET + 23];
    for i in syscall.len { gateway[i] = syscall[i]; }
    // FXSAVE64 to the supervisor context page, then jump back to the exit port.
    let jump = (256 - SAVE_OFFSET - 10) as u8;
    let save: u8[10] = [0x48, 0x0f, 0xae, 0x05, 0, 0, 0, 0, 0xeb, jump];
    for i in save.len { gateway[SAVE_OFFSET + i] = save[i]; }
    store_displacement(gateway[..], SAVE_OFFSET + 4, CONTEXT_ADDRESS);
    // Reload CR3 using the temporary supervisor RSP, then restore user state through IRET.
    let restore: u8[23] = [0x0f, 0x20, 0xdc, 0x0f, 0x22, 0xdc, 0x48, 0x8d, 0x25, 0, 0, 0, 0,
                          0x48, 0x0f, 0xae, 0x0d, 0, 0, 0, 0, 0x48, 0xcf];
    for i in restore.len { gateway[RESTORE_OFFSET + i] = restore[i]; }
    store_displacement(gateway[..], RESTORE_OFFSET + 9, CONTEXT_ADDRESS + (FXSAVE_BYTES as u64));
    store_displacement(gateway[..], RESTORE_OFFSET + 17, CONTEXT_ADDRESS);
    image.reply_offset = (image.ram.len + REPLY_SLOT) as u64;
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
    image.context_offset = image.ram.len as u64;
    let empty: u8[0] = [];
    if !map_region(image, knix_execution::page_range(knix_execution::GuestAddress { CONTEXT_ADDRESS }, 1),
                   NX | WRITE, empty[..], 0) { return false; }

    for segment in plan.segments {
        if segment.permissions == 0 { continue; }
        if (segment.permissions & knix_execution::CAN_READ) == 0 { return false; }
        let range = knix_execution::page_range(segment.address, segment.memory_size);
        let flags = page_flags(segment.permissions) & ~PRESENT;
        let file = segment.file_offset as i64;
        let size = segment.file_size as i64;
        let prefix = if size == 0 { 0 } else { (segment.address.value - range.start) as i64 };
        if !map_region(image, range, flags, elf[file - prefix..file + size], 0) {
            return false;
        }
    }
    if !map_region(image, knix_execution::PageRange { knix_execution::STACK_BASE, knix_execution::STACK_TOP },
                   USER | WRITE | NX | HOST_READ, stack, (knix_execution::STACK_SIZE as i64) - stack.len) { return false; }
    for i in ((ARENA_BYTES as u64) / LEAF_COVERAGE) as i64 {
        allocate_leaf_slot(image, knix_execution::ARENA_START + i as u64 * LEAF_COVERAGE);
    }
    return true;
}
